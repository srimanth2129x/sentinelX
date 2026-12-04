use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;

use crate::bridge::{
    calculate_risk_sync, eval_cyberdna_sync, eval_mitre_sync, record_signal_sync,
};
use crate::contracts::{
    CyberDnaEvaluateRequest, CyberDnaResult, MitreEvaluateRequest, MitreMatch, RiskAssessment,
    RiskCalculateRequest, SignalCorrelationResult, SignalRecordRequest,
};
use crate::error::BridgeError;

/// Provisional concurrency limit for PyO3 blocking worker calls (subject to measurement).
pub const PROVISIONAL_MAX_CONCURRENT_CALLS: usize = 2;

/// Provisional per-call timeout for PyO3 blocking worker calls (subject to measurement).
pub const PROVISIONAL_CALL_TIMEOUT_MS: u64 = 5_000;

/// Bounded blocking executor isolating PyO3 Python calls from Tokio async runtime threads.
#[derive(Clone)]
pub struct AnalyticsBridgePool {
    repo_root: Arc<PathBuf>,
    semaphore: Arc<Semaphore>,
    max_concurrent_calls: usize,
    call_timeout: Duration,
}

impl AnalyticsBridgePool {
    pub fn new(repo_root: PathBuf, max_concurrent_calls: usize) -> Result<Self, BridgeError> {
        Self::new_with_timeout(
            repo_root,
            max_concurrent_calls,
            Duration::from_millis(PROVISIONAL_CALL_TIMEOUT_MS),
        )
    }

    pub fn new_with_timeout(
        repo_root: PathBuf,
        max_concurrent_calls: usize,
        call_timeout: Duration,
    ) -> Result<Self, BridgeError> {
        if max_concurrent_calls == 0 {
            return Err(BridgeError::InvalidConfig(
                "PYO3_MAX_CONCURRENT_CALLS must be > 0",
            ));
        }
        if call_timeout.is_zero() {
            return Err(BridgeError::InvalidConfig(
                "PYO3_CALL_TIMEOUT_MS must be > 0",
            ));
        }
        Ok(Self {
            repo_root: Arc::new(repo_root),
            semaphore: Arc::new(Semaphore::new(max_concurrent_calls)),
            max_concurrent_calls,
            call_timeout,
        })
    }

    pub fn max_concurrent_calls(&self) -> usize {
        self.max_concurrent_calls
    }

    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Execute a blocking Python operation under the bounded semaphore and call timeout.
    ///
    /// Note: The `OwnedSemaphorePermit` is moved into the `spawn_blocking` closure so that
    /// even if the outer async caller future times out or is cancelled/dropped (a Tokio
    /// timeout only stops awaiting and does NOT terminate the blocking Python thread), the
    /// permit remains held until the blocking Python call actually finishes or unwinds.
    async fn run_bounded<F, R>(&self, op: F) -> Result<R, BridgeError>
    where
        F: FnOnce(&std::path::Path) -> Result<R, BridgeError> + Send + 'static,
        R: Send + 'static,
    {
        let permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| BridgeError::ConcurrencyClosed)?;
        let root = self.repo_root.clone();
        let timeout_ms = self.call_timeout.as_millis() as u64;
        let handle = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            op(root.as_path())
        });

        match tokio::time::timeout(self.call_timeout, handle).await {
            Ok(join_res) => join_res.map_err(|e| BridgeError::WorkerJoin(e.to_string()))?,
            Err(_elapsed) => Err(BridgeError::Timeout(timeout_ms)),
        }
    }

    pub async fn evaluate_mitre(
        &self,
        req: MitreEvaluateRequest,
    ) -> Result<Option<MitreMatch>, BridgeError> {
        self.run_bounded(move |root| eval_mitre_sync(root, &req))
            .await
    }

    pub async fn record_signal(
        &self,
        req: SignalRecordRequest,
    ) -> Result<SignalCorrelationResult, BridgeError> {
        self.run_bounded(move |root| record_signal_sync(root, &req))
            .await
    }

    pub async fn calculate_risk(
        &self,
        req: RiskCalculateRequest,
    ) -> Result<RiskAssessment, BridgeError> {
        self.run_bounded(move |root| calculate_risk_sync(root, &req))
            .await
    }

    pub async fn evaluate_cyberdna(
        &self,
        req: CyberDnaEvaluateRequest,
    ) -> Result<CyberDnaResult, BridgeError> {
        self.run_bounded(move |root| eval_cyberdna_sync(root, &req))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[tokio::test]
    async fn cancelled_caller_holds_semaphore_permit_until_blocking_work_finishes() {
        let pool = AnalyticsBridgePool::new(PathBuf::from("."), 1).unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        let pool_cloned = pool.clone();
        let task = tokio::spawn(async move {
            pool_cloned
                .run_bounded(move |_| {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv();
                    Ok::<_, BridgeError>(())
                })
                .await
        });

        // Wait asynchronously until the blocking thread is actively running inside spawn_blocking.
        started_rx.await.unwrap();
        assert_eq!(pool.available_permits(), 0);

        // Cancel/abort the outer async caller while the blocking call is still running.
        task.abort();
        let _ = task.await;

        // Permit MUST still be held (0 available) because the blocking work hasn't finished.
        assert_eq!(pool.available_permits(), 0);

        // Now allow the blocking work to finish; permit must be released afterward.
        release_tx.send(()).unwrap();
        for _ in 0..50 {
            if pool.available_permits() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(pool.available_permits(), 1);
    }

    #[tokio::test]
    async fn timeout_returns_error_but_keeps_permit_held_until_blocking_work_finishes() {
        let pool =
            AnalyticsBridgePool::new_with_timeout(PathBuf::from("."), 1, Duration::from_millis(30))
                .unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        let pool_cloned = pool.clone();
        let caller = tokio::spawn(async move {
            pool_cloned
                .run_bounded(move |_| {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv();
                    Ok::<_, BridgeError>(())
                })
                .await
        });

        started_rx.await.unwrap();
        let res = caller.await.unwrap();
        assert!(matches!(res, Err(BridgeError::Timeout(30))));

        // Tokio timeout only stopped awaiting; the blocking work is still running so permit stays held.
        assert_eq!(pool.available_permits(), 0);

        release_tx.send(()).unwrap();
        for _ in 0..50 {
            if pool.available_permits() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(pool.available_permits(), 1);
    }
}
