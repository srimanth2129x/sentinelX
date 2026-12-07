use std::sync::Arc;

use chrono::{DateTime, Utc};
use sentineltwin_domain::{BatchIngestOutcome, SingleIngestOutcome, TelemetryEventRecord};
use sentineltwin_storage::repositories::{DeviceRepository, TelemetryRepository};
use sentineltwin_storage::StorageError;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::config::IngestionConfig;
use crate::evaluator::{
    EvaluationObserver, IntelligenceEvaluator, NoopIntelligenceEvaluator,
};

#[derive(Debug, Error)]
pub enum EnqueueError {
    #[error("ingestion queue is saturated")]
    QueueFull,
    #[error("ingestion pipeline is shutting down")]
    Closed,
    #[error("ingestion worker dropped job result")]
    WorkerCancelled,
    #[error(transparent)]
    Storage(#[from] StorageError),
}

#[derive(Debug)]
pub enum JobOutcome {
    Single(SingleIngestOutcome),
    Batch(BatchIngestOutcome),
}

enum JobKind {
    Single {
        event: Box<TelemetryEventRecord>,
    },
    Batch {
        org_id: Uuid,
        device_id: String,
        batch_id: String,
        transport: String,
        events: Vec<TelemetryEventRecord>,
        now: DateTime<Utc>,
    },
}

struct QueuedJob {
    kind: JobKind,
    reply: oneshot::Sender<Result<JobOutcome, StorageError>>,
}

/// Bounded ingestion queue handle used by HTTP handlers.
#[derive(Clone)]
pub struct IngestionQueue {
    sender: mpsc::Sender<QueuedJob>,
}

impl IngestionQueue {
    /// Start a bounded ingestion queue and its supervised worker pool (no-op evaluator).
    pub fn start(
        config: IngestionConfig,
        telemetry: Arc<dyn TelemetryRepository>,
        devices: Arc<dyn DeviceRepository>,
    ) -> (Self, IngestionSupervisor) {
        Self::start_with_evaluator(
            config,
            telemetry,
            devices,
            Arc::new(NoopIntelligenceEvaluator),
            None,
        )
    }

    /// Start a bounded ingestion queue with an explicit `IntelligenceEvaluator` and optional observer.
    /// Persistence always executes first; evaluation errors/timeouts are logged and never drop or
    /// roll back persisted telemetry.
    pub fn start_with_evaluator(
        config: IngestionConfig,
        telemetry: Arc<dyn TelemetryRepository>,
        devices: Arc<dyn DeviceRepository>,
        evaluator: Arc<dyn IntelligenceEvaluator>,
        observer: Option<EvaluationObserver>,
    ) -> (Self, IngestionSupervisor) {
        let (sender, receiver) = mpsc::channel::<QueuedJob>(config.queue_capacity);
        let shared_rx = Arc::new(Mutex::new(receiver));
        let mut handles = Vec::with_capacity(config.worker_count);

        for worker_id in 0..config.worker_count {
            let rx = shared_rx.clone();
            let tel = telemetry.clone();
            let dev = devices.clone();
            let eval = evaluator.clone();
            let obs = observer.clone();
            let handle = tokio::spawn(async move {
                loop {
                    let job = {
                        let mut guard = rx.lock().await;
                        guard.recv().await
                    };
                    let Some(job) = job else {
                        tracing::debug!(worker_id, "Ingestion worker drained queue and is exiting");
                        break;
                    };

                    let result = match job.kind {
                        JobKind::Single { event } => {
                            let org_id = event.org_id;
                            let device_id = event.device_id.clone();
                            let now = event.ingested_at;
                            let res = tel.ingest_single(&event).await.map(JobOutcome::Single);
                            if let Ok(JobOutcome::Single(SingleIngestOutcome::Ingested)) = &res {
                                let _ = dev.touch_last_seen_in_org(&device_id, org_id, now).await;
                                run_post_persist_eval(eval.as_ref(), obs.as_ref(), &event).await;
                            } else if res.is_ok() {
                                let _ = dev.touch_last_seen_in_org(&device_id, org_id, now).await;
                            }
                            res
                        }
                        JobKind::Batch {
                            org_id,
                            device_id,
                            batch_id,
                            transport,
                            events,
                            now,
                        } => {
                            let res = tel
                                .ingest_batch(org_id, &device_id, &batch_id, &transport, &events, now)
                                .await
                                .map(JobOutcome::Batch);
                            if let Ok(JobOutcome::Batch(ref batch_out)) = res {
                                let _ = dev.touch_last_seen_in_org(&device_id, org_id, now).await;
                                if !batch_out.duplicate_batch && batch_out.processed_events > 0 {
                                    for &idx in &batch_out.ingested_indices {
                                        if let Some(ev) = events.get(idx) {
                                            run_post_persist_eval(eval.as_ref(), obs.as_ref(), ev)
                                                .await;
                                        }
                                    }
                                }
                            }
                            res
                        }
                    };

                    let _ = job.reply.send(result);
                }
            });
            handles.push(handle);
        }

        (
            Self { sender },
            IngestionSupervisor { handles },
        )
    }

    /// Create a queue whose receiver is not drained (for queue-saturation unit tests).
    pub fn new_unsupervised_for_test(capacity: usize) -> (Self, mpsc::Receiver<QueuedJobHandle>) {
        let (sender, rx) = mpsc::channel::<QueuedJob>(capacity);
        let (tx_out, rx_out) = mpsc::channel::<QueuedJobHandle>(capacity);
        tokio::spawn(async move {
            let _hold_rx = rx;
            let _hold_tx = tx_out;
            std::future::pending::<()>().await;
        });
        (Self { sender }, rx_out)
    }

    /// Non-blocking enqueue using `try_send`. Returns `QueueFull` on saturation.
    pub fn try_enqueue_single(
        &self,
        event: TelemetryEventRecord,
    ) -> Result<oneshot::Receiver<Result<JobOutcome, StorageError>>, EnqueueError> {
        let (tx, rx) = oneshot::channel();
        let job = QueuedJob {
            kind: JobKind::Single {
                event: Box::new(event),
            },
            reply: tx,
        };
        self.sender.try_send(job).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => EnqueueError::QueueFull,
            mpsc::error::TrySendError::Closed(_) => EnqueueError::Closed,
        })?;
        Ok(rx)
    }

    /// Enqueue a single event and await worker persistence.
    pub async fn ingest_single(
        &self,
        event: TelemetryEventRecord,
    ) -> Result<SingleIngestOutcome, EnqueueError> {
        let rx = self.try_enqueue_single(event)?;
        let outcome = rx.await.map_err(|_| EnqueueError::WorkerCancelled)??;
        match outcome {
            JobOutcome::Single(s) => Ok(s),
            JobOutcome::Batch(_) => Err(EnqueueError::WorkerCancelled),
        }
    }

    /// Non-blocking batch enqueue using `try_send`. Returns `QueueFull` on saturation.
    pub fn try_enqueue_batch(
        &self,
        org_id: Uuid,
        device_id: String,
        batch_id: String,
        transport: String,
        events: Vec<TelemetryEventRecord>,
        now: DateTime<Utc>,
    ) -> Result<oneshot::Receiver<Result<JobOutcome, StorageError>>, EnqueueError> {
        let (tx, rx) = oneshot::channel();
        let job = QueuedJob {
            kind: JobKind::Batch {
                org_id,
                device_id,
                batch_id,
                transport,
                events,
                now,
            },
            reply: tx,
        };
        self.sender.try_send(job).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => EnqueueError::QueueFull,
            mpsc::error::TrySendError::Closed(_) => EnqueueError::Closed,
        })?;
        Ok(rx)
    }

    /// Enqueue a batch and await worker persistence.
    pub async fn ingest_batch(
        &self,
        org_id: Uuid,
        device_id: String,
        batch_id: String,
        transport: String,
        events: Vec<TelemetryEventRecord>,
        now: DateTime<Utc>,
    ) -> Result<BatchIngestOutcome, EnqueueError> {
        let rx = self.try_enqueue_batch(org_id, device_id, batch_id, transport, events, now)?;
        let outcome = rx.await.map_err(|_| EnqueueError::WorkerCancelled)??;
        match outcome {
            JobOutcome::Batch(b) => Ok(b),
            JobOutcome::Single(_) => Err(EnqueueError::WorkerCancelled),
        }
    }
}

/// Opaque marker for test channel.
pub struct QueuedJobHandle;

/// Supervises ingestion worker tasks and drains the queue cleanly on shutdown.
pub struct IngestionSupervisor {
    handles: Vec<JoinHandle<()>>,
}

impl IngestionSupervisor {
    /// Wait for all ingestion workers to finish draining queued jobs after senders are dropped.
    pub async fn shutdown(self) {
        for handle in self.handles {
            let _ = handle.await;
        }
    }
}

async fn run_post_persist_eval(
    evaluator: &dyn IntelligenceEvaluator,
    observer: Option<&EvaluationObserver>,
    event: &TelemetryEventRecord,
) {
    match evaluator.evaluate_event(event).await {
        Ok(Some(summary)) => {
            tracing::info!(
                org_id = %summary.org_id,
                device_id = %summary.device_id,
                event_id = summary.event_id,
                mitre = ?summary.mitre_technique_id,
                risk_score = summary.risk_score,
                triage_level = %summary.triage_level,
                "Post-persist intelligence evaluation completed"
            );
            if let Some(obs) = observer {
                obs(&summary);
            }
        }
        Ok(None) => {}
        Err(err) => {
            tracing::warn!(
                org_id = %event.org_id,
                device_id = %event.device_id,
                event_id = event.event_id,
                error = %err,
                "Post-persist intelligence evaluation failed; persisted telemetry preserved"
            );
        }
    }
}
