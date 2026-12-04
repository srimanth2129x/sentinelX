use thiserror::Error;

/// Sanitized errors returned by the PyO3 intelligence bridge.
/// Never exposes raw Python stack traces or sensitive payloads.
#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("invalid bridge configuration: {0}")]
    InvalidConfig(&'static str),

    #[error("bridge serialization error: {0}")]
    Serialization(String),

    #[error("python intelligence module raised an exception: {0}")]
    PythonException(String),

    #[error("python intelligence module returned malformed output: {0}")]
    InvalidOutput(String),

    #[error("analytics bridge concurrency semaphore closed")]
    ConcurrencyClosed,

    #[error("analytics bridge blocking worker failed: {0}")]
    WorkerJoin(String),

    #[error("analytics bridge call timed out after {0}ms (blocking Python thread may still be running)")]
    Timeout(u64),
}
