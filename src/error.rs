use thiserror::Error;
use windows::core;

#[derive(Debug, Error)]
pub enum YapiError {
    #[error("Windows error: {0}")]
    Windows(#[from] core::Error),

    #[error(transparent)]
    Memory(MemoryError),

    #[error(transparent)]
    Process(ProcessError),

    #[error(transparent)]
    Thread(ThreadError),

    #[error("Custom error {0}")]
    Custom(String),
}

#[derive(Debug, Error)]
pub enum MemoryError {
    #[error("Failed to allocate memory")]
    AllocationFailed,

    #[error("Failed to read memory at {address:#x}, size: {size}")]
    ReadFailed { address: u64, size: usize },

    #[error("Failed to write memory at {address:#x}, size: {size}")]
    WriteFailed { address: u64, size: usize },

    #[error("Memory operation failed: {operation}")]
    OperationFailed { operation: String },
}

#[derive(Debug, Error)]
pub enum ProcessError {
    #[error("Module not found: {name}")]
    ModuleNotFound { name: String },

    #[error("Function not found: {name} in module {module}")]
    FunctionNotFound { name: String, module: String },

    #[error("{operation} failed")]
    OperationFailed { operation: &'static str },
}

#[derive(Debug, Error)]
pub enum ThreadError {
    #[error("Failed to create thread: {reason}")]
    CreationFailed { reason: String },

    #[error("Thread operation timed out after {ms}ms")]
    TimeoutError { ms: u32 },

    #[error("Waiting for remote thread failed: {reason}")]
    WaitFailed { reason: String },
}

impl From<MemoryError> for YapiError {
    fn from(err: MemoryError) -> Self {
        Self::Memory(err)
    }
}

impl From<ProcessError> for YapiError {
    fn from(err: ProcessError) -> Self {
        Self::Process(err)
    }
}

impl From<ThreadError> for YapiError {
    fn from(err: ThreadError) -> Self {
        Self::Thread(err)
    }
}
