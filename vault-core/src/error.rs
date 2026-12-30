use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("crypto operation failed: {0}")]
    Crypto(String),
    #[error("invalid vault format: {0}")]
    Format(String),
    #[error("wire protocol error: {0}")]
    Wire(String),
    #[error("key parse error: {0}")]
    KeyParse(String),
    #[error("entry not found: {0}")]
    NotFound(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, CoreError>;
