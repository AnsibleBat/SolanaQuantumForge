use thiserror::Error;

#[derive(Error, Debug)]
pub enum ClientError {
    #[error("Solana client error: {0}")]
    SolanaClient(#[from] solana_client::client_error::ClientError),
    
    #[error("Serialization error: {0}")]
    Serialization(#[from] borsh::io::Error),
    
    #[error("Dilithium error: {0}")]
    Dilithium(#[from] qf_dilithium::DilithiumError),
    
    #[error("Invalid instruction data: {0}")]
    InvalidInstruction(String),
    
    #[error("Transaction failed: {0}")]
    TransactionFailed(String),
    
    #[error("Wallet error: {0}")]
    Wallet(String),
    
    #[error("RPC error: {0}")]
    Rpc(String),
    
    #[error("Network error: {0}")]
    Network(String),
    
    #[error("Timeout error: operation timed out")]
    Timeout,
    
    #[error("Configuration error: {0}")]
    Configuration(String),
    
    #[error("Authentication error: {0}")]
    Authentication(String),
    
    #[error("Insufficient funds for transaction")]
    InsufficientFunds,
    
    #[error("Transaction size exceeds limit: {size} bytes")]
    TransactionTooLarge { size: usize },
    
    #[error("Compute unit limit exceeded: {used}/{limit}")]
    ComputeUnitLimitExceeded { used: u64, limit: u64 },
    
    #[error("Invalid parameter set: {0}")]
    InvalidParameterSet(String),
    
    #[error("Signature verification failed")]
    SignatureVerificationFailed,
    
    #[error("Account not found: {0}")]
    AccountNotFound(String),
    
    #[error("Program error: {0}")]
    Program(String),
}

pub type ClientResult<T> = Result<T, ClientError>;

impl ClientError {
    pub fn invalid_instruction<S: Into<String>>(msg: S) -> Self {
        Self::InvalidInstruction(msg.into())
    }
    
    pub fn transaction_failed<S: Into<String>>(msg: S) -> Self {
        Self::TransactionFailed(msg.into())
    }
    
    pub fn wallet_error<S: Into<String>>(msg: S) -> Self {
        Self::Wallet(msg.into())
    }
    
    pub fn rpc_error<S: Into<String>>(msg: S) -> Self {
        Self::Rpc(msg.into())
    }
    
    pub fn network_error<S: Into<String>>(msg: S) -> Self {
        Self::Network(msg.into())
    }
    
    pub fn configuration_error<S: Into<String>>(msg: S) -> Self {
        Self::Configuration(msg.into())
    }
    
    pub fn authentication_error<S: Into<String>>(msg: S) -> Self {
        Self::Authentication(msg.into())
    }
    
    pub fn transaction_too_large(size: usize) -> Self {
        Self::TransactionTooLarge { size }
    }
    
    pub fn compute_unit_limit_exceeded(used: u64, limit: u64) -> Self {
        Self::ComputeUnitLimitExceeded { used, limit }
    }
    
    pub fn invalid_parameter_set<S: Into<String>>(msg: S) -> Self {
        Self::InvalidParameterSet(msg.into())
    }
    
    pub fn account_not_found<S: Into<String>>(account: S) -> Self {
        Self::AccountNotFound(account.into())
    }
    
    pub fn program_error<S: Into<String>>(msg: S) -> Self {
        Self::Program(msg.into())
    }
    
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Network(_) | Self::Timeout | Self::Rpc(_)
        )
    }
    
    pub fn is_recoverable(&self) -> bool {
        matches!(
            self,
            Self::InsufficientFunds 
            | Self::TransactionTooLarge { .. }
            | Self::ComputeUnitLimitExceeded { .. }
            | Self::InvalidInstruction(_)
            | Self::InvalidParameterSet(_)
        )
    }
}
