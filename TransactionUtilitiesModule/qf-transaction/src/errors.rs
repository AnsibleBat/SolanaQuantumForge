//! Error types for quantum-safe transaction operations

use thiserror::Error;

/// Result type for transaction operations
pub type TransactionResult<T> = Result<T, TransactionError>;

/// Comprehensive error types for transaction operations
#[derive(Error, Debug, Clone, PartialEq)]
pub enum TransactionError {
    /// Invalid signature provided
    #[error("Invalid signature: {reason}")]
    InvalidSignature { reason: String },

    /// Invalid key format or size
    #[error("Invalid key: {reason}")]
    InvalidKey { reason: String },

    /// Transaction building failed
    #[error("Transaction build failed: {reason}")]
    BuildFailed { reason: String },

    /// Fee estimation failed
    #[error("Fee estimation failed: {reason}")]
    FeeEstimationFailed { reason: String },

    /// Multi-signature operation failed
    #[error("Multi-signature operation failed: {reason}")]
    MultiSigFailed { reason: String },

    /// Serialization/deserialization error
    #[error("Serialization error: {reason}")]
    SerializationError { reason: String },

    /// Verification failed
    #[error("Verification failed: {reason}")]
    VerificationFailed { reason: String },

    /// Insufficient signatures for multisig
    #[error("Insufficient signatures: got {got}, need {need}")]
    InsufficientSignatures { got: usize, need: usize },

    /// Transaction too large for Solana limits
    #[error("Transaction too large: {size} bytes, limit is {limit}")]
    TransactionTooLarge { size: usize, limit: usize },

    /// Compute unit limit exceeded
    #[error("Compute unit limit exceeded: {used} CU, limit is {limit}")]
    ComputeUnitLimitExceeded { used: u32, limit: u32 },

    /// Invalid crypto mode for operation
    #[error("Invalid crypto mode: {mode:?} not supported for {operation}")]
    InvalidCryptoMode { mode: String, operation: String },

    /// Account not found or invalid
    #[error("Account error: {reason}")]
    AccountError { reason: String },

    /// Network or RPC error
    #[error("Network error: {reason}")]
    NetworkError { reason: String },

    /// Configuration error
    #[error("Configuration error: {reason}")]
    ConfigError { reason: String },

    /// Timeout error
    #[error("Operation timed out after {seconds} seconds")]
    Timeout { seconds: u64 },

    /// Nonce error
    #[error("Nonce error: {reason}")]
    NonceError { reason: String },

    /// Replay attack detected
    #[error("Replay attack detected: {reason}")]
    ReplayAttack { reason: String },

    /// Generic error from underlying libraries
    #[error("Internal error: {0}")]
    Internal(#[from] anyhow::Error),
}

impl TransactionError {
    /// Create a new invalid signature error
    pub fn invalid_signature<S: Into<String>>(reason: S) -> Self {
        Self::InvalidSignature {
            reason: reason.into(),
        }
    }

    /// Create a new invalid key error
    pub fn invalid_key<S: Into<String>>(reason: S) -> Self {
        Self::InvalidKey {
            reason: reason.into(),
        }
    }

    /// Create a new build failed error
    pub fn build_failed<S: Into<String>>(reason: S) -> Self {
        Self::BuildFailed {
            reason: reason.into(),
        }
    }

    /// Create a new fee estimation failed error
    pub fn fee_estimation_failed<S: Into<String>>(reason: S) -> Self {
        Self::FeeEstimationFailed {
            reason: reason.into(),
        }
    }

    /// Create a new multisig failed error
    pub fn multisig_failed<S: Into<String>>(reason: S) -> Self {
        Self::MultiSigFailed {
            reason: reason.into(),
        }
    }

    /// Create a new serialization error
    pub fn serialization_error<S: Into<String>>(reason: S) -> Self {
        Self::SerializationError {
            reason: reason.into(),
        }
    }

    /// Create a new verification failed error
    pub fn verification_failed<S: Into<String>>(reason: S) -> Self {
        Self::VerificationFailed {
            reason: reason.into(),
        }
    }

    /// Create a new account error
    pub fn account_error<S: Into<String>>(reason: S) -> Self {
        Self::AccountError {
            reason: reason.into(),
        }
    }

    /// Create a new network error
    pub fn network_error<S: Into<String>>(reason: S) -> Self {
        Self::NetworkError {
            reason: reason.into(),
        }
    }

    /// Create a new config error
    pub fn config_error<S: Into<String>>(reason: S) -> Self {
        Self::ConfigError {
            reason: reason.into(),
        }
    }

    /// Create a new nonce error
    pub fn nonce_error<S: Into<String>>(reason: S) -> Self {
        Self::NonceError {
            reason: reason.into(),
        }
    }

    /// Create a new replay attack error
    pub fn replay_attack<S: Into<String>>(reason: S) -> Self {
        Self::ReplayAttack {
            reason: reason.into(),
        }
    }

    /// Check if this error is retryable
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            TransactionError::NetworkError { .. }
                | TransactionError::Timeout { .. }
                | TransactionError::FeeEstimationFailed { .. }
        )
    }

    /// Check if this error is a security concern
    pub fn is_security_critical(&self) -> bool {
        matches!(
            self,
            TransactionError::InvalidSignature { .. }
                | TransactionError::VerificationFailed { .. }
                | TransactionError::ReplayAttack { .. }
                | TransactionError::InsufficientSignatures { .. }
        )
    }

    /// Get error category for logging/metrics
    pub fn category(&self) -> &'static str {
        match self {
            TransactionError::InvalidSignature { .. }
            | TransactionError::InvalidKey { .. }
            | TransactionError::VerificationFailed { .. } => "cryptography",
            TransactionError::BuildFailed { .. }
            | TransactionError::TransactionTooLarge { .. }
            | TransactionError::ComputeUnitLimitExceeded { .. } => "transaction_building",
            TransactionError::FeeEstimationFailed { .. } => "fee_estimation",
            TransactionError::MultiSigFailed { .. }
            | TransactionError::InsufficientSignatures { .. } => "multisig",
            TransactionError::SerializationError { .. } => "serialization",
            TransactionError::AccountError { .. } => "account",
            TransactionError::NetworkError { .. } => "network",
            TransactionError::ConfigError { .. }
            | TransactionError::InvalidCryptoMode { .. } => "configuration",
            TransactionError::Timeout { .. } => "timeout",
            TransactionError::NonceError { .. }
            | TransactionError::ReplayAttack { .. } => "security",
            TransactionError::Internal(_) => "internal",
        }
    }
}

// Implement conversions from common error types
impl From<borsh::io::Error> for TransactionError {
    fn from(err: borsh::io::Error) -> Self {
        Self::serialization_error(err.to_string())
    }
}

impl From<serde_json::Error> for TransactionError {
    fn from(err: serde_json::Error) -> Self {
        Self::serialization_error(err.to_string())
    }
}

impl From<solana_sdk::signature::SignerError> for TransactionError {
    fn from(err: solana_sdk::signature::SignerError) -> Self {
        Self::invalid_signature(err.to_string())
    }
}

impl From<solana_client::client_error::ClientError> for TransactionError {
    fn from(err: solana_client::client_error::ClientError) -> Self {
        Self::network_error(err.to_string())
    }
}

impl From<qf_hybrid::HybridError> for TransactionError {
    fn from(err: qf_hybrid::HybridError) -> Self {
        match err {
            qf_hybrid::HybridError::InvalidSignature { .. } => {
                Self::invalid_signature(err.to_string())
            }
            qf_hybrid::HybridError::InvalidKey { .. } => Self::invalid_key(err.to_string()),
            qf_hybrid::HybridError::SerializationError { .. } => {
                Self::serialization_error(err.to_string())
            }
            _ => Self::Internal(err.into()),
        }
    }
}

impl From<qf_account::AccountError> for TransactionError {
    fn from(err: qf_account::AccountError) -> Self {
        Self::account_error(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_creation() {
        let err = TransactionError::invalid_signature("test reason");
        assert!(matches!(err, TransactionError::InvalidSignature { .. }));
        assert!(err.is_security_critical());
        assert_eq!(err.category(), "cryptography");
    }

    #[test]
    fn test_error_retryable() {
        let network_err = TransactionError::network_error("connection failed");
        assert!(network_err.is_retryable());

        let sig_err = TransactionError::invalid_signature("bad signature");
        assert!(!sig_err.is_retryable());
    }

    #[test]
    fn test_error_categories() {
        assert_eq!(
            TransactionError::invalid_signature("test").category(),
            "cryptography"
        );
        assert_eq!(
            TransactionError::build_failed("test").category(),
            "transaction_building"
        );
        assert_eq!(
            TransactionError::network_error("test").category(),
            "network"
        );
    }

    #[test]
    fn test_insufficient_signatures() {
        let err = TransactionError::InsufficientSignatures { got: 1, need: 3 };
        assert!(err.is_security_critical());
        assert_eq!(err.category(), "multisig");
    }

    #[test]
    fn test_transaction_too_large() {
        let err = TransactionError::TransactionTooLarge {
            size: 2000,
            limit: 1232,
        };
        assert_eq!(err.category(), "transaction_building");
        assert!(!err.is_retryable());
    }
}
