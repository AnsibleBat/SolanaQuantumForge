

use thiserror::Error;
use solana_client::client_error::ClientError as SolanaClientError;
use solana_sdk::transport::TransportError;


pub type ClientResult<T> = Result<T, ClientError>;


#[derive(Error, Debug)]
pub enum ClientError {
    
    #[error("RPC client error: {0}")]
    RpcError(#[from] SolanaClientError),

    
    #[error("Transport error: {0}")]
    TransportError(#[from] TransportError),

    
    #[error("Registry error: {0}")]
    RegistryError(#[from] qf_registry::RegistryError),

    
    #[error("Connection pool error: {0}")]
    ConnectionPoolError(String),

    
    #[error("Cache error: {0}")]
    CacheError(String),

    
    #[error("Rate limit exceeded: {0}")]
    RateLimitExceeded(String),

    
    #[error("Operation timed out: {0}")]
    Timeout(String),

    
    #[error("Configuration error: {0}")]
    ConfigError(String),

    
    #[error("Serialization error: {0}")]
    SerializationError(String),

    
    #[error("Deserialization error: {0}")]
    DeserializationError(String),

    
    #[error("Invalid response: {0}")]
    InvalidResponse(String),

    
    #[error("Network error: {0}")]
    NetworkError(String),

    
    #[error("Authentication error: {0}")]
    AuthenticationError(String),

    
    #[error("Permission denied: {0}")]
    PermissionDenied(String),

    
    #[error("Resource not found: {0}")]
    NotFound(String),

    
    #[error("Service unavailable: {0}")]
    ServiceUnavailable(String),

    
    #[error("Too many requests: {0}")]
    TooManyRequests(String),

    
    #[error("Invalid argument: {0}")]
    InvalidArgument(String),

    
    #[error("Internal error: {0}")]
    InternalError(String),

    
    #[error("Custom error: {0}")]
    Custom(String),
}

impl From<reqwest::Error> for ClientError {
    fn from(error: reqwest::Error) -> Self {
        if error.is_timeout() {
            ClientError::Timeout(error.to_string())
        } else if error.is_connect() {
            ClientError::NetworkError(error.to_string())
        } else if error.is_request() {
            ClientError::InvalidArgument(error.to_string())
        } else {
            ClientError::NetworkError(error.to_string())
        }
    }
}

impl From<serde_json::Error> for ClientError {
    fn from(error: serde_json::Error) -> Self {
        ClientError::SerializationError(error.to_string())
    }
}

impl From<borsh::io::Error> for ClientError {
    fn from(error: borsh::io::Error) -> Self {
        ClientError::SerializationError(error.to_string())
    }
}

impl From<tokio::time::error::Elapsed> for ClientError {
    fn from(error: tokio::time::error::Elapsed) -> Self {
        ClientError::Timeout(error.to_string())
    }
}


#[derive(Debug, Clone)]
pub struct ErrorContext {
    
    pub operation: String,
    
    pub endpoint: Option<String>,
    
    pub algorithm_id: Option<String>,
    
    pub request_id: Option<String>,
    
    pub context: Option<String>,
    
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

impl ErrorContext {
    
    pub fn new(operation: impl Into<String>) -> Self {
        Self {
            operation: operation.into(),
            endpoint: None,
            algorithm_id: None,
            request_id: None,
            context: None,
            timestamp: chrono::Utc::now(),
        }
    }

    
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(endpoint.into());
        self
    }

    
    pub fn with_algorithm(mut self, algorithm_id: impl Into<String>) -> Self {
        self.algorithm_id = Some(algorithm_id.into());
        self
    }

    
    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.request_id = Some(request_id.into());
        self
    }

    
    pub fn with_context(mut self, context: impl Into<String>) -> Self {
        self.context = Some(context.into());
        self
    }
}


#[derive(Debug)]
pub struct ContextualError {
    
    pub error: ClientError,
    
    pub context: ErrorContext,
}

impl ContextualError {
    
    pub fn new(error: ClientError, context: ErrorContext) -> Self {
        Self { error, context }
    }
}

impl std::fmt::Display for ContextualError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.error)?;
        
        write!(f, " (operation: {})", self.context.operation)?;
        
        if let Some(endpoint) = &self.context.endpoint {
            write!(f, " (endpoint: {})", endpoint)?;
        }
        
        if let Some(algo_id) = &self.context.algorithm_id {
            write!(f, " (algorithm: {})", algo_id)?;
        }
        
        if let Some(request_id) = &self.context.request_id {
            write!(f, " (request_id: {})", request_id)?;
        }
        
        if let Some(context) = &self.context.context {
            write!(f, " (context: {})", context)?;
        }
        
        Ok(())
    }
}

impl std::error::Error for ContextualError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}


pub trait ErrorContextExt<T> {
    
    fn with_context(self, context: ErrorContext) -> Result<T, ContextualError>;
}

impl<T> ErrorContextExt<T> for ClientResult<T> {
    fn with_context(self, context: ErrorContext) -> Result<T, ContextualError> {
        self.map_err(|error| ContextualError::new(error, context))
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorClass {
    
    Transient,
    
    Permanent,
    
    RateLimit,
    
    Authentication,
    
    Configuration,
}

impl ClientError {
    
    pub fn classify(&self) -> ErrorClass {
        match self {
            ClientError::RpcError(e) => {
                
                match e {
                    SolanaClientError::Reqwest(req_err) => {
                        if req_err.is_timeout() || req_err.is_connect() {
                            ErrorClass::Transient
                        } else {
                            ErrorClass::Permanent
                        }
                    }
                    _ => ErrorClass::Transient,
                }
            }
            ClientError::TransportError(_) => ErrorClass::Transient,
            ClientError::ConnectionPoolError(_) => ErrorClass::Transient,
            ClientError::RateLimitExceeded(_) => ErrorClass::RateLimit,
            ClientError::TooManyRequests(_) => ErrorClass::RateLimit,
            ClientError::Timeout(_) => ErrorClass::Transient,
            ClientError::NetworkError(_) => ErrorClass::Transient,
            ClientError::ServiceUnavailable(_) => ErrorClass::Transient,
            ClientError::AuthenticationError(_) => ErrorClass::Authentication,
            ClientError::PermissionDenied(_) => ErrorClass::Authentication,
            ClientError::ConfigError(_) => ErrorClass::Configuration,
            ClientError::InvalidArgument(_) => ErrorClass::Permanent,
            ClientError::NotFound(_) => ErrorClass::Permanent,
            ClientError::SerializationError(_) => ErrorClass::Permanent,
            ClientError::DeserializationError(_) => ErrorClass::Permanent,
            ClientError::InvalidResponse(_) => ErrorClass::Permanent,
            ClientError::RegistryError(_) => ErrorClass::Permanent,
            ClientError::CacheError(_) => ErrorClass::Transient,
            ClientError::InternalError(_) => ErrorClass::Transient,
            ClientError::Custom(_) => ErrorClass::Permanent,
        }
    }

    
    pub fn is_retryable(&self) -> bool {
        matches!(self.classify(), ErrorClass::Transient | ErrorClass::RateLimit)
    }

    
    pub fn retry_delay_ms(&self) -> Option<u64> {
        match self.classify() {
            ErrorClass::Transient => Some(1000), 
            ErrorClass::RateLimit => Some(5000), 
            _ => None,
        }
    }
}


#[macro_export]
macro_rules! error_context {
    ($operation:expr) => {
        $crate::error::ErrorContext::new($operation)
    };
    ($operation:expr, endpoint = $endpoint:expr) => {
        $crate::error::ErrorContext::new($operation).with_endpoint($endpoint)
    };
    ($operation:expr, algorithm = $algo:expr) => {
        $crate::error::ErrorContext::new($operation).with_algorithm($algo)
    };
    ($operation:expr, request_id = $req_id:expr) => {
        $crate::error::ErrorContext::new($operation).with_request_id($req_id)
    };
    ($operation:expr, context = $context:expr) => {
        $crate::error::ErrorContext::new($operation).with_context($context)
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_classification() {
        let timeout_error = ClientError::Timeout("test timeout".to_string());
        assert_eq!(timeout_error.classify(), ErrorClass::Transient);
        assert!(timeout_error.is_retryable());

        let rate_limit_error = ClientError::RateLimitExceeded("test rate limit".to_string());
        assert_eq!(rate_limit_error.classify(), ErrorClass::RateLimit);
        assert!(rate_limit_error.is_retryable());

        let auth_error = ClientError::AuthenticationError("test auth".to_string());
        assert_eq!(auth_error.classify(), ErrorClass::Authentication);
        assert!(!auth_error.is_retryable());

        let invalid_arg_error = ClientError::InvalidArgument("test invalid".to_string());
        assert_eq!(invalid_arg_error.classify(), ErrorClass::Permanent);
        assert!(!invalid_arg_error.is_retryable());
    }

    #[test]
    fn test_retry_delay() {
        let timeout_error = ClientError::Timeout("test".to_string());
        assert_eq!(timeout_error.retry_delay_ms(), Some(1000));

        let rate_limit_error = ClientError::RateLimitExceeded("test".to_string());
        assert_eq!(rate_limit_error.retry_delay_ms(), Some(5000));

        let permanent_error = ClientError::InvalidArgument("test".to_string());
        assert_eq!(permanent_error.retry_delay_ms(), None);
    }

    #[test]
    fn test_error_context() {
        let context = ErrorContext::new("test_operation")
            .with_endpoint("https:
            .with_algorithm("Dilithium2")
            .with_request_id("req_123")
            .with_context("additional info");
        
        assert_eq!(context.operation, "test_operation");
        assert_eq!(context.endpoint, Some("https:
        assert_eq!(context.algorithm_id, Some("Dilithium2".to_string()));
        assert_eq!(context.request_id, Some("req_123".to_string()));
        assert_eq!(context.context, Some("additional info".to_string()));
    }

    #[test]
    fn test_contextual_error() {
        let error = ClientError::Timeout("test timeout".to_string());
        let context = ErrorContext::new("validate_algorithm").with_algorithm("Dilithium2");
        let contextual = ContextualError::new(error, context);
        
        let display = contextual.to_string();
        assert!(display.contains("test timeout"));
        assert!(display.contains("operation: validate_algorithm"));
        assert!(display.contains("algorithm: Dilithium2"));
    }

    #[test]
    fn test_error_context_macro() {
        let context = error_context!("test_operation");
        assert_eq!(context.operation, "test_operation");
        
        let context = error_context!("test_operation", algorithm = "Dilithium2");
        assert_eq!(context.algorithm_id, Some("Dilithium2".to_string()));
    }

    #[test]
    fn test_error_conversions() {
        let reqwest_error = reqwest::Error::from(reqwest::ErrorKind::Request);
        let client_error: ClientError = reqwest_error.into();
        assert!(matches!(client_error, ClientError::InvalidArgument(_)));

        let json_error = serde_json::Error::syntax(serde_json::error::ErrorCode::InvalidNumber, 1, 1);
        let client_error: ClientError = json_error.into();
        assert!(matches!(client_error, ClientError::SerializationError(_)));
    }
}
