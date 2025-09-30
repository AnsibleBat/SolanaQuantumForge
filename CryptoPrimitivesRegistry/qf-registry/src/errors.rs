use thiserror::Error;

pub type RegistryResult<T> = Result<T, RegistryError>;

#[derive(Error, Debug, Clone, PartialEq)]
pub enum RegistryError {
    
    #[error("Algorithm not found: {0}")]
    AlgorithmNotFound(String),
    
    #[error("Invalid algorithm ID: {0}")]
    InvalidAlgorithmId(String),
    
    #[error("Algorithm already registered: {0}")]
    AlgorithmAlreadyRegistered(String),

    #[error("Invalid algorithm metadata: {0}")]
    InvalidMetadata(String),
    
    #[error("Security level {0} is below minimum required level {1}")]
    SecurityLevelTooLow(u8, u8),

    
    #[error("Registry is full (max {0} algorithms)")]
    RegistryFull(usize),

    #[error("Configuration error: {0}")]
    ConfigError(String),

    #[error("Plugin error: {0}")]
    PluginError(String),
    
    #[error("Plugin not found: {0}")]
    PluginNotFound(String),

    
    #[error("Plugin validation failed: {0}")]
    PluginValidationFailed(String),

    
    #[error("Plugin signature verification failed: {0}")]
    PluginSignatureInvalid(String),

    
    #[error("Plugin loading failed: {0}")]
    PluginLoadFailed(String),

    
    #[error("Cryptographic operation failed: {0}")]
    CryptoError(String),

    
    #[error("Key generation failed: {0}")]
    KeyGenerationFailed(String),

    
    #[error("Signing failed: {0}")]
    SigningFailed(String),

    
    #[error("Signature verification failed: {0}")]
    VerificationFailed(String),

    
    #[error("Key encapsulation failed: {0}")]
    EncapsulationFailed(String),

    
    #[error("Key decapsulation failed: {0}")]
    DecapsulationFailed(String),

    
    #[error("Invalid key format: {0}")]
    InvalidKeyFormat(String),

    
    #[error("Invalid signature format: {0}")]
    InvalidSignatureFormat(String),

    
    #[error("Invalid ciphertext format: {0}")]
    InvalidCiphertextFormat(String),

    
    #[error("Serialization error: {0}")]
    SerializationError(String),

    
    #[error("Deserialization error: {0}")]
    DeserializationError(String),

    
    #[error("IO error: {0}")]
    IoError(String),

    
    #[error("Thread safety violation: {0}")]
    ThreadSafetyViolation(String),

    
    #[error("Registry not initialized")]
    RegistryNotInitialized,

    
    #[error("Registry already initialized")]
    RegistryAlreadyInitialized,

    
    #[error("Unsupported operation: {0}")]
    UnsupportedOperation(String),

    
    #[error("Internal error: {0}")]
    InternalError(String),
}

impl From<std::io::Error> for RegistryError {
    fn from(error: std::io::Error) -> Self {
        RegistryError::IoError(error.to_string())
    }
}

impl From<toml::de::Error> for RegistryError {
    fn from(error: toml::de::Error) -> Self {
        RegistryError::ConfigError(error.to_string())
    }
}

impl From<borsh::io::Error> for RegistryError {
    fn from(error: borsh::io::Error) -> Self {
        RegistryError::SerializationError(error.to_string())
    }
}

impl From<serde_json::Error> for RegistryError {
    fn from(error: serde_json::Error) -> Self {
        RegistryError::SerializationError(error.to_string())
    }
}

#[cfg(feature = "plugin-support")]
impl From<libloading::Error> for RegistryError {
    fn from(error: libloading::Error) -> Self {
        RegistryError::PluginLoadFailed(error.to_string())
    }
}

#[derive(Debug, Clone)]
pub struct ErrorContext {
    
    pub operation: String,
    
    pub algorithm_id: Option<String>,
    
    pub plugin_name: Option<String>,
    
    pub context: Option<String>,
}

impl ErrorContext {
    
    pub fn new(operation: impl Into<String>) -> Self {
        Self {
            operation: operation.into(),
            algorithm_id: None,
            plugin_name: None,
            context: None,
        }
    }

    
    pub fn with_algorithm(mut self, algorithm_id: impl Into<String>) -> Self {
        self.algorithm_id = Some(algorithm_id.into());
        self
    }

    
    pub fn with_plugin(mut self, plugin_name: impl Into<String>) -> Self {
        self.plugin_name = Some(plugin_name.into());
        self
    }

    
    pub fn with_context(mut self, context: impl Into<String>) -> Self {
        self.context = Some(context.into());
        self
    }
}

#[derive(Debug, Clone)]
pub struct ContextualError {
    
    pub error: RegistryError,
    
    pub context: ErrorContext,
}

impl ContextualError {
    
    pub fn new(error: RegistryError, context: ErrorContext) -> Self {
        Self { error, context }
    }
}

impl std::fmt::Display for ContextualError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.error)?;
        
        write!(f, " (operation: {})", self.context.operation)?;
        
        if let Some(algo_id) = &self.context.algorithm_id {
            write!(f, " (algorithm: {})", algo_id)?;
        }
        
        if let Some(plugin) = &self.context.plugin_name {
            write!(f, " (plugin: {})", plugin)?;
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

impl<T> ErrorContextExt<T> for RegistryResult<T> {
    fn with_context(self, context: ErrorContext) -> Result<T, ContextualError> {
        self.map_err(|error| ContextualError::new(error, context))
    }
}

#[macro_export]
macro_rules! error_context {
    ($operation:expr) => {
        $crate::errors::ErrorContext::new($operation)
    };
    ($operation:expr, algorithm = $algo:expr) => {
        $crate::errors::ErrorContext::new($operation).with_algorithm($algo)
    };
    ($operation:expr, plugin = $plugin:expr) => {
        $crate::errors::ErrorContext::new($operation).with_plugin($plugin)
    };
    ($operation:expr, context = $context:expr) => {
        $crate::errors::ErrorContext::new($operation).with_context($context)
    };
    ($operation:expr, algorithm = $algo:expr, context = $context:expr) => {
        $crate::errors::ErrorContext::new($operation)
            .with_algorithm($algo)
            .with_context($context)
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let error = RegistryError::AlgorithmNotFound("Dilithium2".to_string());
        assert_eq!(error.to_string(), "Algorithm not found: Dilithium2");
    }

    #[test]
    fn test_error_context() {
        let context = ErrorContext::new("register_algorithm")
            .with_algorithm("Dilithium2")
            .with_context("during initialization");
        
        assert_eq!(context.operation, "register_algorithm");
        assert_eq!(context.algorithm_id, Some("Dilithium2".to_string()));
        assert_eq!(context.context, Some("during initialization".to_string()));
    }

    #[test]
    fn test_contextual_error() {
        let error = RegistryError::AlgorithmNotFound("Dilithium2".to_string());
        let context = ErrorContext::new("get_algorithm").with_algorithm("Dilithium2");
        let contextual = ContextualError::new(error, context);
        
        let display = contextual.to_string();
        assert!(display.contains("Algorithm not found: Dilithium2"));
        assert!(display.contains("operation: get_algorithm"));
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
        let io_error = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
        let registry_error: RegistryError = io_error.into();
        assert!(matches!(registry_error, RegistryError::IoError(_)));
    }
}
