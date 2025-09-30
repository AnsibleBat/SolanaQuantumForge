#![deny(missing_docs)]
#![warn(clippy::all)]
#![warn(rust_2018_idioms)]

pub mod config;
pub mod constants;
pub mod errors;
pub mod interop;
pub mod plugins;
pub mod registry;
pub mod serialize;
pub mod traits;

pub use config::{RegistryConfig, AlgorithmConfig};
pub use constants::{AlgoId, AlgorithmMetadata, SecurityLevel};
pub use errors::{RegistryError, RegistryResult};
pub use registry::CryptoRegistry;
pub use traits::{QuantumSafeSigner, QuantumSafeKEM, QuantumSafeTrait, CryptoOperation};

#[cfg(feature = "plugin-support")]
pub use plugins::{PluginManager, PluginMetadata};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const DEFAULT_CONFIG_FILE: &str = "crypto_registry.toml";

pub const MAX_REGISTERED_ALGORITHMS: usize = 256;

pub const MAX_PLUGIN_SIZE: usize = 10 * 1024 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version() {
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn test_constants() {
        assert!(MAX_REGISTERED_ALGORITHMS > 0);
        assert!(MAX_PLUGIN_SIZE > 0);
        assert!(!DEFAULT_CONFIG_FILE.is_empty());
    }
}
