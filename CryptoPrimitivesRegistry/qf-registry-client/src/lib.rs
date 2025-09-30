


































#![deny(missing_docs)]
#![warn(clippy::all)]
#![warn(rust_2018_idioms)]

pub mod cache;
pub mod client;
pub mod config;
pub mod connection_pool;
pub mod error;
pub mod monitoring;
pub mod rate_limit;

pub use client::RegistryClient;
pub use config::{ClientConfig, RpcEndpoint, LoadBalancingStrategy};
pub use error::{ClientError, ClientResult};


pub use qf_registry::{AlgoId, SecurityLevel, RegistryConfig as RegistryConfigData};
pub use qf_registry_bpf::{
    instructions::*,
    state::{RegistryConfig, AlgorithmInfo},
};


pub const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");


pub const DEFAULT_RPC_TIMEOUT: u64 = 30;


pub const DEFAULT_CACHE_TTL: u64 = 300; 


pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 100;


pub const DEFAULT_RATE_LIMIT: u32 = 100;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version() {
        assert!(!CLIENT_VERSION.is_empty());
    }

    #[test]
    fn test_constants() {
        assert!(DEFAULT_RPC_TIMEOUT > 0);
        assert!(DEFAULT_CACHE_TTL > 0);
        assert!(DEFAULT_MAX_CONCURRENT_REQUESTS > 0);
        assert!(DEFAULT_RATE_LIMIT > 0);
    }
}
