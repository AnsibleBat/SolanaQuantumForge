

use crate::{ClientError, ClientResult, DEFAULT_RPC_TIMEOUT, DEFAULT_CACHE_TTL, DEFAULT_MAX_CONCURRENT_REQUESTS, DEFAULT_RATE_LIMIT};
use serde::{Deserialize, Serialize};
use solana_sdk::commitment_config::CommitmentConfig;
use std::time::Duration;


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    
    pub endpoints: Vec<RpcEndpoint>,
    
    pub load_balancing: LoadBalancingStrategy,
    
    pub connection_pool: ConnectionPoolConfig,
    
    pub cache: CacheConfig,
    
    pub rate_limiting: RateLimitConfig,
    
    pub retry: RetryConfig,
    
    pub monitoring: MonitoringConfig,
    
    pub security: SecurityConfig,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            endpoints: vec![RpcEndpoint::mainnet()],
            load_balancing: LoadBalancingStrategy::RoundRobin,
            connection_pool: ConnectionPoolConfig::default(),
            cache: CacheConfig::default(),
            rate_limiting: RateLimitConfig::default(),
            retry: RetryConfig::default(),
            monitoring: MonitoringConfig::default(),
            security: SecurityConfig::default(),
        }
    }
}

impl ClientConfig {
    
    pub fn mainnet() -> Self {
        Self {
            endpoints: vec![
                RpcEndpoint::new("https:
                RpcEndpoint::new("https:
                RpcEndpoint::new("https:
            ],
            ..Default::default()
        }
    }

    
    pub fn devnet() -> Self {
        Self {
            endpoints: vec![
                RpcEndpoint::new("https:
                RpcEndpoint::new("https:
            ],
            ..Default::default()
        }
    }

    
    pub fn testnet() -> Self {
        Self {
            endpoints: vec![
                RpcEndpoint::new("https:
                RpcEndpoint::new("https:
            ],
            ..Default::default()
        }
    }

    
    pub fn localhost() -> Self {
        Self {
            endpoints: vec![RpcEndpoint::new("http:
            cache: CacheConfig {
                enabled: false, 
                ..Default::default()
            },
            ..Default::default()
        }
    }

    
    pub fn high_performance() -> Self {
        Self {
            connection_pool: ConnectionPoolConfig {
                max_connections_per_endpoint: 50,
                max_idle_connections: 25,
                connection_timeout: Duration::from_secs(5),
                idle_timeout: Duration::from_secs(30),
                keep_alive: true,
            },
            cache: CacheConfig {
                enabled: true,
                max_size: 10000,
                ttl: Duration::from_secs(60), 
                cleanup_interval: Duration::from_secs(30),
            },
            rate_limiting: RateLimitConfig {
                requests_per_second: 1000, 
                burst_size: 100,
                enabled: true,
            },
            monitoring: MonitoringConfig {
                enabled: true,
                metrics_interval: Duration::from_secs(10),
                performance_tracking: true,
                detailed_logging: false, 
            },
            ..Default::default()
        }
    }

    
    pub fn validate(&self) -> ClientResult<()> {
        if self.endpoints.is_empty() {
            return Err(ClientError::ConfigError("No RPC endpoints configured".to_string()));
        }

        for endpoint in &self.endpoints {
            endpoint.validate()?;
        }

        self.connection_pool.validate()?;
        self.cache.validate()?;
        self.rate_limiting.validate()?;
        self.retry.validate()?;

        Ok(())
    }

    
    pub fn primary_endpoint(&self) -> Option<&RpcEndpoint> {
        self.endpoints.iter().max_by_key(|e| e.priority)
    }

    
    pub fn healthy_endpoints(&self) -> Vec<&RpcEndpoint> {
        let mut endpoints: Vec<_> = self.endpoints.iter()
            .filter(|e| e.healthy)
            .collect();
        endpoints.sort_by_key(|e| std::cmp::Reverse(e.priority));
        endpoints
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcEndpoint {
    
    pub url: String,
    
    pub priority: u8,
    
    pub healthy: bool,
    
    pub commitment: CommitmentConfig,
    
    pub timeout: Duration,
    
    pub rate_limit: Option<u32>,
    
    pub auth_token: Option<String>,
    
    pub headers: std::collections::HashMap<String, String>,
}

impl RpcEndpoint {
    
    pub fn new(url: impl Into<String>, priority: u8) -> Self {
        Self {
            url: url.into(),
            priority,
            healthy: true,
            commitment: CommitmentConfig::confirmed(),
            timeout: Duration::from_secs(DEFAULT_RPC_TIMEOUT),
            rate_limit: None,
            auth_token: None,
            headers: std::collections::HashMap::new(),
        }
    }

    
    pub fn mainnet() -> Self {
        Self::new("https:
    }

    
    pub fn devnet() -> Self {
        Self::new("https:
    }

    
    pub fn testnet() -> Self {
        Self::new("https:
    }

    
    pub fn localhost() -> Self {
        Self::new("http:
    }

    
    pub fn with_commitment(mut self, commitment: CommitmentConfig) -> Self {
        self.commitment = commitment;
        self
    }

    
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    
    pub fn with_rate_limit(mut self, rate_limit: u32) -> Self {
        self.rate_limit = Some(rate_limit);
        self
    }

    
    pub fn with_auth_token(mut self, token: impl Into<String>) -> Self {
        self.auth_token = Some(token.into());
        self
    }

    
    pub fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(key.into(), value.into());
        self
    }

    
    pub fn validate(&self) -> ClientResult<()> {
        if self.url.is_empty() {
            return Err(ClientError::ConfigError("Endpoint URL cannot be empty".to_string()));
        }

        
        if !self.url.starts_with("http:
            return Err(ClientError::ConfigError(
                format!("Invalid endpoint URL: {}", self.url)
            ));
        }

        if self.timeout.as_secs() == 0 {
            return Err(ClientError::ConfigError("Endpoint timeout cannot be zero".to_string()));
        }

        Ok(())
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoadBalancingStrategy {
    
    RoundRobin,
    
    Priority,
    
    Random,
    
    LeastConnections,
    
    ResponseTime,
    
    WeightedRoundRobin,
}

impl Default for LoadBalancingStrategy {
    fn default() -> Self {
        LoadBalancingStrategy::Priority
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionPoolConfig {
    
    pub max_connections_per_endpoint: usize,
    
    pub max_idle_connections: usize,
    
    pub connection_timeout: Duration,
    
    pub idle_timeout: Duration,
    
    pub keep_alive: bool,
}

impl Default for ConnectionPoolConfig {
    fn default() -> Self {
        Self {
            max_connections_per_endpoint: 10,
            max_idle_connections: 5,
            connection_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            keep_alive: true,
        }
    }
}

impl ConnectionPoolConfig {
    
    pub fn validate(&self) -> ClientResult<()> {
        if self.max_connections_per_endpoint == 0 {
            return Err(ClientError::ConfigError("max_connections_per_endpoint cannot be zero".to_string()));
        }

        if self.max_idle_connections > self.max_connections_per_endpoint {
            return Err(ClientError::ConfigError("max_idle_connections cannot exceed max_connections_per_endpoint".to_string()));
        }

        Ok(())
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheConfig {
    
    pub enabled: bool,
    
    pub max_size: usize,
    
    pub ttl: Duration,
    
    pub cleanup_interval: Duration,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_size: 1000,
            ttl: Duration::from_secs(DEFAULT_CACHE_TTL),
            cleanup_interval: Duration::from_secs(60),
        }
    }
}

impl CacheConfig {
    
    pub fn validate(&self) -> ClientResult<()> {
        if self.enabled && self.max_size == 0 {
            return Err(ClientError::ConfigError("Cache max_size cannot be zero when enabled".to_string()));
        }

        Ok(())
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    
    pub enabled: bool,
    
    pub requests_per_second: u32,
    
    pub burst_size: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            requests_per_second: DEFAULT_RATE_LIMIT,
            burst_size: 10,
        }
    }
}

impl RateLimitConfig {
    
    pub fn validate(&self) -> ClientResult<()> {
        if self.enabled && self.requests_per_second == 0 {
            return Err(ClientError::ConfigError("requests_per_second cannot be zero when enabled".to_string()));
        }

        if self.enabled && self.burst_size == 0 {
            return Err(ClientError::ConfigError("burst_size cannot be zero when enabled".to_string()));
        }

        Ok(())
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryConfig {
    
    pub enabled: bool,
    
    pub max_attempts: u32,
    
    pub initial_delay: Duration,
    
    pub max_delay: Duration,
    
    pub backoff_multiplier: f64,
    
    pub jitter: f64,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_attempts: 3,
            initial_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(30),
            backoff_multiplier: 2.0,
            jitter: 0.1,
        }
    }
}

impl RetryConfig {
    
    pub fn validate(&self) -> ClientResult<()> {
        if self.enabled && self.max_attempts == 0 {
            return Err(ClientError::ConfigError("max_attempts cannot be zero when enabled".to_string()));
        }

        if self.backoff_multiplier <= 1.0 {
            return Err(ClientError::ConfigError("backoff_multiplier must be greater than 1.0".to_string()));
        }

        if !(0.0..=1.0).contains(&self.jitter) {
            return Err(ClientError::ConfigError("jitter must be between 0.0 and 1.0".to_string()));
        }

        Ok(())
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitoringConfig {
    
    pub enabled: bool,
    
    pub metrics_interval: Duration,
    
    pub performance_tracking: bool,
    
    pub detailed_logging: bool,
    
    pub health_check_interval: Duration,
}

impl Default for MonitoringConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            metrics_interval: Duration::from_secs(30),
            performance_tracking: true,
            detailed_logging: true,
            health_check_interval: Duration::from_secs(60),
        }
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    
    pub verify_tls: bool,
    
    pub tls_versions: Vec<String>,
    
    pub sign_requests: bool,
    
    pub api_key: Option<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            verify_tls: true,
            tls_versions: vec!["1.2".to_string(), "1.3".to_string()],
            sign_requests: false,
            api_key: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = ClientConfig::default();
        assert!(config.validate().is_ok());
        assert!(!config.endpoints.is_empty());
    }

    #[test]
    fn test_network_configs() {
        let mainnet = ClientConfig::mainnet();
        assert!(mainnet.validate().is_ok());
        assert!(mainnet.endpoints[0].url.contains("mainnet"));

        let devnet = ClientConfig::devnet();
        assert!(devnet.validate().is_ok());
        assert!(devnet.endpoints[0].url.contains("devnet"));

        let testnet = ClientConfig::testnet();
        assert!(testnet.validate().is_ok());
        assert!(testnet.endpoints[0].url.contains("testnet"));

        let localhost = ClientConfig::localhost();
        assert!(localhost.validate().is_ok());
        assert!(localhost.endpoints[0].url.contains("127.0.0.1"));
    }

    #[test]
    fn test_high_performance_config() {
        let config = ClientConfig::high_performance();
        assert!(config.validate().is_ok());
        assert_eq!(config.connection_pool.max_connections_per_endpoint, 50);
        assert_eq!(config.rate_limiting.requests_per_second, 1000);
        assert!(config.cache.enabled);
    }

    #[test]
    fn test_endpoint_validation() {
        let valid_endpoint = RpcEndpoint::new("https:
        assert!(valid_endpoint.validate().is_ok());

        let invalid_endpoint = RpcEndpoint::new("", 100);
        assert!(invalid_endpoint.validate().is_err());

        let invalid_url = RpcEndpoint::new("not-a-url", 100);
        assert!(invalid_url.validate().is_err());
    }

    #[test]
    fn test_endpoint_builder() {
        let endpoint = RpcEndpoint::mainnet()
            .with_commitment(CommitmentConfig::finalized())
            .with_timeout(Duration::from_secs(60))
            .with_rate_limit(50)
            .with_auth_token("test-token")
            .with_header("X-Custom", "value");

        assert_eq!(endpoint.commitment, CommitmentConfig::finalized());
        assert_eq!(endpoint.timeout, Duration::from_secs(60));
        assert_eq!(endpoint.rate_limit, Some(50));
        assert_eq!(endpoint.auth_token, Some("test-token".to_string()));
        assert_eq!(endpoint.headers.get("X-Custom"), Some(&"value".to_string()));
    }

    #[test]
    fn test_config_validation() {
        let mut config = ClientConfig::default();
        config.endpoints.clear();
        assert!(config.validate().is_err());

        config.endpoints.push(RpcEndpoint::new("", 100));
        assert!(config.validate().is_err());

        config.endpoints[0] = RpcEndpoint::mainnet();
        config.connection_pool.max_connections_per_endpoint = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_healthy_endpoints() {
        let mut config = ClientConfig::default();
        config.endpoints = vec![
            RpcEndpoint::new("https:
            RpcEndpoint::new("https:
            RpcEndpoint::new("https:
        ];
        config.endpoints[1].healthy = false;

        let healthy = config.healthy_endpoints();
        assert_eq!(healthy.len(), 2);
        assert_eq!(healthy[0].priority, 100);
        assert_eq!(healthy[1].priority, 80);
    }

    #[test]
    fn test_load_balancing_strategies() {
        assert_eq!(LoadBalancingStrategy::default(), LoadBalancingStrategy::Priority);
    }

    #[test]
    fn test_retry_config_validation() {
        let mut config = RetryConfig::default();
        config.backoff_multiplier = 0.5;
        assert!(config.validate().is_err());

        config.backoff_multiplier = 2.0;
        config.jitter = 1.5;
        assert!(config.validate().is_err());

        config.jitter = 0.1;
        assert!(config.validate().is_ok());
    }
}
