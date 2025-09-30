use crate::cache::{RegistryCache, CacheStats};
use crate::config::{ClientConfig, LoadBalancingStrategy};
use crate::connection_pool::{ConnectionPool, PoolStats};
use crate::error::{ClientError, ClientResult};
use crate::monitoring::{MonitoringService, HealthStatus};
use crate::rate_limit::{EndpointRateLimiter, RateLimitResult};

use qf_registry::constants::AlgoId;
use qf_registry::traits::{QuantumSafeSigner, QuantumSafeKEM};
use qf_registry_bpf::constants::RegistryOperation;
use qf_registry_bpf::instructions::{RegistryInstruction, QueryType, AlgorithmConfig};
use qf_registry_bpf::state::{RegistryConfig as OnChainRegistryConfig, AlgorithmInfo};

use solana_client::rpc_client::RpcClient;
use solana_sdk::{
    account::Account,
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{Keypair, Signature},
    signer::Signer,
    transaction::Transaction,
};

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{RwLock, Semaphore};
use tracing::{debug, error, info, instrument, warn};

#[derive(Debug)]
pub struct RegistryClient {
    config: ClientConfig,
    connection_pool: ConnectionPool,
    cache: RegistryCache,
    rate_limiter: EndpointRateLimiter,
    monitoring: MonitoringService,
    program_id: Pubkey,
    registry_account: Pubkey,
    authority: Arc<Keypair>,
    request_semaphore: Arc<Semaphore>,
}

#[derive(Debug, Clone)]
pub struct QueryResult<T> {
    pub data: T,
    pub cached: bool,
    pub response_time: Duration,
    pub endpoint: String,
}

#[derive(Debug, Clone)]
pub struct AlgorithmQueryResult {
    pub algorithm_info: AlgorithmInfo,
    pub enabled: bool,
    pub usage_stats: UsageStats,
}

#[derive(Debug, Clone)]
pub struct UsageStats {
    pub total_operations: u64,
    pub successful_operations: u64,
    pub failed_operations: u64,
    pub last_used: Option<i64>,
    pub average_compute_units: u32,
}

#[derive(Debug, Clone)]
pub struct RegistryStats {
    pub total_algorithms: u32,
    pub enabled_algorithms: u32,
    pub total_operations: u64,
    pub cache_stats: CacheStats,
    pub pool_stats: PoolStats,
    pub health_status: HealthStatus,
}

#[derive(Debug, Clone)]
pub struct BatchQueryRequest {
    pub algorithm_ids: Vec<AlgoId>,
    pub query_type: QueryType,
    pub include_usage_stats: bool,
}

#[derive(Debug, Clone)]
pub struct BatchQueryResponse {
    pub results: HashMap<AlgoId, AlgorithmQueryResult>,
    pub failed_queries: Vec<(AlgoId, String)>,
    pub total_response_time: Duration,
}

impl RegistryClient {
    pub async fn new(config: ClientConfig, program_id: Pubkey, authority: Keypair) -> ClientResult<Self> {
        let connection_pool = ConnectionPool::new(config.connection_pool.clone()).await?;
        let cache = RegistryCache::new(config.cache.clone());
        let rate_limiter = EndpointRateLimiter::new(config.rate_limit.clone());
        let monitoring = MonitoringService::new(config.monitoring.clone())?;
        
        let registry_account = Self::derive_registry_account(&program_id)?;
        
        let max_concurrent_requests = config.connection_pool.max_connections_per_endpoint as usize;
        let request_semaphore = Arc::new(Semaphore::new(max_concurrent_requests));

        let client = Self {
            config,
            connection_pool,
            cache,
            rate_limiter,
            monitoring,
            program_id,
            registry_account,
            authority: Arc::new(authority),
            request_semaphore,
        };

        client.initialize_if_needed().await?;
        
        info!("Registry client initialized successfully");
        Ok(client)
    }

    fn derive_registry_account(program_id: &Pubkey) -> ClientResult<Pubkey> {
        let (registry_account, _bump) = Pubkey::find_program_address(
            &[b"registry", b"config"],
            program_id,
        );
        Ok(registry_account)
    }

    async fn initialize_if_needed(&self) -> ClientResult<()> {
        match self.get_registry_config().await {
            Ok(_) => {
                debug!("Registry already initialized");
                Ok(())
            }
            Err(ClientError::AccountNotFound(_)) => {
                info!("Registry not found, initializing...");
                self.initialize_registry().await
            }
            Err(e) => Err(e),
        }
    }

    #[instrument(skip(self))]
    pub async fn initialize_registry(&self) -> ClientResult<Signature> {
        let start_time = Instant::now();
        let endpoint = "initialize_registry";

        self.rate_limiter.wait_for_permission(endpoint).await?;
        let _permit = self.request_semaphore.acquire().await
            .map_err(|e| ClientError::Internal(format!("Failed to acquire semaphore: {}", e)))?;

        let instruction_data = RegistryInstruction::InitializeRegistry {
            max_algorithms: 256,
            authority: self.authority.pubkey(),
            emergency_pause_enabled: true,
        };

        let instruction = Instruction::new_with_borsh(
            self.program_id,
            &instruction_data,
            vec![
                AccountMeta::new(self.registry_account, false),
                AccountMeta::new(self.authority.pubkey(), true),
                AccountMeta::new_readonly(solana_sdk::system_program::id(), false),
            ],
        );

        let result = self.send_transaction(vec![instruction], endpoint).await;
        let response_time = start_time.elapsed();
        let success = result.is_ok();

        self.monitoring.record_request(endpoint, response_time, success, 
            result.as_ref().err().map(|e| e.to_string())).await;

        result
    }

    #[instrument(skip(self))]
    pub async fn add_algorithm(&self, algorithm_id: AlgoId, config: AlgorithmConfig) -> ClientResult<Signature> {
        let start_time = Instant::now();
        let endpoint = "add_algorithm";

        self.rate_limiter.wait_for_permission(endpoint).await?;
        let _permit = self.request_semaphore.acquire().await
            .map_err(|e| ClientError::Internal(format!("Failed to acquire semaphore: {}", e)))?;

        let instruction_data = RegistryInstruction::AddAlgorithm {
            algorithm_id,
            config,
        };

        let instruction = Instruction::new_with_borsh(
            self.program_id,
            &instruction_data,
            vec![
                AccountMeta::new(self.registry_account, false),
                AccountMeta::new(self.authority.pubkey(), true),
            ],
        );

        let result = self.send_transaction(vec![instruction], endpoint).await;
        let response_time = start_time.elapsed();
        let success = result.is_ok();

        if success {
            self.cache.invalidate_algorithm(algorithm_id).await;
            self.cache.invalidate_registry_config().await;
        }

        self.monitoring.record_request(endpoint, response_time, success,
            result.as_ref().err().map(|e| e.to_string())).await;

        result
    }

    #[instrument(skip(self))]
    pub async fn remove_algorithm(&self, algorithm_id: AlgoId) -> ClientResult<Signature> {
        let start_time = Instant::now();
        let endpoint = "remove_algorithm";

        self.rate_limiter.wait_for_permission(endpoint).await?;
        let _permit = self.request_semaphore.acquire().await
            .map_err(|e| ClientError::Internal(format!("Failed to acquire semaphore: {}", e)))?;

        let instruction_data = RegistryInstruction::RemoveAlgorithm { algorithm_id };

        let instruction = Instruction::new_with_borsh(
            self.program_id,
            &instruction_data,
            vec![
                AccountMeta::new(self.registry_account, false),
                AccountMeta::new(self.authority.pubkey(), true),
            ],
        );

        let result = self.send_transaction(vec![instruction], endpoint).await;
        let response_time = start_time.elapsed();
        let success = result.is_ok();

        if success {
            self.cache.invalidate_algorithm(algorithm_id).await;
            self.cache.invalidate_registry_config().await;
        }

        self.monitoring.record_request(endpoint, response_time, success,
            result.as_ref().err().map(|e| e.to_string())).await;

        result
    }

    #[instrument(skip(self))]
    pub async fn query_algorithm(&self, algorithm_id: AlgoId) -> ClientResult<QueryResult<AlgorithmQueryResult>> {
        let start_time = Instant::now();
        let endpoint = "query_algorithm";

        if let Some(cached_result) = self.cache.get_algorithm(algorithm_id).await {
            return Ok(QueryResult {
                data: cached_result,
                cached: true,
                response_time: start_time.elapsed(),
                endpoint: endpoint.to_string(),
            });
        }

        self.rate_limiter.wait_for_permission(endpoint).await?;
        let _permit = self.request_semaphore.acquire().await
            .map_err(|e| ClientError::Internal(format!("Failed to acquire semaphore: {}", e)))?;

        let client = self.connection_pool.get_client().await?;
        let account = client.get_account(&self.registry_account)
            .map_err(|e| ClientError::RpcError(format!("Failed to get registry account: {}", e)))?;

        let registry_config = OnChainRegistryConfig::try_from_slice(&account.data)
            .map_err(|e| ClientError::Deserialization(format!("Failed to deserialize registry config: {}", e)))?;

        let algorithm_info = registry_config.get_algorithm_info(algorithm_id)
            .ok_or_else(|| ClientError::AlgorithmNotFound(algorithm_id))?;

        let enabled = registry_config.is_algorithm_enabled(algorithm_id);
        
        let usage_stats = UsageStats {
            total_operations: algorithm_info.usage_stats.total_operations,
            successful_operations: algorithm_info.usage_stats.successful_operations,
            failed_operations: algorithm_info.usage_stats.failed_operations,
            last_used: Some(algorithm_info.usage_stats.last_used),
            average_compute_units: algorithm_info.usage_stats.average_compute_units,
        };

        let result = AlgorithmQueryResult {
            algorithm_info: algorithm_info.clone(),
            enabled,
            usage_stats,
        };

        self.cache.set_algorithm(algorithm_id, result.clone()).await;

        let response_time = start_time.elapsed();
        self.monitoring.record_request(endpoint, response_time, true, None).await;

        Ok(QueryResult {
            data: result,
            cached: false,
            response_time,
            endpoint: endpoint.to_string(),
        })
    }

    #[instrument(skip(self))]
    pub async fn batch_query_algorithms(&self, request: BatchQueryRequest) -> ClientResult<BatchQueryResponse> {
        let start_time = Instant::now();
        let endpoint = "batch_query_algorithms";

        let mut results = HashMap::new();
        let mut failed_queries = Vec::new();

        let batch_size = self.config.batch_size.unwrap_or(50);
        let chunks: Vec<_> = request.algorithm_ids.chunks(batch_size).collect();

        for chunk in chunks {
            let chunk_tasks: Vec<_> = chunk.iter().map(|&algo_id| {
                let client = self.clone();
                async move {
                    match client.query_algorithm(algo_id).await {
                        Ok(result) => Ok((algo_id, result.data)),
                        Err(e) => Err((algo_id, e.to_string())),
                    }
                }
            }).collect();

            let chunk_results = futures::future::join_all(chunk_tasks).await;

            for result in chunk_results {
                match result {
                    Ok((algo_id, data)) => {
                        results.insert(algo_id, data);
                    }
                    Err((algo_id, error)) => {
                        failed_queries.push((algo_id, error));
                    }
                }
            }
        }

        let response_time = start_time.elapsed();
        let success = failed_queries.is_empty();

        self.monitoring.record_request(endpoint, response_time, success,
            if success { None } else { Some(format!("{} failed queries", failed_queries.len())) }).await;

        Ok(BatchQueryResponse {
            results,
            failed_queries,
            total_response_time: response_time,
        })
    }

    #[instrument(skip(self))]
    pub async fn get_registry_config(&self) -> ClientResult<QueryResult<OnChainRegistryConfig>> {
        let start_time = Instant::now();
        let endpoint = "get_registry_config";

        if let Some(cached_config) = self.cache.get_registry_config().await {
            return Ok(QueryResult {
                data: cached_config,
                cached: true,
                response_time: start_time.elapsed(),
                endpoint: endpoint.to_string(),
            });
        }

        self.rate_limiter.wait_for_permission(endpoint).await?;
        let _permit = self.request_semaphore.acquire().await
            .map_err(|e| ClientError::Internal(format!("Failed to acquire semaphore: {}", e)))?;

        let client = self.connection_pool.get_client().await?;
        let account = client.get_account(&self.registry_account)
            .map_err(|e| {
                if e.to_string().contains("not found") {
                    ClientError::AccountNotFound(self.registry_account)
                } else {
                    ClientError::RpcError(format!("Failed to get registry account: {}", e))
                }
            })?;

        let registry_config = OnChainRegistryConfig::try_from_slice(&account.data)
            .map_err(|e| ClientError::Deserialization(format!("Failed to deserialize registry config: {}", e)))?;

        self.cache.set_registry_config(registry_config.clone()).await;

        let response_time = start_time.elapsed();
        self.monitoring.record_request(endpoint, response_time, true, None).await;

        Ok(QueryResult {
            data: registry_config,
            cached: false,
            response_time,
            endpoint: endpoint.to_string(),
        })
    }

    #[instrument(skip(self))]
    pub async fn validate_algorithm(&self, algorithm_id: AlgoId, test_data: Vec<u8>) -> ClientResult<Signature> {
        let start_time = Instant::now();
        let endpoint = "validate_algorithm";

        self.rate_limiter.wait_for_permission(endpoint).await?;
        let _permit = self.request_semaphore.acquire().await
            .map_err(|e| ClientError::Internal(format!("Failed to acquire semaphore: {}", e)))?;

        let instruction_data = RegistryInstruction::ValidateAlgorithm {
            algorithm_id,
            test_data,
        };

        let instruction = Instruction::new_with_borsh(
            self.program_id,
            &instruction_data,
            vec![
                AccountMeta::new(self.registry_account, false),
                AccountMeta::new(self.authority.pubkey(), true),
            ],
        );

        let result = self.send_transaction(vec![instruction], endpoint).await;
        let response_time = start_time.elapsed();
        let success = result.is_ok();

        self.monitoring.record_request(endpoint, response_time, success,
            result.as_ref().err().map(|e| e.to_string())).await;

        result
    }

    async fn send_transaction(&self, instructions: Vec<Instruction>, endpoint: &str) -> ClientResult<Signature> {
        let client = self.connection_pool.get_client().await?;
        
        let recent_blockhash = client.get_latest_blockhash()
            .map_err(|e| ClientError::RpcError(format!("Failed to get recent blockhash: {}", e)))?;

        let transaction = Transaction::new_signed_with_payer(
            &instructions,
            Some(&self.authority.pubkey()),
            &[&*self.authority],
            recent_blockhash,
        );

        let signature = client.send_and_confirm_transaction(&transaction)
            .map_err(|e| ClientError::TransactionFailed(format!("Transaction failed: {}", e)))?;

        debug!("Transaction sent successfully: {}", signature);
        Ok(signature)
    }

    pub async fn get_stats(&self) -> ClientResult<RegistryStats> {
        let registry_config = self.get_registry_config().await?;
        let cache_stats = self.cache.get_stats().await;
        let pool_stats = self.connection_pool.get_stats().await;
        let health_status = self.monitoring.get_health_status().await;

        Ok(RegistryStats {
            total_algorithms: registry_config.data.total_algorithms(),
            enabled_algorithms: registry_config.data.enabled_algorithms_count(),
            total_operations: registry_config.data.total_operations(),
            cache_stats,
            pool_stats,
            health_status,
        })
    }

    pub async fn health_check(&self) -> ClientResult<HealthStatus> {
        Ok(self.monitoring.get_health_status().await)
    }

    pub async fn clear_cache(&self) -> ClientResult<()> {
        self.cache.clear().await;
        info!("Cache cleared successfully");
        Ok(())
    }

    pub async fn reset_metrics(&self) -> ClientResult<()> {
        self.monitoring.reset_metrics().await;
        info!("Metrics reset successfully");
        Ok(())
    }

    pub fn get_program_id(&self) -> Pubkey {
        self.program_id
    }

    pub fn get_registry_account(&self) -> Pubkey {
        self.registry_account
    }

    pub fn get_authority(&self) -> Pubkey {
        self.authority.pubkey()
    }
}

impl Clone for RegistryClient {
    fn clone(&self) -> Self {
        Self {
            config: self.config.clone(),
            connection_pool: self.connection_pool.clone(),
            cache: self.cache.clone(),
            rate_limiter: self.rate_limiter.clone(),
            monitoring: self.monitoring.clone(),
            program_id: self.program_id,
            registry_account: self.registry_account,
            authority: Arc::clone(&self.authority),
            request_semaphore: Arc::clone(&self.request_semaphore),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::*;
    use solana_sdk::signature::Keypair;
    use std::time::Duration;

    fn test_client_config() -> ClientConfig {
        ClientConfig {
            connection_pool: ConnectionPoolConfig {
                max_connections_per_endpoint: 10,
                connection_timeout: Duration::from_secs(30),
                idle_timeout: Duration::from_secs(300),
                health_check_interval: Duration::from_secs(60),
                retry_attempts: 3,
                endpoints: vec![
                    RpcEndpoint {
                        url: "http://localhost:8899".to_string(),
                        weight: 1.0,
                        priority: 1,
                        max_connections: 10,
                        timeout: Duration::from_secs(30),
                    }
                ],
                load_balancing_strategy: LoadBalancingStrategy::RoundRobin,
            },
            cache: CacheConfig {
                max_size: 1000,
                ttl: Duration::from_secs(300),
                cleanup_interval: Duration::from_secs(60),
                enabled: true,
            },
            rate_limit: RateLimitConfig {
                requests_per_second: 100,
                burst_size: 200,
                adaptive_enabled: true,
                adaptive_threshold: Duration::from_millis(100),
            },
            monitoring: MonitoringConfig {
                prometheus_enabled: false,
                prometheus_address: "127.0.0.1:9090".to_string(),
                detailed_logging: true,
                max_history_size: 1000,
                health_check_thresholds: HealthCheckThresholds {
                    min_success_rate: 95.0,
                    max_response_time: Duration::from_millis(1000),
                    max_error_rate: 5.0,
                    min_throughput: 1.0,
                },
            },
            retry: RetryConfig {
                max_attempts: 3,
                initial_delay: Duration::from_millis(100),
                max_delay: Duration::from_secs(10),
                backoff_multiplier: 2.0,
                jitter: true,
            },
            security: SecurityConfig {
                verify_ssl: true,
                timeout: Duration::from_secs(30),
                max_redirects: 3,
            },
            batch_size: Some(50),
            default_timeout: Duration::from_secs(30),
        }
    }

    #[tokio::test]
    async fn test_client_creation() {
        let config = test_client_config();
        let program_id = Pubkey::new_unique();
        let authority = Keypair::new();

        let result = RegistryClient::new(config, program_id, authority).await;
        assert!(result.is_ok());
    }
}
