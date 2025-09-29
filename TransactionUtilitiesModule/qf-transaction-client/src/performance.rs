use crate::{ClientError, ClientResult};
use qf_transaction::{
    performance::{OptimizedBatchProcessor, PerformanceMetrics, SignatureCache},
    security::SecurityManager,
    types::*,
};
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    sync::{Semaphore, RwLock as TokioRwLock},
    time::sleep,
};

/// High-performance transaction client with adaptive optimization
pub struct PerformanceOptimizedClient {
    base_client: crate::QuantumTransactionClient,
    batch_processor: Arc<OptimizedBatchProcessor>,
    connection_pool: Arc<ConnectionPool>,
    performance_monitor: Arc<PerformanceMonitor>,
    adaptive_config: Arc<TokioRwLock<AdaptiveConfig>>,
    security_manager: Arc<SecurityManager>,
}

#[derive(Debug, Clone)]
pub struct AdaptiveConfig {
    pub max_concurrent_requests: usize,
    pub batch_size: usize,
    pub retry_delay: Duration,
    pub connection_timeout: Duration,
    pub request_timeout: Duration,
    pub cache_size: usize,
    pub enable_compression: bool,
    pub enable_pipelining: bool,
}

impl Default for AdaptiveConfig {
    fn default() -> Self {
        Self {
            max_concurrent_requests: 50,
            batch_size: 100,
            retry_delay: Duration::from_millis(500),
            connection_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            cache_size: 1000,
            enable_compression: true,
            enable_pipelining: true,
        }
    }
}

impl PerformanceOptimizedClient {
    pub fn new(rpc_url: &str) -> ClientResult<Self> {
        let base_client = crate::QuantumTransactionClient::new(rpc_url);
        let batch_processor = Arc::new(OptimizedBatchProcessor::new(50, 1000));
        let connection_pool = Arc::new(ConnectionPool::new(10, Duration::from_secs(300)));
        let performance_monitor = Arc::new(PerformanceMonitor::new());
        let adaptive_config = Arc::new(TokioRwLock::new(AdaptiveConfig::default()));
        let security_manager = Arc::new(SecurityManager::new());

        Ok(Self {
            base_client,
            batch_processor,
            connection_pool,
            performance_monitor,
            adaptive_config,
            security_manager,
        })
    }

    /// Submit transactions with automatic performance optimization
    pub async fn submit_transactions_optimized(
        &self,
        transactions: &[QuantumTransaction],
        client_id: &str,
    ) -> ClientResult<OptimizedSubmissionResult> {
        let start_time = Instant::now();
        
        // Security validation
        for transaction in transactions {
            self.security_manager
                .validate_transaction_security(transaction, client_id, None)
                .map_err(|e| ClientError::InvalidResponse(e.to_string()))?;
        }

        // Get adaptive configuration
        let config = self.adaptive_config.read().await;
        let batch_size = config.batch_size;
        let max_concurrent = config.max_concurrent_requests;
        drop(config);

        // Process in optimized batches
        let mut results = Vec::new();
        let mut total_successful = 0;
        let mut total_failed = 0;

        for batch in transactions.chunks(batch_size) {
            let batch_result = self.process_batch_with_optimization(batch, max_concurrent).await?;
            total_successful += batch_result.successful_count;
            total_failed += batch_result.failed_count;
            results.extend(batch_result.signatures);

            // Adaptive delay between batches
            if batch_result.error_rate > 0.1 {
                sleep(Duration::from_millis(100)).await;
            }
        }

        let total_time = start_time.elapsed();
        let tps = if total_time.as_secs_f64() > 0.0 {
            total_successful as f64 / total_time.as_secs_f64()
        } else {
            0.0
        };

        // Update performance metrics
        self.performance_monitor.record_batch_performance(
            transactions.len(),
            total_successful,
            total_time,
            tps,
        ).await;

        // Adapt configuration based on performance
        self.adapt_configuration(tps, total_failed as f64 / transactions.len() as f64).await;

        Ok(OptimizedSubmissionResult {
            total_transactions: transactions.len(),
            successful_transactions: total_successful,
            failed_transactions: total_failed,
            signatures: results,
            processing_time: total_time,
            throughput_tps: tps,
            performance_metrics: self.performance_monitor.get_current_metrics().await,
        })
    }

    async fn process_batch_with_optimization(
        &self,
        batch: &[QuantumTransaction],
        max_concurrent: usize,
    ) -> ClientResult<BatchResult> {
        let semaphore = Arc::new(Semaphore::new(max_concurrent));
        let mut tasks = Vec::new();

        for (index, transaction) in batch.iter().enumerate() {
            let semaphore = Arc::clone(&semaphore);
            let client = self.base_client.clone();
            let transaction = transaction.clone();
            let connection_pool = Arc::clone(&self.connection_pool);

            let task = tokio::spawn(async move {
                let _permit = semaphore.acquire().await.unwrap();
                
                // Get optimized connection
                let _connection = connection_pool.acquire().await;
                
                // Submit with retry logic
                let result = Self::submit_with_exponential_backoff(&client, &transaction, 3).await;
                (index, result)
            });

            tasks.push(task);
        }

        // Collect results
        let mut signatures = vec![None; batch.len()];
        let mut successful_count = 0;
        let mut failed_count = 0;

        for task in tasks {
            let (index, result) = task.await.unwrap();
            match result {
                Ok(signature) => {
                    signatures[index] = Some(signature);
                    successful_count += 1;
                }
                Err(_) => {
                    failed_count += 1;
                }
            }
        }

        Ok(BatchResult {
            signatures,
            successful_count,
            failed_count,
            error_rate: failed_count as f64 / batch.len() as f64,
        })
    }

    async fn submit_with_exponential_backoff(
        client: &crate::QuantumTransactionClient,
        transaction: &QuantumTransaction,
        max_retries: usize,
    ) -> ClientResult<solana_sdk::signature::Signature> {
        let mut delay = Duration::from_millis(100);
        let mut last_error = None;

        for attempt in 0..=max_retries {
            if attempt > 0 {
                sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(5)); // Cap at 5 seconds
            }

            match client.submit_quantum_transaction(transaction).await {
                Ok(signature) => return Ok(signature),
                Err(error) => {
                    last_error = Some(error);
                    // Don't retry on certain errors
                    if matches!(last_error.as_ref().unwrap(), ClientError::InvalidResponse(_)) {
                        break;
                    }
                }
            }
        }

        Err(last_error.unwrap())
    }

    async fn adapt_configuration(&self, current_tps: f64, error_rate: f64) {
        let mut config = self.adaptive_config.write().await;
        
        // Adapt batch size based on performance
        if error_rate < 0.05 && current_tps > 500.0 {
            // Good performance - increase batch size
            config.batch_size = (config.batch_size * 110 / 100).min(500);
        } else if error_rate > 0.15 || current_tps < 100.0 {
            // Poor performance - decrease batch size
            config.batch_size = (config.batch_size * 90 / 100).max(10);
        }

        // Adapt concurrency based on TPS
        if current_tps > 800.0 && error_rate < 0.05 {
            config.max_concurrent_requests = (config.max_concurrent_requests + 5).min(100);
        } else if current_tps < 200.0 || error_rate > 0.20 {
            config.max_concurrent_requests = config.max_concurrent_requests.saturating_sub(2).max(5);
        }

        // Adapt timeouts based on error rate
        if error_rate > 0.10 {
            config.request_timeout = (config.request_timeout * 120 / 100).min(Duration::from_secs(60));
        } else if error_rate < 0.02 {
            config.request_timeout = (config.request_timeout * 95 / 100).max(Duration::from_secs(10));
        }
    }

    pub async fn get_performance_metrics(&self) -> PerformanceMetrics {
        self.performance_monitor.get_current_metrics().await
    }

    pub async fn get_adaptive_config(&self) -> AdaptiveConfig {
        self.adaptive_config.read().await.clone()
    }
}

#[derive(Debug, Clone)]
pub struct OptimizedSubmissionResult {
    pub total_transactions: usize,
    pub successful_transactions: usize,
    pub failed_transactions: usize,
    pub signatures: Vec<Option<solana_sdk::signature::Signature>>,
    pub processing_time: Duration,
    pub throughput_tps: f64,
    pub performance_metrics: PerformanceMetrics,
}

#[derive(Debug)]
struct BatchResult {
    signatures: Vec<Option<solana_sdk::signature::Signature>>,
    successful_count: usize,
    failed_count: usize,
    error_rate: f64,
}

/// Connection pool for efficient RPC connection management
pub struct ConnectionPool {
    connections: Arc<RwLock<Vec<PooledConnection>>>,
    max_connections: usize,
    connection_ttl: Duration,
    active_connections: Arc<RwLock<usize>>,
}

#[derive(Debug, Clone)]
struct PooledConnection {
    id: usize,
    created_at: Instant,
    last_used: Instant,
    request_count: u32,
}

impl ConnectionPool {
    pub fn new(max_connections: usize, connection_ttl: Duration) -> Self {
        Self {
            connections: Arc::new(RwLock::new(Vec::new())),
            max_connections,
            connection_ttl,
            active_connections: Arc::new(RwLock::new(0)),
        }
    }

    pub async fn acquire(&self) -> PooledConnection {
        // Try to get existing connection
        {
            let mut connections = self.connections.write().unwrap();
            if let Some(mut conn) = connections.pop() {
                conn.last_used = Instant::now();
                conn.request_count += 1;
                return conn;
            }
        }

        // Create new connection if under limit
        let active_count = *self.active_connections.read().unwrap();
        if active_count < self.max_connections {
            *self.active_connections.write().unwrap() += 1;
            return PooledConnection {
                id: active_count,
                created_at: Instant::now(),
                last_used: Instant::now(),
                request_count: 1,
            };
        }

        // Wait and retry if at capacity
        tokio::time::sleep(Duration::from_millis(10)).await;
        self.acquire().await
    }

    pub fn release(&self, connection: PooledConnection) {
        // Check if connection is still valid
        if connection.created_at.elapsed() < self.connection_ttl {
            let mut connections = self.connections.write().unwrap();
            if connections.len() < self.max_connections {
                connections.push(connection);
                return;
            }
        }

        // Connection expired or pool full
        *self.active_connections.write().unwrap() -= 1;
    }

    pub fn cleanup_expired(&self) {
        let mut connections = self.connections.write().unwrap();
        let initial_count = connections.len();
        
        connections.retain(|conn| conn.created_at.elapsed() < self.connection_ttl);
        
        let removed_count = initial_count - connections.len();
        if removed_count > 0 {
            *self.active_connections.write().unwrap() -= removed_count;
        }
    }
}

/// Performance monitoring and metrics collection
pub struct PerformanceMonitor {
    metrics: Arc<TokioRwLock<PerformanceMetrics>>,
    history: Arc<TokioRwLock<Vec<PerformanceSnapshot>>>,
}

#[derive(Debug, Clone)]
struct PerformanceSnapshot {
    timestamp: Instant,
    tps: f64,
    error_rate: f64,
    batch_size: usize,
    concurrent_requests: usize,
}

impl PerformanceMonitor {
    pub fn new() -> Self {
        Self {
            metrics: Arc::new(TokioRwLock::new(PerformanceMetrics::default())),
            history: Arc::new(TokioRwLock::new(Vec::new())),
        }
    }

    pub async fn record_batch_performance(
        &self,
        total_transactions: usize,
        successful_transactions: usize,
        processing_time: Duration,
        tps: f64,
    ) {
        let mut metrics = self.metrics.write().await;
        
        // Update cumulative metrics
        metrics.total_transactions += total_transactions as u64;
        metrics.successful_transactions += successful_transactions as u64;
        metrics.failed_transactions += (total_transactions - successful_transactions) as u64;
        
        // Update average processing time (exponential moving average)
        let alpha = 0.1;
        metrics.average_processing_time = Duration::from_nanos(
            (metrics.average_processing_time.as_nanos() as f64 * (1.0 - alpha) +
             processing_time.as_nanos() as f64 * alpha) as u64
        );
        
        // Update peak TPS
        if tps > metrics.peak_tps {
            metrics.peak_tps = tps;
        }
        
        // Update compute efficiency
        metrics.compute_efficiency = successful_transactions as f64 / total_transactions as f64;

        // Record snapshot
        let mut history = self.history.write().await;
        history.push(PerformanceSnapshot {
            timestamp: Instant::now(),
            tps,
            error_rate: 1.0 - metrics.compute_efficiency,
            batch_size: total_transactions,
            concurrent_requests: 0, // Would be set by caller
        });

        // Keep only recent history
        if history.len() > 100 {
            history.remove(0);
        }
    }

    pub async fn get_current_metrics(&self) -> PerformanceMetrics {
        self.metrics.read().await.clone()
    }

    pub async fn get_performance_trend(&self) -> PerformanceTrend {
        let history = self.history.read().await;
        
        if history.len() < 2 {
            return PerformanceTrend::Stable;
        }

        let recent: Vec<_> = history.iter().rev().take(10).collect();
        let avg_recent_tps: f64 = recent.iter().map(|s| s.tps).sum::<f64>() / recent.len() as f64;
        
        let older: Vec<_> = history.iter().rev().skip(10).take(10).collect();
        if older.is_empty() {
            return PerformanceTrend::Stable;
        }
        
        let avg_older_tps: f64 = older.iter().map(|s| s.tps).sum::<f64>() / older.len() as f64;
        
        let change_ratio = avg_recent_tps / avg_older_tps;
        
        match change_ratio {
            r if r > 1.1 => PerformanceTrend::Improving,
            r if r < 0.9 => PerformanceTrend::Degrading,
            _ => PerformanceTrend::Stable,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum PerformanceTrend {
    Improving,
    Stable,
    Degrading,
}

/// Intelligent request routing based on performance characteristics
pub struct RequestRouter {
    endpoints: Vec<EndpointInfo>,
    performance_tracker: HashMap<String, EndpointPerformance>,
    current_primary: usize,
}

#[derive(Debug, Clone)]
struct EndpointInfo {
    url: String,
    weight: f64,
    max_concurrent: usize,
    current_load: usize,
}

#[derive(Debug, Clone)]
struct EndpointPerformance {
    average_latency: Duration,
    success_rate: f64,
    last_error: Option<Instant>,
    consecutive_failures: u32,
}

impl RequestRouter {
    pub fn new(endpoints: Vec<String>) -> Self {
        let endpoint_infos = endpoints
            .into_iter()
            .map(|url| EndpointInfo {
                url,
                weight: 1.0,
                max_concurrent: 50,
                current_load: 0,
            })
            .collect();

        Self {
            endpoints: endpoint_infos,
            performance_tracker: HashMap::new(),
            current_primary: 0,
        }
    }

    pub fn select_optimal_endpoint(&mut self) -> Option<&str> {
        if self.endpoints.is_empty() {
            return None;
        }

        // Find endpoint with best performance and available capacity
        let mut best_score = f64::NEG_INFINITY;
        let mut best_index = 0;

        for (i, endpoint) in self.endpoints.iter().enumerate() {
            let performance = self.performance_tracker
                .get(&endpoint.url)
                .cloned()
                .unwrap_or_else(|| EndpointPerformance {
                    average_latency: Duration::from_millis(100),
                    success_rate: 1.0,
                    last_error: None,
                    consecutive_failures: 0,
                });

            // Skip endpoints with recent failures
            if performance.consecutive_failures > 3 {
                continue;
            }

            // Calculate score based on performance and load
            let load_factor = 1.0 - (endpoint.current_load as f64 / endpoint.max_concurrent as f64);
            let latency_factor = 1.0 / (performance.average_latency.as_millis() as f64 + 1.0);
            let success_factor = performance.success_rate;
            
            let score = endpoint.weight * load_factor * latency_factor * success_factor;

            if score > best_score {
                best_score = score;
                best_index = i;
            }
        }

        self.current_primary = best_index;
        Some(&self.endpoints[best_index].url)
    }

    pub fn record_request_result(
        &mut self,
        endpoint: &str,
        latency: Duration,
        success: bool,
    ) {
        let performance = self.performance_tracker
            .entry(endpoint.to_string())
            .or_insert_with(|| EndpointPerformance {
                average_latency: Duration::from_millis(100),
                success_rate: 1.0,
                last_error: None,
                consecutive_failures: 0,
            });

        // Update average latency (exponential moving average)
        let alpha = 0.1;
        performance.average_latency = Duration::from_nanos(
            (performance.average_latency.as_nanos() as f64 * (1.0 - alpha) +
             latency.as_nanos() as f64 * alpha) as u64
        );

        // Update success rate
        performance.success_rate = performance.success_rate * 0.9 + (success as u8 as f64) * 0.1;

        if success {
            performance.consecutive_failures = 0;
        } else {
            performance.consecutive_failures += 1;
            performance.last_error = Some(Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_adaptive_config() {
        let config = AdaptiveConfig::default();
        assert_eq!(config.batch_size, 100);
        assert_eq!(config.max_concurrent_requests, 50);
        assert!(config.enable_compression);
    }

    #[test]
    fn test_connection_pool() {
        let pool = ConnectionPool::new(5, Duration::from_secs(60));
        
        // Test connection acquisition
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let conn1 = pool.acquire().await;
            let conn2 = pool.acquire().await;
            
            assert_ne!(conn1.id, conn2.id);
            
            pool.release(conn1);
            pool.release(conn2);
        });
    }

    #[test]
    fn test_request_router() {
        let mut router = RequestRouter::new(vec![
            "http://endpoint1.com".to_string(),
            "http://endpoint2.com".to_string(),
        ]);

        let endpoint = router.select_optimal_endpoint().unwrap();
        assert!(!endpoint.is_empty());

        // Record performance
        router.record_request_result(endpoint, Duration::from_millis(50), true);
        router.record_request_result(endpoint, Duration::from_millis(100), false);
    }

    #[tokio::test]
    async fn test_performance_monitor() {
        let monitor = PerformanceMonitor::new();
        
        monitor.record_batch_performance(100, 95, Duration::from_secs(1), 95.0).await;
        
        let metrics = monitor.get_current_metrics().await;
        assert_eq!(metrics.total_transactions, 100);
        assert_eq!(metrics.successful_transactions, 95);
        assert_eq!(metrics.peak_tps, 95.0);
        
        let trend = monitor.get_performance_trend().await;
        assert_eq!(trend, PerformanceTrend::Stable); // Not enough data for trend
    }
}
