

use crate::{ClientError, ClientResult, config::{RpcEndpoint, ConnectionPoolConfig, LoadBalancingStrategy}};
use dashmap::DashMap;
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, RwLock};
use solana_client::rpc_client::RpcClient;
use solana_sdk::commitment_config::CommitmentConfig;


#[derive(Debug)]
pub struct ConnectionPool {
    
    config: ConnectionPoolConfig,
    
    load_balancing: LoadBalancingStrategy,
    
    endpoint_pools: DashMap<String, Arc<EndpointPool>>,
    
    round_robin_counter: AtomicUsize,
    
    stats: Arc<RwLock<PoolStats>>,
}

impl ConnectionPool {
    
    pub fn new(config: ConnectionPoolConfig, load_balancing: LoadBalancingStrategy) -> Self {
        Self {
            config,
            load_balancing,
            endpoint_pools: DashMap::new(),
            round_robin_counter: AtomicUsize::new(0),
            stats: Arc::new(RwLock::new(PoolStats::new())),
        }
    }

    
    pub async fn add_endpoint(&self, endpoint: RpcEndpoint) -> ClientResult<()> {
        let pool = EndpointPool::new(endpoint.clone(), &self.config).await?;
        self.endpoint_pools.insert(endpoint.url.clone(), Arc::new(pool));
        
        let mut stats = self.stats.write().await;
        stats.endpoints_added += 1;
        
        log::info!("Added endpoint to pool: {}", endpoint.url);
        Ok(())
    }

    
    pub async fn remove_endpoint(&self, url: &str) -> ClientResult<()> {
        if let Some((_, pool)) = self.endpoint_pools.remove(url) {
            pool.shutdown().await;
            
            let mut stats = self.stats.write().await;
            stats.endpoints_removed += 1;
            
            log::info!("Removed endpoint from pool: {}", url);
        }
        Ok(())
    }

    
    pub async fn get_client(&self, endpoints: &[RpcEndpoint]) -> ClientResult<PooledClient> {
        if endpoints.is_empty() {
            return Err(ClientError::ConnectionPoolError("No endpoints available".to_string()));
        }

        let selected_endpoint = self.select_endpoint(endpoints).await?;
        let pool = self.endpoint_pools.get(&selected_endpoint.url)
            .ok_or_else(|| ClientError::ConnectionPoolError(
                format!("Endpoint pool not found: {}", selected_endpoint.url)
            ))?;

        let client = pool.get_client().await?;
        
        let mut stats = self.stats.write().await;
        stats.clients_borrowed += 1;
        
        Ok(PooledClient::new(client, pool.clone(), self.stats.clone()))
    }

    
    async fn select_endpoint(&self, endpoints: &[RpcEndpoint]) -> ClientResult<&RpcEndpoint> {
        let healthy_endpoints: Vec<_> = endpoints.iter()
            .filter(|e| e.healthy)
            .collect();

        if healthy_endpoints.is_empty() {
            return Err(ClientError::ConnectionPoolError("No healthy endpoints available".to_string()));
        }

        match self.load_balancing {
            LoadBalancingStrategy::RoundRobin => {
                let index = self.round_robin_counter.fetch_add(1, Ordering::Relaxed) % healthy_endpoints.len();
                Ok(healthy_endpoints[index])
            }
            LoadBalancingStrategy::Priority => {
                
                Ok(healthy_endpoints[0])
            }
            LoadBalancingStrategy::Random => {
                use rand::Rng;
                let index = rand::thread_rng().gen_range(0..healthy_endpoints.len());
                Ok(healthy_endpoints[index])
            }
            LoadBalancingStrategy::LeastConnections => {
                self.select_least_connections_endpoint(&healthy_endpoints).await
            }
            LoadBalancingStrategy::ResponseTime => {
                self.select_fastest_endpoint(&healthy_endpoints).await
            }
            LoadBalancingStrategy::WeightedRoundRobin => {
                self.select_weighted_endpoint(&healthy_endpoints).await
            }
        }
    }

    
    async fn select_least_connections_endpoint(&self, endpoints: &[&RpcEndpoint]) -> ClientResult<&RpcEndpoint> {
        let mut best_endpoint = endpoints[0];
        let mut min_connections = usize::MAX;

        for endpoint in endpoints {
            if let Some(pool) = self.endpoint_pools.get(&endpoint.url) {
                let active_connections = pool.active_connections().await;
                if active_connections < min_connections {
                    min_connections = active_connections;
                    best_endpoint = endpoint;
                }
            }
        }

        Ok(best_endpoint)
    }

    
    async fn select_fastest_endpoint(&self, endpoints: &[&RpcEndpoint]) -> ClientResult<&RpcEndpoint> {
        let mut best_endpoint = endpoints[0];
        let mut best_response_time = Duration::from_secs(u64::MAX);

        for endpoint in endpoints {
            if let Some(pool) = self.endpoint_pools.get(&endpoint.url) {
                let avg_response_time = pool.average_response_time().await;
                if avg_response_time < best_response_time {
                    best_response_time = avg_response_time;
                    best_endpoint = endpoint;
                }
            }
        }

        Ok(best_endpoint)
    }

    
    async fn select_weighted_endpoint(&self, endpoints: &[&RpcEndpoint]) -> ClientResult<&RpcEndpoint> {
        
        let total_weight: u32 = endpoints.iter().map(|e| e.priority as u32).sum();
        let mut random_weight = rand::random::<u32>() % total_weight;

        for endpoint in endpoints {
            if random_weight < endpoint.priority as u32 {
                return Ok(endpoint);
            }
            random_weight -= endpoint.priority as u32;
        }

        
        Ok(endpoints[0])
    }

    
    pub async fn stats(&self) -> PoolStats {
        self.stats.read().await.clone()
    }

    
    pub async fn health_check(&self) -> ClientResult<()> {
        let mut healthy_count = 0;
        let mut total_count = 0;

        for pool_ref in self.endpoint_pools.iter() {
            total_count += 1;
            if pool_ref.value().health_check().await.is_ok() {
                healthy_count += 1;
            }
        }

        let mut stats = self.stats.write().await;
        stats.last_health_check = Some(Instant::now());
        stats.healthy_endpoints = healthy_count;
        stats.total_endpoints = total_count;

        log::debug!("Health check completed: {}/{} endpoints healthy", healthy_count, total_count);
        Ok(())
    }

    
    pub async fn shutdown(&self) {
        log::info!("Shutting down connection pool");
        
        for pool_ref in self.endpoint_pools.iter() {
            pool_ref.value().shutdown().await;
        }
        
        self.endpoint_pools.clear();
    }
}


#[derive(Debug)]
struct EndpointPool {
    
    endpoint: RpcEndpoint,
    
    semaphore: Arc<Semaphore>,
    
    clients: Arc<RwLock<Vec<Arc<RpcClient>>>>,
    
    stats: Arc<RwLock<EndpointStats>>,
}

impl EndpointPool {
    
    async fn new(endpoint: RpcEndpoint, config: &ConnectionPoolConfig) -> ClientResult<Self> {
        let pool = Self {
            endpoint: endpoint.clone(),
            semaphore: Arc::new(Semaphore::new(config.max_connections_per_endpoint)),
            clients: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(RwLock::new(EndpointStats::new())),
        };

        
        pool.populate_idle_connections(config).await?;
        
        Ok(pool)
    }

    
    async fn populate_idle_connections(&self, config: &ConnectionPoolConfig) -> ClientResult<()> {
        let mut clients = self.clients.write().await;
        
        for _ in 0..config.max_idle_connections {
            let client = self.create_client()?;
            clients.push(Arc::new(client));
        }
        
        Ok(())
    }

    
    fn create_client(&self) -> ClientResult<RpcClient> {
        let client = RpcClient::new_with_commitment(&self.endpoint.url, self.endpoint.commitment);
        Ok(client)
    }

    
    async fn get_client(&self) -> ClientResult<Arc<RpcClient>> {
        
        let _permit = self.semaphore.acquire().await
            .map_err(|e| ClientError::ConnectionPoolError(format!("Failed to acquire connection: {}", e)))?;

        
        {
            let mut clients = self.clients.write().await;
            if let Some(client) = clients.pop() {
                let mut stats = self.stats.write().await;
                stats.connections_reused += 1;
                return Ok(client);
            }
        }

        
        let client = self.create_client()?;
        let mut stats = self.stats.write().await;
        stats.connections_created += 1;
        
        Ok(Arc::new(client))
    }

    
    async fn return_client(&self, client: Arc<RpcClient>) {
        let mut clients = self.clients.write().await;
        
        
        if clients.len() < self.endpoint.timeout.as_secs() as usize {
            clients.push(client);
        }
        
        let mut stats = self.stats.write().await;
        stats.connections_returned += 1;
    }

    
    async fn active_connections(&self) -> usize {
        self.semaphore.available_permits()
    }

    
    async fn average_response_time(&self) -> Duration {
        let stats = self.stats.read().await;
        stats.average_response_time
    }

    
    async fn health_check(&self) -> ClientResult<()> {
        let client = self.create_client()?;
        let start = Instant::now();
        
        
        match client.get_latest_blockhash() {
            Ok(_) => {
                let response_time = start.elapsed();
                let mut stats = self.stats.write().await;
                stats.update_response_time(response_time);
                stats.last_successful_request = Some(Instant::now());
                Ok(())
            }
            Err(e) => {
                let mut stats = self.stats.write().await;
                stats.failed_requests += 1;
                Err(ClientError::NetworkError(format!("Health check failed: {}", e)))
            }
        }
    }

    
    async fn shutdown(&self) {
        let mut clients = self.clients.write().await;
        clients.clear();
        log::debug!("Endpoint pool shutdown: {}", self.endpoint.url);
    }
}


pub struct PooledClient {
    client: Option<Arc<RpcClient>>,
    pool: Arc<EndpointPool>,
    stats: Arc<RwLock<PoolStats>>,
}

impl PooledClient {
    fn new(client: Arc<RpcClient>, pool: Arc<EndpointPool>, stats: Arc<RwLock<PoolStats>>) -> Self {
        Self {
            client: Some(client),
            pool,
            stats,
        }
    }

    
    pub fn client(&self) -> &RpcClient {
        self.client.as_ref().unwrap()
    }
}

impl Drop for PooledClient {
    fn drop(&mut self) {
        if let Some(client) = self.client.take() {
            let pool = self.pool.clone();
            let stats = self.stats.clone();
            
            tokio::spawn(async move {
                pool.return_client(client).await;
                let mut pool_stats = stats.write().await;
                pool_stats.clients_returned += 1;
            });
        }
    }
}


#[derive(Debug, Clone)]
pub struct PoolStats {
    
    pub endpoints_added: u64,
    
    pub endpoints_removed: u64,
    
    pub clients_borrowed: u64,
    
    pub clients_returned: u64,
    
    pub healthy_endpoints: usize,
    
    pub total_endpoints: usize,
    
    pub last_health_check: Option<Instant>,
    
    pub created_at: Instant,
}

impl PoolStats {
    fn new() -> Self {
        Self {
            endpoints_added: 0,
            endpoints_removed: 0,
            clients_borrowed: 0,
            clients_returned: 0,
            healthy_endpoints: 0,
            total_endpoints: 0,
            last_health_check: None,
            created_at: Instant::now(),
        }
    }

    
    pub fn utilization_rate(&self) -> f64 {
        if self.clients_borrowed == 0 {
            0.0
        } else {
            (self.clients_borrowed - self.clients_returned) as f64 / self.clients_borrowed as f64
        }
    }

    
    pub fn health_rate(&self) -> f64 {
        if self.total_endpoints == 0 {
            0.0
        } else {
            self.healthy_endpoints as f64 / self.total_endpoints as f64
        }
    }
}


#[derive(Debug)]
struct EndpointStats {
    
    connections_created: u64,
    
    connections_reused: u64,
    
    connections_returned: u64,
    
    failed_requests: u64,
    
    average_response_time: Duration,
    
    last_successful_request: Option<Instant>,
    
    response_times: Vec<Duration>,
}

impl EndpointStats {
    fn new() -> Self {
        Self {
            connections_created: 0,
            connections_reused: 0,
            connections_returned: 0,
            failed_requests: 0,
            average_response_time: Duration::from_millis(0),
            last_successful_request: None,
            response_times: Vec::new(),
        }
    }

    
    fn update_response_time(&mut self, response_time: Duration) {
        self.response_times.push(response_time);
        
        
        if self.response_times.len() > 100 {
            self.response_times.remove(0);
        }
        
        
        let total: Duration = self.response_times.iter().sum();
        self.average_response_time = total / self.response_times.len() as u32;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RpcEndpoint;

    #[tokio::test]
    async fn test_connection_pool_creation() {
        let config = ConnectionPoolConfig::default();
        let pool = ConnectionPool::new(config, LoadBalancingStrategy::RoundRobin);
        
        let stats = pool.stats().await;
        assert_eq!(stats.endpoints_added, 0);
        assert_eq!(stats.total_endpoints, 0);
    }

    #[tokio::test]
    async fn test_add_endpoint() {
        let config = ConnectionPoolConfig::default();
        let pool = ConnectionPool::new(config, LoadBalancingStrategy::RoundRobin);
        
        let endpoint = RpcEndpoint::localhost();
        assert!(pool.add_endpoint(endpoint).await.is_ok());
        
        let stats = pool.stats().await;
        assert_eq!(stats.endpoints_added, 1);
    }

    #[tokio::test]
    async fn test_load_balancing_strategies() {
        let config = ConnectionPoolConfig::default();
        
        
        let strategies = vec![
            LoadBalancingStrategy::RoundRobin,
            LoadBalancingStrategy::Priority,
            LoadBalancingStrategy::Random,
        ];
        
        for strategy in strategies {
            let pool = ConnectionPool::new(config.clone(), strategy);
            let endpoint = RpcEndpoint::localhost();
            assert!(pool.add_endpoint(endpoint).await.is_ok());
        }
    }

    #[test]
    fn test_pool_stats() {
        let stats = PoolStats::new();
        assert_eq!(stats.utilization_rate(), 0.0);
        assert_eq!(stats.health_rate(), 0.0);
    }

    #[test]
    fn test_endpoint_stats() {
        let mut stats = EndpointStats::new();
        stats.update_response_time(Duration::from_millis(100));
        stats.update_response_time(Duration::from_millis(200));
        
        assert_eq!(stats.average_response_time, Duration::from_millis(150));
        assert_eq!(stats.response_times.len(), 2);
    }

    #[tokio::test]
    async fn test_endpoint_pool_creation() {
        let endpoint = RpcEndpoint::localhost();
        let config = ConnectionPoolConfig::default();
        
        
        
        let result = EndpointPool::new(endpoint, &config).await;
        
        let _ = result;
    }
}
