use crate::config::RateLimitConfig;
use crate::error::{ClientError, ClientResult};
use dashmap::DashMap;
use governor::{
    clock::{Clock, DefaultClock, QuantaClock},
    middleware::NoOpMiddleware,
    state::{InMemoryState, NotKeyed},
    Quota, RateLimiter,
};
use nonzero_ext::*;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

pub type GovernorRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock, NoOpMiddleware>;

#[derive(Debug, Clone)]
pub struct AdaptiveRateLimiter {
    limiters: Arc<DashMap<String, GovernorRateLimiter>>,
    config: RateLimitConfig,
    stats: Arc<RwLock<RateLimitStats>>,
    clock: QuantaClock,
}

#[derive(Debug, Clone)]
pub struct RateLimitStats {
    pub total_requests: u64,
    pub throttled_requests: u64,
    pub average_response_time: Duration,
    pub last_reset: Instant,
    pub current_burst_size: u32,
    pub adaptive_multiplier: f64,
}

#[derive(Debug, Clone)]
pub struct RateLimitResult {
    pub allowed: bool,
    pub retry_after: Option<Duration>,
    pub remaining_quota: Option<u32>,
    pub reset_time: Option<Instant>,
}

impl AdaptiveRateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            limiters: Arc::new(DashMap::new()),
            config,
            stats: Arc::new(RwLock::new(RateLimitStats::new())),
            clock: QuantaClock::default(),
        }
    }

    pub async fn check_rate_limit(&self, endpoint: &str) -> ClientResult<RateLimitResult> {
        let limiter = self.get_or_create_limiter(endpoint).await?;
        
        match limiter.check() {
            Ok(_) => {
                self.update_stats(true, None).await;
                Ok(RateLimitResult {
                    allowed: true,
                    retry_after: None,
                    remaining_quota: Some(self.get_remaining_quota(&limiter)),
                    reset_time: Some(self.get_reset_time(&limiter)),
                })
            }
            Err(negative) => {
                let retry_after = negative.wait_time_from(self.clock.now());
                self.update_stats(false, Some(retry_after)).await;
                
                Ok(RateLimitResult {
                    allowed: false,
                    retry_after: Some(retry_after),
                    remaining_quota: Some(0),
                    reset_time: Some(self.get_reset_time(&limiter)),
                })
            }
        }
    }

    pub async fn wait_for_permission(&self, endpoint: &str) -> ClientResult<()> {
        let limiter = self.get_or_create_limiter(endpoint).await?;
        
        match limiter.until_ready().await {
            Ok(_) => {
                self.update_stats(true, None).await;
                Ok(())
            }
            Err(e) => {
                self.update_stats(false, None).await;
                Err(ClientError::RateLimit(format!("Rate limit error: {}", e)))
            }
        }
    }

    pub async fn adapt_rate_limit(&self, endpoint: &str, response_time: Duration, success: bool) -> ClientResult<()> {
        if !self.config.adaptive_enabled {
            return Ok(());
        }

        let mut stats = self.stats.write().await;
        stats.update_response_time(response_time);

        if !success || response_time > self.config.adaptive_threshold {
            stats.adaptive_multiplier = (stats.adaptive_multiplier * 0.8).max(0.1);
        } else if response_time < self.config.adaptive_threshold / 2 {
            stats.adaptive_multiplier = (stats.adaptive_multiplier * 1.1).min(2.0);
        }

        if stats.should_recreate_limiter() {
            self.recreate_limiter(endpoint, stats.adaptive_multiplier).await?;
            stats.last_reset = Instant::now();
        }

        Ok(())
    }

    async fn get_or_create_limiter(&self, endpoint: &str) -> ClientResult<GovernorRateLimiter> {
        if let Some(limiter) = self.limiters.get(endpoint) {
            return Ok(limiter.clone());
        }

        let stats = self.stats.read().await;
        let multiplier = stats.adaptive_multiplier;
        drop(stats);

        self.create_limiter(endpoint, multiplier).await
    }

    async fn create_limiter(&self, endpoint: &str, multiplier: f64) -> ClientResult<GovernorRateLimiter> {
        let adjusted_rate = ((self.config.requests_per_second as f64) * multiplier) as u32;
        let adjusted_burst = ((self.config.burst_size as f64) * multiplier) as u32;

        let quota = Quota::per_second(
            nonzero!(adjusted_rate.max(1))
        ).allow_burst(
            nonzero!(adjusted_burst.max(1))
        );

        let limiter = RateLimiter::direct(quota);
        self.limiters.insert(endpoint.to_string(), limiter.clone());
        
        Ok(limiter)
    }

    async fn recreate_limiter(&self, endpoint: &str, multiplier: f64) -> ClientResult<()> {
        self.limiters.remove(endpoint);
        self.create_limiter(endpoint, multiplier).await?;
        Ok(())
    }

    async fn update_stats(&self, allowed: bool, retry_after: Option<Duration>) {
        let mut stats = self.stats.write().await;
        stats.total_requests += 1;
        
        if !allowed {
            stats.throttled_requests += 1;
        }
    }

    fn get_remaining_quota(&self, limiter: &GovernorRateLimiter) -> u32 {
        limiter.get_snapshot().remaining_burst_capacity()
    }

    fn get_reset_time(&self, limiter: &GovernorRateLimiter) -> Instant {
        let snapshot = limiter.get_snapshot();
        self.clock.now() + snapshot.time_to_wait()
    }

    pub async fn get_stats(&self) -> RateLimitStats {
        self.stats.read().await.clone()
    }

    pub async fn reset_stats(&self) {
        let mut stats = self.stats.write().await;
        *stats = RateLimitStats::new();
    }

    pub fn clear_limiters(&self) {
        self.limiters.clear();
    }
}

impl RateLimitStats {
    pub fn new() -> Self {
        Self {
            total_requests: 0,
            throttled_requests: 0,
            average_response_time: Duration::from_millis(0),
            last_reset: Instant::now(),
            current_burst_size: 0,
            adaptive_multiplier: 1.0,
        }
    }

    pub fn throttle_rate(&self) -> f64 {
        if self.total_requests == 0 {
            0.0
        } else {
            (self.throttled_requests as f64) / (self.total_requests as f64)
        }
    }

    pub fn update_response_time(&mut self, response_time: Duration) {
        let current_avg_ms = self.average_response_time.as_millis() as f64;
        let new_response_ms = response_time.as_millis() as f64;
        
        let alpha = 0.1;
        let new_avg_ms = current_avg_ms * (1.0 - alpha) + new_response_ms * alpha;
        
        self.average_response_time = Duration::from_millis(new_avg_ms as u64);
    }

    pub fn should_recreate_limiter(&self) -> bool {
        self.last_reset.elapsed() > Duration::from_secs(60)
    }
}

impl Default for RateLimitStats {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub struct EndpointRateLimiter {
    global_limiter: AdaptiveRateLimiter,
    endpoint_limiters: Arc<DashMap<String, AdaptiveRateLimiter>>,
}

impl EndpointRateLimiter {
    pub fn new(global_config: RateLimitConfig) -> Self {
        Self {
            global_limiter: AdaptiveRateLimiter::new(global_config),
            endpoint_limiters: Arc::new(DashMap::new()),
        }
    }

    pub async fn check_rate_limit(&self, endpoint: &str) -> ClientResult<RateLimitResult> {
        let global_result = self.global_limiter.check_rate_limit("global").await?;
        if !global_result.allowed {
            return Ok(global_result);
        }

        if let Some(endpoint_limiter) = self.endpoint_limiters.get(endpoint) {
            endpoint_limiter.check_rate_limit(endpoint).await
        } else {
            Ok(global_result)
        }
    }

    pub async fn wait_for_permission(&self, endpoint: &str) -> ClientResult<()> {
        self.global_limiter.wait_for_permission("global").await?;
        
        if let Some(endpoint_limiter) = self.endpoint_limiters.get(endpoint) {
            endpoint_limiter.wait_for_permission(endpoint).await?;
        }
        
        Ok(())
    }

    pub fn add_endpoint_limiter(&self, endpoint: String, config: RateLimitConfig) {
        let limiter = AdaptiveRateLimiter::new(config);
        self.endpoint_limiters.insert(endpoint, limiter);
    }

    pub fn remove_endpoint_limiter(&self, endpoint: &str) {
        self.endpoint_limiters.remove(endpoint);
    }

    pub async fn adapt_rate_limit(&self, endpoint: &str, response_time: Duration, success: bool) -> ClientResult<()> {
        self.global_limiter.adapt_rate_limit("global", response_time, success).await?;
        
        if let Some(endpoint_limiter) = self.endpoint_limiters.get(endpoint) {
            endpoint_limiter.adapt_rate_limit(endpoint, response_time, success).await?;
        }
        
        Ok(())
    }

    pub async fn get_global_stats(&self) -> RateLimitStats {
        self.global_limiter.get_stats().await
    }

    pub async fn get_endpoint_stats(&self, endpoint: &str) -> Option<RateLimitStats> {
        if let Some(limiter) = self.endpoint_limiters.get(endpoint) {
            Some(limiter.get_stats().await)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::sleep;

    #[tokio::test]
    async fn test_rate_limiter_basic() {
        let config = RateLimitConfig {
            requests_per_second: 2,
            burst_size: 5,
            adaptive_enabled: false,
            adaptive_threshold: Duration::from_millis(100),
        };

        let limiter = AdaptiveRateLimiter::new(config);
        
        let result = limiter.check_rate_limit("test").await.unwrap();
        assert!(result.allowed);
    }

    #[tokio::test]
    async fn test_rate_limiter_throttling() {
        let config = RateLimitConfig {
            requests_per_second: 1,
            burst_size: 1,
            adaptive_enabled: false,
            adaptive_threshold: Duration::from_millis(100),
        };

        let limiter = AdaptiveRateLimiter::new(config);
        
        let result1 = limiter.check_rate_limit("test").await.unwrap();
        assert!(result1.allowed);
        
        let result2 = limiter.check_rate_limit("test").await.unwrap();
        assert!(!result2.allowed);
        assert!(result2.retry_after.is_some());
    }

    #[tokio::test]
    async fn test_adaptive_rate_limiting() {
        let config = RateLimitConfig {
            requests_per_second: 10,
            burst_size: 20,
            adaptive_enabled: true,
            adaptive_threshold: Duration::from_millis(100),
        };

        let limiter = AdaptiveRateLimiter::new(config);
        
        limiter.adapt_rate_limit("test", Duration::from_millis(200), false).await.unwrap();
        
        let stats = limiter.get_stats().await;
        assert!(stats.adaptive_multiplier < 1.0);
    }
}
