

use crate::{ClientError, ClientResult, config::CacheConfig};
use lru::LruCache;
use std::collections::HashMap;
use std::hash::Hash;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tokio::time::interval;


#[derive(Debug, Clone)]
struct CacheEntry<T> {
    
    value: T,
    
    created_at: Instant,
    
    ttl: Duration,
    
    access_count: u64,
    
    last_accessed: Instant,
}

impl<T> CacheEntry<T> {
    fn new(value: T, ttl: Duration) -> Self {
        let now = Instant::now();
        Self {
            value,
            created_at: now,
            ttl,
            access_count: 1,
            last_accessed: now,
        }
    }

    fn is_expired(&self) -> bool {
        self.created_at.elapsed() > self.ttl
    }

    fn access(&mut self) -> &T {
        self.access_count += 1;
        self.last_accessed = Instant::now();
        &self.value
    }

    fn age(&self) -> Duration {
        self.created_at.elapsed()
    }
}


pub struct RegistryCache<K, V> {
    
    cache: Arc<RwLock<LruCache<K, CacheEntry<V>>>>,
    
    config: CacheConfig,
    
    stats: Arc<RwLock<CacheStats>>,
}

impl<K, V> RegistryCache<K, V>
where
    K: Hash + Eq + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    
    pub fn new(config: CacheConfig) -> Self {
        let capacity = NonZeroUsize::new(config.max_size).unwrap_or(NonZeroUsize::new(1000).unwrap());
        let cache = Arc::new(RwLock::new(LruCache::new(capacity)));
        let stats = Arc::new(RwLock::new(CacheStats::new()));

        let instance = Self {
            cache,
            config,
            stats,
        };

        
        if instance.config.enabled {
            instance.start_cleanup_task();
        }

        instance
    }

    
    pub async fn get(&self, key: &K) -> Option<V> {
        if !self.config.enabled {
            return None;
        }

        let mut cache = self.cache.write().await;
        let mut stats = self.stats.write().await;

        if let Some(entry) = cache.get_mut(key) {
            if entry.is_expired() {
                cache.pop(key);
                stats.expired_entries += 1;
                stats.misses += 1;
                None
            } else {
                stats.hits += 1;
                Some(entry.access().clone())
            }
        } else {
            stats.misses += 1;
            None
        }
    }

    
    pub async fn put(&self, key: K, value: V) -> ClientResult<()> {
        if !self.config.enabled {
            return Ok(());
        }

        let entry = CacheEntry::new(value, self.config.ttl);
        let mut cache = self.cache.write().await;
        let mut stats = self.stats.write().await;

        let was_present = cache.put(key, entry).is_some();
        if was_present {
            stats.updates += 1;
        } else {
            stats.insertions += 1;
        }

        Ok(())
    }

    
    pub async fn remove(&self, key: &K) -> Option<V> {
        if !self.config.enabled {
            return None;
        }

        let mut cache = self.cache.write().await;
        let mut stats = self.stats.write().await;

        if let Some(entry) = cache.pop(key) {
            stats.removals += 1;
            Some(entry.value)
        } else {
            None
        }
    }

    
    pub async fn clear(&self) {
        let mut cache = self.cache.write().await;
        let mut stats = self.stats.write().await;
        
        let cleared_count = cache.len();
        cache.clear();
        stats.cleared_entries += cleared_count as u64;
    }

    
    pub async fn stats(&self) -> CacheStats {
        self.stats.read().await.clone()
    }

    
    pub async fn len(&self) -> usize {
        self.cache.read().await.len()
    }

    
    pub async fn is_empty(&self) -> bool {
        self.cache.read().await.is_empty()
    }

    
    pub fn capacity(&self) -> usize {
        self.config.max_size
    }

    
    fn start_cleanup_task(&self) {
        let cache = self.cache.clone();
        let stats = self.stats.clone();
        let cleanup_interval = self.config.cleanup_interval;

        tokio::spawn(async move {
            let mut interval = interval(cleanup_interval);
            
            loop {
                interval.tick().await;
                
                let expired_keys = {
                    let cache_read = cache.read().await;
                    let mut expired = Vec::new();
                    
                    for (key, entry) in cache_read.iter() {
                        if entry.is_expired() {
                            expired.push(key.clone());
                        }
                    }
                    
                    expired
                };

                if !expired_keys.is_empty() {
                    let mut cache_write = cache.write().await;
                    let mut stats_write = stats.write().await;
                    
                    for key in expired_keys {
                        cache_write.pop(&key);
                        stats_write.expired_entries += 1;
                    }
                    
                    stats_write.cleanup_runs += 1;
                }
            }
        });
    }

    
    pub async fn cleanup(&self) -> usize {
        let expired_keys = {
            let cache_read = self.cache.read().await;
            let mut expired = Vec::new();
            
            for (key, entry) in cache_read.iter() {
                if entry.is_expired() {
                    expired.push(key.clone());
                }
            }
            
            expired
        };

        let expired_count = expired_keys.len();
        
        if !expired_keys.is_empty() {
            let mut cache_write = self.cache.write().await;
            let mut stats_write = self.stats.write().await;
            
            for key in expired_keys {
                cache_write.pop(&key);
            }
            
            stats_write.expired_entries += expired_count as u64;
            stats_write.cleanup_runs += 1;
        }

        expired_count
    }

    
    pub async fn hit_rate(&self) -> f64 {
        let stats = self.stats.read().await;
        stats.hit_rate()
    }

    
    pub async fn usage_info(&self) -> CacheUsageInfo {
        let cache = self.cache.read().await;
        let stats = self.stats.read().await;
        
        let mut total_age = Duration::from_secs(0);
        let mut total_access_count = 0;
        let mut oldest_entry_age = Duration::from_secs(0);
        let mut newest_entry_age = Duration::from_secs(u64::MAX);

        for entry in cache.iter().map(|(_, v)| v) {
            let age = entry.age();
            total_age += age;
            total_access_count += entry.access_count;
            
            if age > oldest_entry_age {
                oldest_entry_age = age;
            }
            if age < newest_entry_age {
                newest_entry_age = age;
            }
        }

        let entry_count = cache.len();
        let average_age = if entry_count > 0 {
            total_age / entry_count as u32
        } else {
            Duration::from_secs(0)
        };

        let average_access_count = if entry_count > 0 {
            total_access_count as f64 / entry_count as f64
        } else {
            0.0
        };

        CacheUsageInfo {
            current_size: entry_count,
            max_size: self.config.max_size,
            utilization_rate: entry_count as f64 / self.config.max_size as f64,
            average_age,
            oldest_entry_age,
            newest_entry_age: if newest_entry_age == Duration::from_secs(u64::MAX) {
                Duration::from_secs(0)
            } else {
                newest_entry_age
            },
            average_access_count,
            hit_rate: stats.hit_rate(),
            total_requests: stats.hits + stats.misses,
        }
    }
}


#[derive(Debug, Clone)]
pub struct CacheStats {
    
    pub hits: u64,
    
    pub misses: u64,
    
    pub insertions: u64,
    
    pub updates: u64,
    
    pub removals: u64,
    
    pub expired_entries: u64,
    
    pub cleared_entries: u64,
    
    pub cleanup_runs: u64,
    
    pub created_at: Instant,
}

impl CacheStats {
    fn new() -> Self {
        Self {
            hits: 0,
            misses: 0,
            insertions: 0,
            updates: 0,
            removals: 0,
            expired_entries: 0,
            cleared_entries: 0,
            cleanup_runs: 0,
            created_at: Instant::now(),
        }
    }

    
    pub fn hit_rate(&self) -> f64 {
        let total = self.hits + self.misses;
        if total == 0 {
            0.0
        } else {
            self.hits as f64 / total as f64
        }
    }

    
    pub fn total_operations(&self) -> u64 {
        self.hits + self.misses + self.insertions + self.updates + self.removals
    }

    
    pub fn age(&self) -> Duration {
        self.created_at.elapsed()
    }
}


#[derive(Debug, Clone)]
pub struct CacheUsageInfo {
    
    pub current_size: usize,
    
    pub max_size: usize,
    
    pub utilization_rate: f64,
    
    pub average_age: Duration,
    
    pub oldest_entry_age: Duration,
    
    pub newest_entry_age: Duration,
    
    pub average_access_count: f64,
    
    pub hit_rate: f64,
    
    pub total_requests: u64,
}


pub type AlgorithmValidationCache = RegistryCache<String, bool>;


pub type AlgorithmMetadataCache = RegistryCache<String, qf_registry::AlgorithmMetadata>;


pub type RegistryConfigCache = RegistryCache<String, qf_registry_bpf::state::RegistryConfig>;


pub mod keys {
    use qf_registry::{AlgoId, SecurityLevel};

    
    pub fn algorithm_validation(algo_id: AlgoId, security_level: SecurityLevel) -> String {
        format!("validation:{}:{}", algo_id.to_string(), security_level.to_u8())
    }

    
    pub fn algorithm_metadata(algo_id: AlgoId) -> String {
        format!("metadata:{}", algo_id.to_string())
    }

    
    pub fn registry_config(program_id: &solana_sdk::pubkey::Pubkey) -> String {
        format!("config:{}", program_id)
    }

    
    pub fn algorithm_info(program_id: &solana_sdk::pubkey::Pubkey, algo_id: AlgoId) -> String {
        format!("info:{}:{}", program_id, algo_id.to_string())
    }

    
    pub fn account_data(account_pubkey: &solana_sdk::pubkey::Pubkey) -> String {
        format!("account:{}", account_pubkey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn test_cache_basic_operations() {
        let config = CacheConfig {
            enabled: true,
            max_size: 100,
            ttl: Duration::from_secs(60),
            cleanup_interval: Duration::from_secs(10),
        };
        
        let cache: RegistryCache<String, i32> = RegistryCache::new(config);
        
        
        cache.put("key1".to_string(), 42).await.unwrap();
        let value = cache.get(&"key1".to_string()).await;
        assert_eq!(value, Some(42));
        
        
        let missing = cache.get(&"missing".to_string()).await;
        assert_eq!(missing, None);
        
        
        let removed = cache.remove(&"key1".to_string()).await;
        assert_eq!(removed, Some(42));
        
        let after_remove = cache.get(&"key1".to_string()).await;
        assert_eq!(after_remove, None);
    }

    #[tokio::test]
    async fn test_cache_ttl() {
        let config = CacheConfig {
            enabled: true,
            max_size: 100,
            ttl: Duration::from_millis(50),
            cleanup_interval: Duration::from_secs(10),
        };
        
        let cache: RegistryCache<String, i32> = RegistryCache::new(config);
        
        cache.put("key1".to_string(), 42).await.unwrap();
        
        
        let value = cache.get(&"key1".to_string()).await;
        assert_eq!(value, Some(42));
        
        
        tokio::time::sleep(Duration::from_millis(100)).await;
        
        
        let expired = cache.get(&"key1".to_string()).await;
        assert_eq!(expired, None);
    }

    #[tokio::test]
    async fn test_cache_stats() {
        let config = CacheConfig::default();
        let cache: RegistryCache<String, i32> = RegistryCache::new(config);
        
        
        cache.put("key1".to_string(), 1).await.unwrap();
        cache.put("key2".to_string(), 2).await.unwrap();
        
        cache.get(&"key1".to_string()).await; 
        cache.get(&"key3".to_string()).await; 
        
        let stats = cache.stats().await;
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 1);
        assert_eq!(stats.insertions, 2);
        assert_eq!(stats.hit_rate(), 0.5);
    }

    #[tokio::test]
    async fn test_cache_disabled() {
        let config = CacheConfig {
            enabled: false,
            ..Default::default()
        };
        
        let cache: RegistryCache<String, i32> = RegistryCache::new(config);
        
        cache.put("key1".to_string(), 42).await.unwrap();
        let value = cache.get(&"key1".to_string()).await;
        assert_eq!(value, None); 
    }

    #[tokio::test]
    async fn test_cache_capacity() {
        let config = CacheConfig {
            enabled: true,
            max_size: 2,
            ttl: Duration::from_secs(60),
            cleanup_interval: Duration::from_secs(10),
        };
        
        let cache: RegistryCache<String, i32> = RegistryCache::new(config);
        
        cache.put("key1".to_string(), 1).await.unwrap();
        cache.put("key2".to_string(), 2).await.unwrap();
        cache.put("key3".to_string(), 3).await.unwrap(); 
        
        assert_eq!(cache.get(&"key1".to_string()).await, None);
        assert_eq!(cache.get(&"key2".to_string()).await, Some(2));
        assert_eq!(cache.get(&"key3".to_string()).await, Some(3));
    }

    #[tokio::test]
    async fn test_cache_clear() {
        let config = CacheConfig::default();
        let cache: RegistryCache<String, i32> = RegistryCache::new(config);
        
        cache.put("key1".to_string(), 1).await.unwrap();
        cache.put("key2".to_string(), 2).await.unwrap();
        
        assert_eq!(cache.len().await, 2);
        
        cache.clear().await;
        
        assert_eq!(cache.len().await, 0);
        assert!(cache.is_empty().await);
    }

    #[tokio::test]
    async fn test_cache_usage_info() {
        let config = CacheConfig::default();
        let cache: RegistryCache<String, i32> = RegistryCache::new(config);
        
        cache.put("key1".to_string(), 1).await.unwrap();
        cache.put("key2".to_string(), 2).await.unwrap();
        
        
        cache.get(&"key1".to_string()).await;
        cache.get(&"key1".to_string()).await;
        cache.get(&"key2".to_string()).await;
        
        let usage_info = cache.usage_info().await;
        assert_eq!(usage_info.current_size, 2);
        assert!(usage_info.utilization_rate > 0.0);
        assert!(usage_info.average_access_count > 1.0);
    }

    #[test]
    fn test_cache_key_generators() {
        use qf_registry::{AlgoId, SecurityLevel};
        use solana_sdk::pubkey::Pubkey;
        
        let validation_key = keys::algorithm_validation(AlgoId::Dilithium2, SecurityLevel::Level2);
        assert!(validation_key.contains("validation"));
        assert!(validation_key.contains("Dilithium2"));
        
        let metadata_key = keys::algorithm_metadata(AlgoId::Kyber512);
        assert!(metadata_key.contains("metadata"));
        assert!(metadata_key.contains("Kyber512"));
        
        let pubkey = Pubkey::new_unique();
        let config_key = keys::registry_config(&pubkey);
        assert!(config_key.contains("config"));
        assert!(config_key.contains(&pubkey.to_string()));
    }

    #[tokio::test]
    async fn test_manual_cleanup() {
        let config = CacheConfig {
            enabled: true,
            max_size: 100,
            ttl: Duration::from_millis(50),
            cleanup_interval: Duration::from_secs(3600), 
        };
        
        let cache: RegistryCache<String, i32> = RegistryCache::new(config);
        
        cache.put("key1".to_string(), 1).await.unwrap();
        cache.put("key2".to_string(), 2).await.unwrap();
        
        
        tokio::time::sleep(Duration::from_millis(100)).await;
        
        
        let expired_count = cache.cleanup().await;
        assert_eq!(expired_count, 2);
        assert_eq!(cache.len().await, 0);
    }
}
