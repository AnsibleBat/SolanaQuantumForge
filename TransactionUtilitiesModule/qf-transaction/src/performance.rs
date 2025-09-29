use crate::{errors::*, types::*};
use std::{
    collections::{HashMap, LRUCache},
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

/// High-performance signature verification cache with LRU eviction
pub struct SignatureCache {
    cache: Arc<RwLock<LRUCache<SignatureCacheKey, bool>>>,
    hit_count: Arc<RwLock<u64>>,
    miss_count: Arc<RwLock<u64>>,
    max_size: usize,
    ttl: Duration,
}

#[derive(Hash, Eq, PartialEq, Clone)]
struct SignatureCacheKey {
    signature_hash: [u8; 32],
    public_key_hash: [u8; 32],
    message_hash: [u8; 32],
    algorithm: SignatureAlgorithm,
}

impl SignatureCache {
    pub fn new(max_size: usize, ttl: Duration) -> Self {
        Self {
            cache: Arc::new(RwLock::new(LRUCache::new(max_size))),
            hit_count: Arc::new(RwLock::new(0)),
            miss_count: Arc::new(RwLock::new(0)),
            max_size,
            ttl,
        }
    }

    pub async fn get_or_verify<F, Fut>(
        &self,
        signature: &QuantumSignature,
        message_hash: &[u8; 32],
        verify_fn: F,
    ) -> Result<bool, TransactionError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<bool, TransactionError>>,
    {
        let key = self.create_cache_key(signature, message_hash);

        // Try cache first
        if let Some(cached_result) = self.lookup(&key).await {
            return Ok(cached_result);
        }

        // Cache miss - perform verification
        let result = verify_fn().await?;
        self.insert(key, result).await;

        Ok(result)
    }

    async fn lookup(&self, key: &SignatureCacheKey) -> Option<bool> {
        let cache = self.cache.read().unwrap();
        if let Some(&result) = cache.get(key) {
            *self.hit_count.write().unwrap() += 1;
            Some(result)
        } else {
            *self.miss_count.write().unwrap() += 1;
            None
        }
    }

    async fn insert(&self, key: SignatureCacheKey, result: bool) {
        let mut cache = self.cache.write().unwrap();
        cache.put(key, result);
    }

    fn create_cache_key(&self, signature: &QuantumSignature, message_hash: &[u8; 32]) -> SignatureCacheKey {
        use sha2::{Digest, Sha256};
        
        let mut hasher = Sha256::new();
        hasher.update(&signature.signature_data);
        let signature_hash: [u8; 32] = hasher.finalize().into();

        let mut hasher = Sha256::new();
        hasher.update(&signature.public_key.key_data);
        let public_key_hash: [u8; 32] = hasher.finalize().into();

        SignatureCacheKey {
            signature_hash,
            public_key_hash,
            message_hash: *message_hash,
            algorithm: signature.algorithm,
        }
    }

    pub fn get_hit_rate(&self) -> f64 {
        let hits = *self.hit_count.read().unwrap();
        let misses = *self.miss_count.read().unwrap();
        let total = hits + misses;
        
        if total == 0 {
            0.0
        } else {
            hits as f64 / total as f64
        }
    }

    pub fn clear(&self) {
        let mut cache = self.cache.write().unwrap();
        cache.clear();
        *self.hit_count.write().unwrap() = 0;
        *self.miss_count.write().unwrap() = 0;
    }
}

/// Optimized batch processor with parallel execution and load balancing
pub struct OptimizedBatchProcessor {
    max_concurrent: usize,
    semaphore: Arc<Semaphore>,
    signature_cache: Arc<SignatureCache>,
    performance_metrics: Arc<RwLock<PerformanceMetrics>>,
}

#[derive(Debug, Clone, Default)]
pub struct PerformanceMetrics {
    pub total_transactions: u64,
    pub successful_transactions: u64,
    pub failed_transactions: u64,
    pub average_processing_time: Duration,
    pub peak_tps: f64,
    pub cache_hit_rate: f64,
    pub compute_efficiency: f64,
}

impl OptimizedBatchProcessor {
    pub fn new(max_concurrent: usize, cache_size: usize) -> Self {
        Self {
            max_concurrent,
            semaphore: Arc::new(Semaphore::new(max_concurrent)),
            signature_cache: Arc::new(SignatureCache::new(cache_size, Duration::from_secs(300))),
            performance_metrics: Arc::new(RwLock::new(PerformanceMetrics::default())),
        }
    }

    pub async fn process_batch_optimized(
        &self,
        transactions: &[QuantumTransaction],
    ) -> Result<BatchProcessingResult, TransactionError> {
        let start_time = Instant::now();
        let total_count = transactions.len();

        // Sort transactions by complexity for optimal scheduling
        let mut indexed_transactions: Vec<(usize, &QuantumTransaction)> = 
            transactions.iter().enumerate().collect();
        
        indexed_transactions.sort_by_key(|(_, tx)| self.estimate_transaction_complexity(tx));

        // Process in parallel with semaphore-controlled concurrency
        let tasks: Vec<_> = indexed_transactions
            .into_iter()
            .map(|(index, transaction)| {
                let semaphore = Arc::clone(&self.semaphore);
                let cache = Arc::clone(&self.signature_cache);
                let transaction = transaction.clone();
                
                tokio::spawn(async move {
                    let _permit = semaphore.acquire().await.unwrap();
                    let result = Self::process_single_transaction_optimized(&transaction, &cache).await;
                    (index, result)
                })
            })
            .collect();

        // Collect results
        let mut results = vec![None; total_count];
        let mut successful_count = 0;

        for task in tasks {
            let (index, result) = task.await.unwrap();
            match result {
                Ok(_) => {
                    successful_count += 1;
                    results[index] = Some(Ok(()));
                }
                Err(e) => {
                    results[index] = Some(Err(e));
                }
            }
        }

        let processing_time = start_time.elapsed();
        let tps = if processing_time.as_secs_f64() > 0.0 {
            successful_count as f64 / processing_time.as_secs_f64()
        } else {
            0.0
        };

        // Update metrics
        self.update_metrics(total_count, successful_count, processing_time, tps).await;

        Ok(BatchProcessingResult {
            total_transactions: total_count,
            successful_transactions: successful_count,
            failed_transactions: total_count - successful_count,
            processing_time,
            throughput_tps: tps,
            cache_hit_rate: self.signature_cache.get_hit_rate(),
        })
    }

    async fn process_single_transaction_optimized(
        transaction: &QuantumTransaction,
        cache: &SignatureCache,
    ) -> Result<(), TransactionError> {
        let message_hash = crate::utils::hash_transaction_message(&transaction.transaction.message)?;

        // Verify all signatures with caching
        for signature in &transaction.quantum_signatures {
            let is_valid = cache.get_or_verify(signature, &message_hash, || async {
                crate::verify::verify_quantum_signature_async(signature, &message_hash).await
            }).await?;

            if !is_valid {
                return Err(TransactionError::invalid_signature("Signature verification failed".to_string()));
            }
        }

        Ok(())
    }

    fn estimate_transaction_complexity(&self, transaction: &QuantumTransaction) -> u32 {
        let mut complexity = 0;

        // Base complexity from instruction count
        complexity += transaction.transaction.message.instructions.len() as u32 * 10;

        // Signature complexity
        for signature in &transaction.quantum_signatures {
            complexity += match signature.algorithm {
                SignatureAlgorithm::Ed25519 => 50,
                SignatureAlgorithm::Dilithium2 => 100,
                SignatureAlgorithm::Dilithium3 => 150,
                SignatureAlgorithm::Dilithium5 => 200,
            };
        }

        // Multisig complexity
        if transaction.quantum_signatures.len() > 1 {
            complexity += transaction.quantum_signatures.len() as u32 * 25;
        }

        complexity
    }

    async fn update_metrics(
        &self,
        total: usize,
        successful: usize,
        processing_time: Duration,
        tps: f64,
    ) {
        let mut metrics = self.performance_metrics.write().unwrap();
        
        metrics.total_transactions += total as u64;
        metrics.successful_transactions += successful as u64;
        metrics.failed_transactions += (total - successful) as u64;
        
        // Update average processing time (exponential moving average)
        let alpha = 0.1;
        metrics.average_processing_time = Duration::from_nanos(
            (metrics.average_processing_time.as_nanos() as f64 * (1.0 - alpha) +
             processing_time.as_nanos() as f64 * alpha) as u64
        );
        
        if tps > metrics.peak_tps {
            metrics.peak_tps = tps;
        }
        
        metrics.cache_hit_rate = self.signature_cache.get_hit_rate();
        metrics.compute_efficiency = successful as f64 / total as f64;
    }

    pub fn get_metrics(&self) -> PerformanceMetrics {
        self.performance_metrics.read().unwrap().clone()
    }
}

#[derive(Debug, Clone)]
pub struct BatchProcessingResult {
    pub total_transactions: usize,
    pub successful_transactions: usize,
    pub failed_transactions: usize,
    pub processing_time: Duration,
    pub throughput_tps: f64,
    pub cache_hit_rate: f64,
}

/// Memory pool for reusing transaction objects to reduce allocations
pub struct TransactionPool {
    pool: Arc<RwLock<Vec<QuantumTransaction>>>,
    max_size: usize,
    allocated_count: Arc<RwLock<usize>>,
}

impl TransactionPool {
    pub fn new(max_size: usize) -> Self {
        Self {
            pool: Arc::new(RwLock::new(Vec::with_capacity(max_size))),
            max_size,
            allocated_count: Arc::new(RwLock::new(0)),
        }
    }

    pub fn acquire(&self) -> Option<QuantumTransaction> {
        let mut pool = self.pool.write().unwrap();
        if let Some(mut transaction) = pool.pop() {
            // Reset transaction for reuse
            transaction.quantum_signatures.clear();
            transaction.metadata = TransactionMetadata::default();
            Some(transaction)
        } else if *self.allocated_count.read().unwrap() < self.max_size {
            *self.allocated_count.write().unwrap() += 1;
            Some(QuantumTransaction::default())
        } else {
            None
        }
    }

    pub fn release(&self, transaction: QuantumTransaction) {
        let mut pool = self.pool.write().unwrap();
        if pool.len() < self.max_size {
            pool.push(transaction);
        }
    }

    pub fn pool_size(&self) -> usize {
        self.pool.read().unwrap().len()
    }

    pub fn allocated_count(&self) -> usize {
        *self.allocated_count.read().unwrap()
    }
}

/// Adaptive performance tuner that adjusts parameters based on system performance
pub struct AdaptivePerformanceTuner {
    current_batch_size: Arc<RwLock<usize>>,
    current_concurrency: Arc<RwLock<usize>>,
    performance_history: Arc<RwLock<Vec<PerformanceSnapshot>>>,
    tuning_interval: Duration,
    last_tuning: Arc<RwLock<Instant>>,
}

#[derive(Debug, Clone)]
struct PerformanceSnapshot {
    timestamp: Instant,
    tps: f64,
    batch_size: usize,
    concurrency: usize,
    cache_hit_rate: f64,
    error_rate: f64,
}

impl AdaptivePerformanceTuner {
    pub fn new(initial_batch_size: usize, initial_concurrency: usize) -> Self {
        Self {
            current_batch_size: Arc::new(RwLock::new(initial_batch_size)),
            current_concurrency: Arc::new(RwLock::new(initial_concurrency)),
            performance_history: Arc::new(RwLock::new(Vec::new())),
            tuning_interval: Duration::from_secs(30),
            last_tuning: Arc::new(RwLock::new(Instant::now())),
        }
    }

    pub fn record_performance(&self, metrics: &PerformanceMetrics) {
        let mut history = self.performance_history.write().unwrap();
        
        let snapshot = PerformanceSnapshot {
            timestamp: Instant::now(),
            tps: metrics.peak_tps,
            batch_size: *self.current_batch_size.read().unwrap(),
            concurrency: *self.current_concurrency.read().unwrap(),
            cache_hit_rate: metrics.cache_hit_rate,
            error_rate: 1.0 - metrics.compute_efficiency,
        };

        history.push(snapshot);

        // Keep only recent history (last 100 snapshots)
        if history.len() > 100 {
            history.remove(0);
        }

        // Trigger tuning if interval has passed
        let mut last_tuning = self.last_tuning.write().unwrap();
        if last_tuning.elapsed() >= self.tuning_interval {
            self.tune_parameters();
            *last_tuning = Instant::now();
        }
    }

    fn tune_parameters(&self) {
        let history = self.performance_history.read().unwrap();
        if history.len() < 5 {
            return; // Not enough data
        }

        let recent_performance: Vec<_> = history.iter().rev().take(5).collect();
        let avg_tps: f64 = recent_performance.iter().map(|s| s.tps).sum::<f64>() / recent_performance.len() as f64;
        let avg_error_rate: f64 = recent_performance.iter().map(|s| s.error_rate).sum::<f64>() / recent_performance.len() as f64;

        let mut batch_size = self.current_batch_size.write().unwrap();
        let mut concurrency = self.current_concurrency.write().unwrap();

        // Adjust batch size based on TPS and error rate
        if avg_error_rate < 0.05 && avg_tps > 500.0 {
            // Low error rate and good TPS - increase batch size
            *batch_size = (*batch_size * 110 / 100).min(1000);
        } else if avg_error_rate > 0.15 || avg_tps < 100.0 {
            // High error rate or low TPS - decrease batch size
            *batch_size = (*batch_size * 90 / 100).max(10);
        }

        // Adjust concurrency based on system performance
        if avg_tps > 800.0 && avg_error_rate < 0.05 {
            // High performance - increase concurrency
            *concurrency = (*concurrency + 2).min(50);
        } else if avg_tps < 200.0 || avg_error_rate > 0.20 {
            // Poor performance - decrease concurrency
            *concurrency = (*concurrency).saturating_sub(1).max(1);
        }
    }

    pub fn get_optimal_batch_size(&self) -> usize {
        *self.current_batch_size.read().unwrap()
    }

    pub fn get_optimal_concurrency(&self) -> usize {
        *self.current_concurrency.read().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_signature_cache() {
        let cache = SignatureCache::new(100, Duration::from_secs(60));
        
        // Create test signature
        let signature = QuantumSignature {
            algorithm: SignatureAlgorithm::Ed25519,
            signature_data: vec![1, 2, 3, 4],
            public_key: QuantumPublicKey {
                algorithm: SignatureAlgorithm::Ed25519,
                key_data: vec![5, 6, 7, 8],
                key_id: None,
            },
        };
        let message_hash = [9u8; 32];

        // First call should miss cache
        let result1 = cache.get_or_verify(&signature, &message_hash, || async {
            Ok(true)
        }).await.unwrap();
        
        assert!(result1);
        assert!(cache.get_hit_rate() < 1.0); // Should have at least one miss

        // Second call should hit cache
        let result2 = cache.get_or_verify(&signature, &message_hash, || async {
            Ok(false) // This shouldn't be called due to cache hit
        }).await.unwrap();
        
        assert!(result2); // Should return cached value (true)
    }

    #[test]
    fn test_transaction_pool() {
        let pool = TransactionPool::new(5);
        
        // Acquire transactions
        let tx1 = pool.acquire().unwrap();
        let tx2 = pool.acquire().unwrap();
        
        assert_eq!(pool.allocated_count(), 2);
        assert_eq!(pool.pool_size(), 0);

        // Release transactions
        pool.release(tx1);
        pool.release(tx2);
        
        assert_eq!(pool.pool_size(), 2);
        
        // Reacquire should reuse pooled objects
        let _tx3 = pool.acquire().unwrap();
        assert_eq!(pool.pool_size(), 1);
    }

    #[test]
    fn test_adaptive_tuner() {
        let tuner = AdaptivePerformanceTuner::new(100, 10);
        
        let initial_batch_size = tuner.get_optimal_batch_size();
        let initial_concurrency = tuner.get_optimal_concurrency();
        
        assert_eq!(initial_batch_size, 100);
        assert_eq!(initial_concurrency, 10);

        // Simulate good performance
        let good_metrics = PerformanceMetrics {
            total_transactions: 1000,
            successful_transactions: 980,
            failed_transactions: 20,
            peak_tps: 600.0,
            cache_hit_rate: 0.85,
            compute_efficiency: 0.98,
            ..Default::default()
        };

        tuner.record_performance(&good_metrics);
        
        // Parameters might be adjusted based on performance
        // (actual tuning happens after interval, so immediate changes may not occur)
    }
}
