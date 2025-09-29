use qf_transaction::{
    builder::TransactionBuilder,
    performance::{OptimizedBatchProcessor, SignatureCache, AdaptivePerformanceTuner},
    security::{SecurityManager, ConstantTimeOps, ReplayProtection},
    types::*,
};
use qf_hybrid::{HybridConfig, CryptoMode};
use solana_sdk::{pubkey::Pubkey, system_instruction};
use std::time::{Duration, Instant};
use tokio;

#[tokio::test]
async fn test_performance_optimization_integration() {
    let config = HybridConfig::new(CryptoMode::PostQuantum);
    
    // Test signature caching performance
    let cache = SignatureCache::new(100, Duration::from_secs(60));
    
    // Create test transaction
    let from = Pubkey::new_unique();
    let to = Pubkey::new_unique();
    let instruction = system_instruction::transfer(&from, &to, 1000000);
    
    let mut builder = TransactionBuilder::new(&config)
        .fee_payer(from)
        .add_instruction(instruction);
    
    let transaction = builder.build().unwrap();
    let quantum_transaction = QuantumTransaction::new(transaction, config.mode());
    let message_hash = qf_transaction::utils::hash_transaction_message(&quantum_transaction.transaction.message).unwrap();
    
    // First verification (should be slower)
    let start = Instant::now();
    for signature in &quantum_transaction.quantum_signatures {
        let _result = cache.get_or_verify(signature, &message_hash, || async {
            tokio::time::sleep(Duration::from_millis(1)).await;
            Ok(true)
        }).await.unwrap();
    }
    let first_time = start.elapsed();
    
    // Second verification (should be faster due to cache)
    let start = Instant::now();
    for signature in &quantum_transaction.quantum_signatures {
        let _result = cache.get_or_verify(signature, &message_hash, || async {
            Ok(false) // Should not be called
        }).await.unwrap();
    }
    let second_time = start.elapsed();
    
    // Cache should provide significant speedup
    assert!(second_time < first_time / 2, "Cache should provide at least 2x speedup");
    assert!(cache.get_hit_rate() > 0.0, "Cache should have hits");
}

#[tokio::test]
async fn test_batch_processing_performance() {
    let config = HybridConfig::new(CryptoMode::Classical); // Use classical for faster testing
    let processor = OptimizedBatchProcessor::new(10, 50);
    
    // Create batch of test transactions
    let mut transactions = Vec::new();
    for i in 0..20 {
        let from = Pubkey::new_unique();
        let to = Pubkey::new_unique();
        let instruction = system_instruction::transfer(&from, &to, 1000000 + i);
        
        let mut builder = TransactionBuilder::new(&config)
            .fee_payer(from)
            .add_instruction(instruction);
        
        let transaction = builder.build().unwrap();
        let quantum_transaction = QuantumTransaction::new(transaction, config.mode());
        transactions.push(quantum_transaction);
    }
    
    // Process batch
    let start = Instant::now();
    let result = processor.process_batch_optimized(&transactions).await.unwrap();
    let processing_time = start.elapsed();
    
    // Verify results
    assert_eq!(result.total_transactions, 20);
    assert!(result.throughput_tps > 0.0);
    assert!(processing_time < Duration::from_secs(5), "Batch processing should complete quickly");
    
    // Performance should be reasonable
    let expected_min_tps = 10.0; // Very conservative estimate
    assert!(result.throughput_tps > expected_min_tps, 
        "TPS {} should be greater than {}", result.throughput_tps, expected_min_tps);
}

#[tokio::test]
async fn test_adaptive_performance_tuning() {
    let tuner = AdaptivePerformanceTuner::new(50, 10);
    
    let initial_batch_size = tuner.get_optimal_batch_size();
    let initial_concurrency = tuner.get_optimal_concurrency();
    
    // Simulate good performance
    let good_metrics = qf_transaction::performance::PerformanceMetrics {
        total_transactions: 1000,
        successful_transactions: 980,
        failed_transactions: 20,
        peak_tps: 800.0,
        cache_hit_rate: 0.85,
        compute_efficiency: 0.98,
        average_processing_time: Duration::from_millis(100),
    };
    
    tuner.record_performance(&good_metrics);
    
    // Parameters should adapt to good performance
    let new_batch_size = tuner.get_optimal_batch_size();
    let new_concurrency = tuner.get_optimal_concurrency();
    
    // With good performance, parameters should increase or stay the same
    assert!(new_batch_size >= initial_batch_size);
    assert!(new_concurrency >= initial_concurrency);
}

#[tokio::test]
async fn test_security_integration() {
    let security_manager = SecurityManager::new();
    let config = HybridConfig::new(CryptoMode::PostQuantum);
    
    // Create test transaction
    let from = Pubkey::new_unique();
    let to = Pubkey::new_unique();
    let instruction = system_instruction::transfer(&from, &to, 1000000);
    
    let mut builder = TransactionBuilder::new(&config)
        .fee_payer(from)
        .add_instruction(instruction);
    
    let transaction = builder.build().unwrap();
    let mut quantum_transaction = QuantumTransaction::new(transaction, config.mode());
    
    // Add security metadata
    quantum_transaction.metadata.nonce = Some([42u8; 32]);
    quantum_transaction.metadata.created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    
    // First validation should succeed
    let result1 = security_manager.validate_transaction_security(
        &quantum_transaction,
        "test_client",
        None,
    );
    assert!(result1.is_ok(), "First validation should succeed");
    
    // Second validation with same nonce should fail (replay protection)
    let result2 = security_manager.validate_transaction_security(
        &quantum_transaction,
        "test_client",
        None,
    );
    assert!(result2.is_err(), "Replay attack should be detected");
}

#[tokio::test]
async fn test_constant_time_operations() {
    let data_a = vec![1, 2, 3, 4, 5];
    let data_b = vec![1, 2, 3, 4, 5];
    let data_c = vec![1, 2, 3, 4, 6];
    
    // Test constant-time equality
    assert!(ConstantTimeOps::ct_eq(&data_a, &data_b));
    assert!(!ConstantTimeOps::ct_eq(&data_a, &data_c));
    
    // Test constant-time selection
    let selected_true = ConstantTimeOps::ct_select(true, &data_a, &data_c);
    let selected_false = ConstantTimeOps::ct_select(false, &data_a, &data_c);
    
    assert_eq!(selected_true, data_a);
    assert_eq!(selected_false, data_c);
    
    // Test timing consistency (basic check)
    let mut timings = Vec::new();
    for _ in 0..10 {
        let start = Instant::now();
        let _result = ConstantTimeOps::ct_eq(&data_a, &data_b);
        timings.push(start.elapsed());
    }
    
    // Check that timings are reasonably consistent
    let avg_time = timings.iter().sum::<Duration>() / timings.len() as u32;
    let max_deviation = timings.iter()
        .map(|&t| t.abs_diff(avg_time))
        .max()
        .unwrap_or(Duration::ZERO);
    
    // Allow up to 50% deviation (generous for testing)
    let max_allowed_deviation = avg_time / 2;
    assert!(max_deviation <= max_allowed_deviation, 
        "Timing deviation {} should be <= {}", 
        max_deviation.as_nanos(), max_allowed_deviation.as_nanos());
}

#[tokio::test]
async fn test_replay_protection() {
    let protection = ReplayProtection::new(100, Duration::from_secs(60));
    
    let nonce1 = [1u8; 32];
    let nonce2 = [2u8; 32];
    let tx_hash = [42u8; 32];
    
    // First use should succeed
    assert!(protection.check_nonce(&nonce1, &tx_hash, None).is_ok());
    assert!(protection.check_nonce(&nonce2, &tx_hash, None).is_ok());
    
    // Replay should fail
    assert!(protection.check_nonce(&nonce1, &tx_hash, None).is_err());
    
    // Different transaction hash with same nonce should also fail
    let different_tx_hash = [43u8; 32];
    assert!(protection.check_nonce(&nonce1, &different_tx_hash, None).is_err());
    
    // Check statistics
    let stats = protection.get_stats();
    assert!(stats.active_nonces > 0);
    assert!(stats.utilization > 0.0);
}

#[tokio::test]
async fn test_performance_security_balance() {
    // Test that security measures don't excessively impact performance
    let config = HybridConfig::new(CryptoMode::Classical);
    let security_manager = SecurityManager::new();
    
    // Create test transaction
    let from = Pubkey::new_unique();
    let to = Pubkey::new_unique();
    let instruction = system_instruction::transfer(&from, &to, 1000000);
    
    let mut builder = TransactionBuilder::new(&config)
        .fee_payer(from)
        .add_instruction(instruction);
    
    let transaction = builder.build().unwrap();
    let mut quantum_transaction = QuantumTransaction::new(transaction, config.mode());
    
    quantum_transaction.metadata.nonce = Some([42u8; 32]);
    quantum_transaction.metadata.created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    
    // Measure performance with security validation
    let start = Instant::now();
    for i in 0..10 {
        let client_id = format!("client_{}", i);
        let mut tx = quantum_transaction.clone();
        tx.metadata.nonce = Some([i as u8; 32]); // Unique nonce for each
        
        let _result = security_manager.validate_transaction_security(
            &tx,
            &client_id,
            None,
        );
    }
    let security_time = start.elapsed();
    
    // Measure performance without security validation
    let start = Instant::now();
    for _i in 0..10 {
        // Simulate minimal processing
        tokio::time::sleep(Duration::from_micros(1)).await;
    }
    let baseline_time = start.elapsed();
    
    // Security overhead should be reasonable (less than 10x baseline)
    let overhead_ratio = security_time.as_nanos() as f64 / baseline_time.as_nanos() as f64;
    assert!(overhead_ratio < 10.0, 
        "Security overhead ratio {} should be reasonable", overhead_ratio);
    
    // Absolute performance should still be good (less than 1ms per validation)
    let avg_validation_time = security_time / 10;
    assert!(avg_validation_time < Duration::from_millis(1),
        "Average validation time {:?} should be under 1ms", avg_validation_time);
}

#[tokio::test]
async fn test_crypto_mode_performance_comparison() {
    let modes = vec![
        CryptoMode::Classical,
        CryptoMode::PostQuantum,
        CryptoMode::Hybrid,
    ];
    
    let mut results = Vec::new();
    
    for mode in modes {
        let config = HybridConfig::new(mode);
        let cache = SignatureCache::new(50, Duration::from_secs(60));
        
        // Create test transaction
        let from = Pubkey::new_unique();
        let to = Pubkey::new_unique();
        let instruction = system_instruction::transfer(&from, &to, 1000000);
        
        let mut builder = TransactionBuilder::new(&config)
            .fee_payer(from)
            .add_instruction(instruction);
        
        let transaction = builder.build().unwrap();
        let quantum_transaction = QuantumTransaction::new(transaction, mode);
        let message_hash = qf_transaction::utils::hash_transaction_message(&quantum_transaction.transaction.message).unwrap();
        
        // Measure verification performance
        let start = Instant::now();
        for signature in &quantum_transaction.quantum_signatures {
            let _result = cache.get_or_verify(signature, &message_hash, || async {
                // Simulate verification delay based on crypto mode
                let delay = match mode {
                    CryptoMode::Classical => Duration::from_micros(50),
                    CryptoMode::PostQuantum => Duration::from_micros(200),
                    CryptoMode::Hybrid => Duration::from_micros(125),
                };
                tokio::time::sleep(delay).await;
                Ok(true)
            }).await.unwrap();
        }
        let verification_time = start.elapsed();
        
        results.push((mode, verification_time, quantum_transaction.size()));
    }
    
    // Verify performance characteristics
    for (mode, time, size) in &results {
        println!("Mode: {:?}, Time: {:?}, Size: {} bytes", mode, time, size);
        
        // All modes should complete in reasonable time
        assert!(*time < Duration::from_secs(1), 
            "Verification for {:?} should complete quickly", mode);
        
        // Transaction size should be reasonable
        assert!(*size < 10000, 
            "Transaction size for {:?} should be reasonable", mode);
    }
    
    // Classical should be fastest
    let classical_time = results.iter()
        .find(|(mode, _, _)| *mode == CryptoMode::Classical)
        .map(|(_, time, _)| *time)
        .unwrap();
    
    let pq_time = results.iter()
        .find(|(mode, _, _)| *mode == CryptoMode::PostQuantum)
        .map(|(_, time, _)| *time)
        .unwrap();
    
    // Post-quantum should be slower than classical (but not excessively)
    assert!(pq_time >= classical_time, "Post-quantum should be slower than classical");
    assert!(pq_time < classical_time * 10, "Post-quantum shouldn't be more than 10x slower");
}

#[tokio::test]
async fn test_memory_security() {
    use qf_transaction::security::SecureMemory;
    
    // Test secure memory container
    let sensitive_data = vec![1, 2, 3, 4, 5];
    let mut secure_container = SecureMemory::new(sensitive_data.clone());
    
    // Verify data integrity
    assert_eq!(secure_container.access(), &sensitive_data);
    
    // Verify access counting
    assert_eq!(secure_container.access_count(), 1);
    let _data = secure_container.access();
    assert_eq!(secure_container.access_count(), 2);
    
    // Verify age tracking
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(secure_container.age() > Duration::ZERO);
    
    // Test data modification
    {
        let data_mut = secure_container.access_mut();
        data_mut[0] = 99;
    }
    assert_eq!(secure_container.access()[0], 99);
    
    // Container should automatically zeroize on drop
    drop(secure_container);
    // Note: We can't verify zeroization directly in safe Rust,
    // but the SecureMemory implementation handles this
}

#[tokio::test]
async fn test_comprehensive_security_performance() {
    // Integration test combining all security and performance features
    let config = HybridConfig::new(CryptoMode::Hybrid);
    let security_manager = SecurityManager::new();
    let processor = OptimizedBatchProcessor::new(5, 20);
    
    // Create batch of transactions with security metadata
    let mut transactions = Vec::new();
    for i in 0..10 {
        let from = Pubkey::new_unique();
        let to = Pubkey::new_unique();
        let instruction = system_instruction::transfer(&from, &to, 1000000 + i);
        
        let mut builder = TransactionBuilder::new(&config)
            .fee_payer(from)
            .add_instruction(instruction);
        
        let transaction = builder.build().unwrap();
        let mut quantum_transaction = QuantumTransaction::new(transaction, config.mode());
        
        // Add unique nonce for each transaction
        quantum_transaction.metadata.nonce = Some([i as u8; 32]);
        quantum_transaction.metadata.created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        
        transactions.push(quantum_transaction);
    }
    
    // Validate security for all transactions
    let security_start = Instant::now();
    for (i, transaction) in transactions.iter().enumerate() {
        let client_id = format!("client_{}", i % 3); // 3 different clients
        let result = security_manager.validate_transaction_security(
            transaction,
            &client_id,
            None,
        );
        assert!(result.is_ok(), "Security validation should pass for transaction {}", i);
    }
    let security_time = security_start.elapsed();
    
    // Process batch with performance optimization
    let processing_start = Instant::now();
    let batch_result = processor.process_batch_optimized(&transactions).await.unwrap();
    let processing_time = processing_start.elapsed();
    
    // Verify results
    assert_eq!(batch_result.total_transactions, 10);
    assert!(batch_result.throughput_tps > 0.0);
    
    // Combined security + performance should still be reasonable
    let total_time = security_time + processing_time;
    assert!(total_time < Duration::from_secs(5), 
        "Combined security and performance processing should complete in reasonable time");
    
    // Get final security metrics
    let security_metrics = security_manager.get_security_metrics();
    assert!(security_metrics.replay_protection.active_nonces > 0);
    
    println!("Integration test completed:");
    println!("  Security validation time: {:?}", security_time);
    println!("  Batch processing time: {:?}", processing_time);
    println!("  Total time: {:?}", total_time);
    println!("  Throughput: {:.1} TPS", batch_result.throughput_tps);
    println!("  Active nonces: {}", security_metrics.replay_protection.active_nonces);
}
