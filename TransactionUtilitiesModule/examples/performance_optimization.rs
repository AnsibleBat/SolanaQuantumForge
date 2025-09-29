use qf_transaction::{
    builder::TransactionBuilder,
    performance::{OptimizedBatchProcessor, SignatureCache, AdaptivePerformanceTuner},
    security::SecurityManager,
    types::*,
};
use qf_transaction_client::{
    performance::{PerformanceOptimizedClient, AdaptiveConfig},
    QuantumTransactionClient,
};
use qf_hybrid::{HybridConfig, CryptoMode};
use solana_sdk::{pubkey::Pubkey, system_instruction};
use std::time::{Duration, Instant};
use tokio;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    println!("🚀 Quantum Transaction Performance Optimization Demo");
    println!("==================================================");

    // Initialize quantum-safe configuration
    let config = HybridConfig::new(CryptoMode::PostQuantum);
    
    // Create performance-optimized client
    let client = PerformanceOptimizedClient::new("https://api.devnet.solana.com")?;
    
    // Demonstrate signature caching
    demonstrate_signature_caching(&config).await?;
    
    // Demonstrate batch processing optimization
    demonstrate_batch_optimization(&config, &client).await?;
    
    // Demonstrate adaptive performance tuning
    demonstrate_adaptive_tuning(&config).await?;
    
    // Demonstrate security-performance balance
    demonstrate_security_performance_balance(&config).await?;

    println!("\n✅ Performance optimization demonstration completed!");
    Ok(())
}

async fn demonstrate_signature_caching(config: &HybridConfig) -> Result<(), Box<dyn std::error::Error>> {
    println!("\n📈 Signature Verification Caching Demo");
    println!("-------------------------------------");

    let cache = SignatureCache::new(1000, Duration::from_secs(300));
    
    // Create test transaction
    let from = Pubkey::new_unique();
    let to = Pubkey::new_unique();
    let instruction = system_instruction::transfer(&from, &to, 1000000);
    
    let mut builder = TransactionBuilder::new(config)
        .fee_payer(from)
        .add_instruction(instruction);
    
    let transaction = builder.build()?;
    let quantum_transaction = QuantumTransaction::new(transaction, config.mode());
    
    // First verification (cache miss)
    let start = Instant::now();
    let message_hash = qf_transaction::utils::hash_transaction_message(&quantum_transaction.transaction.message)?;
    
    for signature in &quantum_transaction.quantum_signatures {
        let _result = cache.get_or_verify(signature, &message_hash, || async {
            // Simulate verification work
            tokio::time::sleep(Duration::from_millis(10)).await;
            Ok(true)
        }).await?;
    }
    let first_duration = start.elapsed();
    
    // Second verification (cache hit)
    let start = Instant::now();
    for signature in &quantum_transaction.quantum_signatures {
        let _result = cache.get_or_verify(signature, &message_hash, || async {
            // This shouldn't be called due to cache hit
            Ok(true)
        }).await?;
    }
    let second_duration = start.elapsed();
    
    println!("  First verification (cache miss): {:?}", first_duration);
    println!("  Second verification (cache hit): {:?}", second_duration);
    println!("  Cache hit rate: {:.2}%", cache.get_hit_rate() * 100.0);
    println!("  Performance improvement: {:.1}x faster", 
        first_duration.as_nanos() as f64 / second_duration.as_nanos() as f64);

    Ok(())
}

async fn demonstrate_batch_optimization(
    config: &HybridConfig,
    client: &PerformanceOptimizedClient,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("\n⚡ Batch Processing Optimization Demo");
    println!("-----------------------------------");

    // Create test transactions
    let mut transactions = Vec::new();
    for i in 0..100 {
        let from = Pubkey::new_unique();
        let to = Pubkey::new_unique();
        let instruction = system_instruction::transfer(&from, &to, 1000000 + i);
        
        let mut builder = TransactionBuilder::new(config)
            .fee_payer(from)
            .add_instruction(instruction);
        
        let transaction = builder.build()?;
        let quantum_transaction = QuantumTransaction::new(transaction, config.mode());
        transactions.push(quantum_transaction);
    }

    println!("  Created {} test transactions", transactions.len());

    // Standard batch processing
    let start = Instant::now();
    let standard_processor = OptimizedBatchProcessor::new(10, 100); // Lower concurrency
    let standard_result = standard_processor.process_batch_optimized(&transactions).await?;
    let standard_duration = start.elapsed();

    // Optimized batch processing
    let start = Instant::now();
    let optimized_result = client.submit_transactions_optimized(&transactions, "demo_client").await?;
    let optimized_duration = start.elapsed();

    println!("  Standard Processing:");
    println!("    Duration: {:?}", standard_duration);
    println!("    TPS: {:.1}", standard_result.throughput_tps);
    println!("    Cache Hit Rate: {:.1}%", standard_result.cache_hit_rate * 100.0);

    println!("  Optimized Processing:");
    println!("    Duration: {:?}", optimized_duration);
    println!("    TPS: {:.1}", optimized_result.throughput_tps);
    println!("    Success Rate: {:.1}%", 
        optimized_result.successful_transactions as f64 / optimized_result.total_transactions as f64 * 100.0);

    let improvement = optimized_result.throughput_tps / standard_result.throughput_tps;
    println!("  Performance Improvement: {:.1}x faster", improvement);

    Ok(())
}

async fn demonstrate_adaptive_tuning(config: &HybridConfig) -> Result<(), Box<dyn std::error::Error>> {
    println!("\n🎯 Adaptive Performance Tuning Demo");
    println!("----------------------------------");

    let tuner = AdaptivePerformanceTuner::new(50, 10);
    
    // Simulate different performance scenarios
    let scenarios = vec![
        ("High Performance", 800.0, 0.02),
        ("Medium Performance", 400.0, 0.08),
        ("Low Performance", 150.0, 0.20),
        ("Recovery", 600.0, 0.05),
    ];

    for (scenario_name, tps, error_rate) in scenarios {
        println!("  Scenario: {}", scenario_name);
        
        let initial_batch_size = tuner.get_optimal_batch_size();
        let initial_concurrency = tuner.get_optimal_concurrency();
        
        // Simulate performance metrics
        let metrics = qf_transaction::performance::PerformanceMetrics {
            total_transactions: 1000,
            successful_transactions: (1000.0 * (1.0 - error_rate)) as u64,
            failed_transactions: (1000.0 * error_rate) as u64,
            peak_tps: tps,
            cache_hit_rate: 0.85,
            compute_efficiency: 1.0 - error_rate,
            average_processing_time: Duration::from_millis((1000.0 / tps) as u64),
        };

        tuner.record_performance(&metrics);
        
        let new_batch_size = tuner.get_optimal_batch_size();
        let new_concurrency = tuner.get_optimal_concurrency();
        
        println!("    TPS: {:.1}, Error Rate: {:.1}%", tps, error_rate * 100.0);
        println!("    Batch Size: {} -> {}", initial_batch_size, new_batch_size);
        println!("    Concurrency: {} -> {}", initial_concurrency, new_concurrency);
        
        // Small delay to simulate time passing
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    Ok(())
}

async fn demonstrate_security_performance_balance(config: &HybridConfig) -> Result<(), Box<dyn std::error::Error>> {
    println!("\n🛡️ Security-Performance Balance Demo");
    println!("-----------------------------------");

    let security_manager = SecurityManager::new();
    
    // Create test transaction
    let from = Pubkey::new_unique();
    let to = Pubkey::new_unique();
    let instruction = system_instruction::transfer(&from, &to, 1000000);
    
    let mut builder = TransactionBuilder::new(config)
        .fee_payer(from)
        .add_instruction(instruction);
    
    let transaction = builder.build()?;
    let mut quantum_transaction = QuantumTransaction::new(transaction, config.mode());
    
    // Add nonce for replay protection
    quantum_transaction.metadata.nonce = Some([42u8; 32]);
    quantum_transaction.metadata.created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Test different security levels
    let security_levels = vec![
        ("Basic", false, false),
        ("With Rate Limiting", true, false),
        ("Full Security", true, true),
    ];

    for (level_name, enable_rate_limiting, enable_replay_protection) in security_levels {
        println!("  Security Level: {}", level_name);
        
        let start = Instant::now();
        
        // Simulate multiple requests
        for i in 0..10 {
            let client_id = format!("client_{}", i % 3); // 3 different clients
            
            let result = if enable_rate_limiting || enable_replay_protection {
                security_manager.validate_transaction_security(
                    &quantum_transaction,
                    &client_id,
                    Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))),
                )
            } else {
                Ok(()) // Skip security validation
            };
            
            match result {
                Ok(()) => {
                    // Simulate transaction processing
                    tokio::time::sleep(Duration::from_micros(100)).await;
                }
                Err(e) => {
                    println!("    Security violation detected: {}", e);
                }
            }
        }
        
        let duration = start.elapsed();
        let tps = 10.0 / duration.as_secs_f64();
        
        println!("    Processing Time: {:?}", duration);
        println!("    Effective TPS: {:.1}", tps);
        
        let metrics = security_manager.get_security_metrics();
        println!("    Active Nonces: {}", metrics.replay_protection.active_nonces);
        println!("    High Severity Events: {}", metrics.high_severity_events);
    }

    Ok(())
}

/// Benchmark different crypto modes for performance comparison
async fn benchmark_crypto_modes() -> Result<(), Box<dyn std::error::Error>> {
    println!("\n📊 Crypto Mode Performance Benchmark");
    println!("------------------------------------");

    let modes = vec![
        ("Classical", CryptoMode::Classical),
        ("Post-Quantum", CryptoMode::PostQuantum),
        ("Hybrid", CryptoMode::Hybrid),
    ];

    for (mode_name, crypto_mode) in modes {
        println!("  Mode: {}", mode_name);
        
        let config = HybridConfig::new(crypto_mode);
        let cache = SignatureCache::new(100, Duration::from_secs(60));
        
        // Create test transaction
        let from = Pubkey::new_unique();
        let to = Pubkey::new_unique();
        let instruction = system_instruction::transfer(&from, &to, 1000000);
        
        let mut builder = TransactionBuilder::new(&config)
            .fee_payer(from)
            .add_instruction(instruction);
        
        let transaction = builder.build()?;
        let quantum_transaction = QuantumTransaction::new(transaction, crypto_mode);
        
        // Benchmark signature verification
        let start = Instant::now();
        let message_hash = qf_transaction::utils::hash_transaction_message(&quantum_transaction.transaction.message)?;
        
        for signature in &quantum_transaction.quantum_signatures {
            let _result = cache.get_or_verify(signature, &message_hash, || async {
                // Simulate verification based on crypto mode
                let delay = match crypto_mode {
                    CryptoMode::Classical => Duration::from_micros(100),
                    CryptoMode::PostQuantum => Duration::from_micros(800),
                    CryptoMode::Hybrid => Duration::from_micros(450),
                };
                tokio::time::sleep(delay).await;
                Ok(true)
            }).await?;
        }
        
        let duration = start.elapsed();
        let ops_per_sec = 1.0 / duration.as_secs_f64();
        
        println!("    Verification Time: {:?}", duration);
        println!("    Operations/sec: {:.1}", ops_per_sec);
        
        // Estimate transaction size
        let tx_size = quantum_transaction.size();
        println!("    Transaction Size: {} bytes", tx_size);
        
        // Estimate compute units (simplified)
        let estimated_cu = match crypto_mode {
            CryptoMode::Classical => 1000,
            CryptoMode::PostQuantum => 1200,
            CryptoMode::Hybrid => 1100,
        };
        println!("    Estimated Compute Units: {}", estimated_cu);
    }

    Ok(())
}
