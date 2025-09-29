use qf_transaction::{
    builder::TransactionBuilder,
    security::{
        SecurityManager, ConstantTimeOps, ReplayProtection, AdaptiveRateLimiter,
        SecurityAuditLogger, SecurityEventType, SecuritySeverity, SecureMemory,
    },
    types::*,
};
use qf_hybrid::{HybridConfig, CryptoMode};
use solana_sdk::{pubkey::Pubkey, system_instruction};
use std::time::{Duration, Instant};
use tokio;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    println!("🛡️ Quantum Transaction Security Hardening Demo");
    println!("==============================================");

    // Initialize quantum-safe configuration
    let config = HybridConfig::new(CryptoMode::PostQuantum);
    
    // Demonstrate constant-time operations
    demonstrate_constant_time_operations().await?;
    
    // Demonstrate replay attack protection
    demonstrate_replay_protection().await?;
    
    // Demonstrate adaptive rate limiting
    demonstrate_rate_limiting().await?;
    
    // Demonstrate security audit logging
    demonstrate_security_logging().await?;
    
    // Demonstrate secure memory management
    demonstrate_secure_memory().await?;
    
    // Demonstrate comprehensive security validation
    demonstrate_comprehensive_security(&config).await?;

    println!("\n✅ Security hardening demonstration completed!");
    Ok(())
}

async fn demonstrate_constant_time_operations() -> Result<(), Box<dyn std::error::Error>> {
    println!("\n⏱️ Constant-Time Operations Demo");
    println!("-------------------------------");

    let data_a = vec![1, 2, 3, 4, 5];
    let data_b = vec![1, 2, 3, 4, 5];
    let data_c = vec![1, 2, 3, 4, 6];

    // Demonstrate constant-time equality
    println!("  Testing constant-time equality:");
    
    let start = Instant::now();
    let result1 = ConstantTimeOps::ct_eq(&data_a, &data_b);
    let time1 = start.elapsed();
    
    let start = Instant::now();
    let result2 = ConstantTimeOps::ct_eq(&data_a, &data_c);
    let time2 = start.elapsed();
    
    println!("    data_a == data_b: {} (took {:?})", result1, time1);
    println!("    data_a == data_c: {} (took {:?})", result2, time2);
    println!("    Timing difference: {:?}", time1.abs_diff(time2));
    
    // Demonstrate constant-time selection
    println!("  Testing constant-time selection:");
    let selected_true = ConstantTimeOps::ct_select(true, &data_a, &data_c);
    let selected_false = ConstantTimeOps::ct_select(false, &data_a, &data_c);
    
    println!("    Select true: {:?}", selected_true);
    println!("    Select false: {:?}", selected_false);

    // Demonstrate timing attack resistance
    println!("  Testing timing attack resistance:");
    let test_data = vec![
        vec![1; 32],
        vec![2; 32],
        vec![255; 32],
        vec![0; 32],
    ];
    
    let mut timings = Vec::new();
    for data in &test_data {
        let start = Instant::now();
        let _result = ConstantTimeOps::ct_eq(&data_a, data);
        timings.push(start.elapsed());
    }
    
    println!("    Comparison timings: {:?}", timings);
    let avg_time = timings.iter().sum::<Duration>() / timings.len() as u32;
    let max_deviation = timings.iter()
        .map(|&t| t.abs_diff(avg_time))
        .max()
        .unwrap_or(Duration::ZERO);
    
    println!("    Average time: {:?}", avg_time);
    println!("    Max deviation: {:?}", max_deviation);
    println!("    Timing consistency: {:.2}%", 
        (1.0 - max_deviation.as_nanos() as f64 / avg_time.as_nanos() as f64) * 100.0);

    Ok(())
}

async fn demonstrate_replay_protection() -> Result<(), Box<dyn std::error::Error>> {
    println!("\n🔄 Replay Attack Protection Demo");
    println!("-------------------------------");

    let protection = ReplayProtection::new(1000, Duration::from_secs(3600));
    
    // Test normal operation
    println!("  Testing normal nonce usage:");
    let nonce1 = [1u8; 32];
    let nonce2 = [2u8; 32];
    let tx_hash = [42u8; 32];
    
    match protection.check_nonce(&nonce1, &tx_hash, None) {
        Ok(()) => println!("    ✅ First nonce accepted"),
        Err(e) => println!("    ❌ First nonce rejected: {}", e),
    }
    
    match protection.check_nonce(&nonce2, &tx_hash, None) {
        Ok(()) => println!("    ✅ Second nonce accepted"),
        Err(e) => println!("    ❌ Second nonce rejected: {}", e),
    }
    
    // Test replay attack detection
    println!("  Testing replay attack detection:");
    match protection.check_nonce(&nonce1, &tx_hash, None) {
        Ok(()) => println!("    ❌ Replay attack not detected!"),
        Err(e) => println!("    ✅ Replay attack detected: {}", e),
    }
    
    // Test with different transaction hash (should be allowed)
    let different_tx_hash = [43u8; 32];
    match protection.check_nonce(&nonce1, &different_tx_hash, None) {
        Ok(()) => println!("    ❌ Same nonce with different tx should be rejected"),
        Err(e) => println!("    ✅ Same nonce with different tx rejected: {}", e),
    }
    
    // Show statistics
    let stats = protection.get_stats();
    println!("  Protection Statistics:");
    println!("    Active nonces: {}", stats.active_nonces);
    println!("    Capacity utilization: {:.1}%", stats.utilization * 100.0);

    Ok(())
}

async fn demonstrate_rate_limiting() -> Result<(), Box<dyn std::error::Error>> {
    println!("\n🚦 Adaptive Rate Limiting Demo");
    println!("-----------------------------");

    let mut rate_limiter = AdaptiveRateLimiter::new(5, Duration::from_secs(1));
    
    let clients = vec!["good_client", "suspicious_client", "malicious_client"];
    let threat_levels = vec![0, 1, 3]; // Normal, low threat, high threat
    
    for (client, threat_level) in clients.iter().zip(threat_levels.iter()) {
        println!("  Testing client: {} (threat level: {})", client, threat_level);
        
        let mut successful_requests = 0;
        let mut rejected_requests = 0;
        
        // Simulate burst of requests
        for i in 0..10 {
            match rate_limiter.check_rate_limit(client, *threat_level) {
                Ok(()) => {
                    successful_requests += 1;
                    println!("    Request {}: ✅ Allowed", i + 1);
                }
                Err(e) => {
                    rejected_requests += 1;
                    println!("    Request {}: ❌ Rejected - {}", i + 1, e);
                }
            }
            
            // Small delay between requests
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        
        println!("    Summary: {}/{} requests allowed", successful_requests, successful_requests + rejected_requests);
        
        if let Some(stats) = rate_limiter.get_client_stats(client) {
            println!("    Current limit: {}", stats.current_limit);
            println!("    Total violations: {}", stats.total_violations);
        }
        
        // Wait for rate limit window to reset
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    Ok(())
}

async fn demonstrate_security_logging() -> Result<(), Box<dyn std::error::Error>> {
    println!("\n📝 Security Audit Logging Demo");
    println!("-----------------------------");

    let logger = SecurityAuditLogger::new(100);
    
    // Simulate various security events
    println!("  Simulating security events:");
    
    // Replay attack
    logger.log_replay_attack(&[1u8; 32], Some("attacker_client".to_string()));
    
    // Rate limit violations
    logger.log_rate_limit_violation("spam_client", 15, 5);
    logger.log_rate_limit_violation("burst_client", 8, 5);
    
    // Timing anomalies
    logger.log_timing_anomaly(100, 500, "signature_verification");
    logger.log_timing_anomaly(50, 200, "transaction_processing");
    
    // Custom security events
    use qf_transaction::security::{SecurityEvent, SecurityEventType, SecuritySeverity};
    use std::collections::HashMap;
    
    let mut metadata = HashMap::new();
    metadata.insert("ip_address".to_string(), "192.168.1.100".to_string());
    metadata.insert("user_agent".to_string(), "suspicious_bot/1.0".to_string());
    
    let custom_event = SecurityEvent {
        timestamp: std::time::SystemTime::now(),
        event_type: SecurityEventType::SuspiciousPattern,
        severity: SecuritySeverity::Medium,
        client_id: Some("pattern_client".to_string()),
        transaction_hash: Some([42u8; 32]),
        details: "Unusual transaction pattern detected".to_string(),
        metadata,
    };
    
    logger.log_event(custom_event);
    
    // Display recent events
    println!("  Recent security events:");
    let recent_events = logger.get_recent_events(10);
    for (i, event) in recent_events.iter().enumerate() {
        println!("    {}. [{:?}] {:?}: {}", 
            i + 1, event.severity, event.event_type, event.details);
    }
    
    // Display statistics
    println!("  Security Statistics:");
    println!("    High severity events: {}", logger.get_high_severity_count());
    
    let replay_events = logger.get_events_by_type(SecurityEventType::ReplayAttack);
    println!("    Replay attacks: {}", replay_events.len());
    
    let rate_limit_events = logger.get_events_by_type(SecurityEventType::RateLimitViolation);
    println!("    Rate limit violations: {}", rate_limit_events.len());

    Ok(())
}

async fn demonstrate_secure_memory() -> Result<(), Box<dyn std::error::Error>> {
    println!("\n🔒 Secure Memory Management Demo");
    println!("-------------------------------");

    // Demonstrate secure memory container
    println!("  Testing secure memory container:");
    
    let sensitive_data = vec![1, 2, 3, 4, 5, 6, 7, 8];
    let mut secure_container = SecureMemory::new(sensitive_data.clone());
    
    println!("    Created secure container with {} bytes", secure_container.access().len());
    println!("    Access count: {}", secure_container.access_count());
    
    // Access the data
    let data_ref = secure_container.access();
    println!("    Data: {:?}", data_ref);
    println!("    Access count after read: {}", secure_container.access_count());
    
    // Modify the data
    {
        let data_mut = secure_container.access_mut();
        data_mut[0] = 99;
        println!("    Modified first byte to: {}", data_mut[0]);
    }
    println!("    Access count after write: {}", secure_container.access_count());
    
    // Check age
    tokio::time::sleep(Duration::from_millis(10)).await;
    println!("    Container age: {:?}", secure_container.age());
    
    // Demonstrate automatic zeroization on drop
    println!("    Dropping secure container (data will be zeroized)...");
    drop(secure_container);
    println!("    ✅ Secure container dropped and zeroized");
    
    // Demonstrate secure comparison
    println!("  Testing secure memory operations:");
    let secret1 = vec![0x42; 32];
    let secret2 = vec![0x42; 32];
    let secret3 = vec![0x43; 32];
    
    let start = Instant::now();
    let eq1 = ConstantTimeOps::ct_eq(&secret1, &secret2);
    let time1 = start.elapsed();
    
    let start = Instant::now();
    let eq2 = ConstantTimeOps::ct_eq(&secret1, &secret3);
    let time2 = start.elapsed();
    
    println!("    secret1 == secret2: {} (took {:?})", eq1, time1);
    println!("    secret1 == secret3: {} (took {:?})", eq2, time2);
    println!("    Timing difference: {:?} (should be minimal)", time1.abs_diff(time2));

    Ok(())
}

async fn demonstrate_comprehensive_security(config: &HybridConfig) -> Result<(), Box<dyn std::error::Error>> {
    println!("\n🛡️ Comprehensive Security Validation Demo");
    println!("----------------------------------------");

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
    
    // Add security metadata
    quantum_transaction.metadata.nonce = Some([42u8; 32]);
    quantum_transaction.metadata.created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    
    println!("  Testing comprehensive security validation:");
    
    // Test scenarios
    let scenarios = vec![
        ("Legitimate Client", "good_client", None, true),
        ("Rate Limited Client", "spam_client", None, false),
        ("Replay Attack", "replay_client", Some([42u8; 32]), false),
        ("Expired Transaction", "old_client", None, false),
    ];
    
    for (scenario_name, client_id, replay_nonce, should_succeed) in scenarios {
        println!("    Scenario: {}", scenario_name);
        
        let mut test_transaction = quantum_transaction.clone();
        
        // Modify transaction for specific test cases
        match scenario_name {
            "Rate Limited Client" => {
                // Pre-exhaust rate limit
                for _ in 0..10 {
                    let _ = security_manager.validate_transaction_security(
                        &test_transaction, client_id, None
                    );
                }
            }
            "Replay Attack" => {
                if let Some(nonce) = replay_nonce {
                    test_transaction.metadata.nonce = Some(nonce);
                    // Submit once first to create replay scenario
                    let _ = security_manager.validate_transaction_security(
                        &test_transaction, client_id, None
                    );
                }
            }
            "Expired Transaction" => {
                // Set old timestamp
                test_transaction.metadata.created_at = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() - 7200; // 2 hours ago
            }
            _ => {}
        }
        
        // Perform validation
        let start = Instant::now();
        let result = security_manager.validate_transaction_security(
            &test_transaction,
            client_id,
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))),
        );
        let validation_time = start.elapsed();
        
        match result {
            Ok(()) => {
                if should_succeed {
                    println!("      ✅ Validation passed (expected)");
                } else {
                    println!("      ❌ Validation passed (unexpected!)");
                }
            }
            Err(e) => {
                if should_succeed {
                    println!("      ❌ Validation failed (unexpected): {}", e);
                } else {
                    println!("      ✅ Validation failed (expected): {}", e);
                }
            }
        }
        
        println!("      Validation time: {:?}", validation_time);
    }
    
    // Display security metrics
    println!("  Final Security Metrics:");
    let metrics = security_manager.get_security_metrics();
    println!("    Active nonces: {}", metrics.replay_protection.active_nonces);
    println!("    High severity events: {}", metrics.high_severity_events);
    println!("    Threat level distribution: {:?}", metrics.threat_level_distribution);

    Ok(())
}

/// Demonstrate side-channel attack resistance
async fn demonstrate_side_channel_resistance() -> Result<(), Box<dyn std::error::Error>> {
    println!("\n🔍 Side-Channel Attack Resistance Demo");
    println!("------------------------------------");

    // Test timing attack resistance
    println!("  Testing timing attack resistance:");
    
    let correct_signature = vec![0x42; 64];
    let wrong_signatures = vec![
        vec![0x00; 64], // All zeros
        vec![0xFF; 64], // All ones
        vec![0x43; 64], // Close to correct
        vec![0x24; 64], // Different pattern
    ];
    
    let mut timings = Vec::new();
    
    // Test correct signature
    let start = Instant::now();
    let _result = ConstantTimeOps::ct_eq(&correct_signature, &correct_signature);
    timings.push(("Correct", start.elapsed()));
    
    // Test wrong signatures
    for (i, wrong_sig) in wrong_signatures.iter().enumerate() {
        let start = Instant::now();
        let _result = ConstantTimeOps::ct_eq(&correct_signature, wrong_sig);
        timings.push((format!("Wrong {}", i + 1).as_str(), start.elapsed()));
    }
    
    // Analyze timing consistency
    println!("    Timing results:");
    for (label, timing) in &timings {
        println!("      {}: {:?}", label, timing);
    }
    
    let avg_time = timings.iter().map(|(_, t)| *t).sum::<Duration>() / timings.len() as u32;
    let max_deviation = timings.iter()
        .map(|(_, t)| t.abs_diff(avg_time))
        .max()
        .unwrap_or(Duration::ZERO);
    
    println!("    Average time: {:?}", avg_time);
    println!("    Max deviation: {:?}", max_deviation);
    println!("    Consistency score: {:.2}%", 
        (1.0 - max_deviation.as_nanos() as f64 / avg_time.as_nanos() as f64) * 100.0);
    
    if max_deviation.as_nanos() < avg_time.as_nanos() / 10 {
        println!("    ✅ Good timing attack resistance");
    } else {
        println!("    ⚠️  Potential timing vulnerability detected");
    }

    Ok(())
}
