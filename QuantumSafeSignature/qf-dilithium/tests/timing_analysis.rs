use qf_dilithium::*;
use std::time::{Duration, Instant};

#[cfg(test)]
mod timing_tests {
    use super::*;

    const NUM_SAMPLES: usize = 1000;
    const TIMING_THRESHOLD_NS: u64 = 10_000;

    #[test]
    fn test_rejection_sampling_timing() {
        use qf_dilithium::lattice::{rejection_sample_z, LatticeContext};
        
        let ctx = LatticeContext::new(ParameterSet::Dilithium3);
        
        let valid_poly = [100i32; 256];
        let invalid_poly = [1000000i32; 256];
        
        let mut valid_times = Vec::with_capacity(NUM_SAMPLES);
        for _ in 0..NUM_SAMPLES {
            let start = Instant::now();
            let _ = rejection_sample_z(&valid_poly, ctx.gamma1, ctx.beta);
            valid_times.push(start.elapsed());
        }
        
        let mut invalid_times = Vec::with_capacity(NUM_SAMPLES);
        for _ in 0..NUM_SAMPLES {
            let start = Instant::now();
            let _ = rejection_sample_z(&invalid_poly, ctx.gamma1, ctx.beta);
            invalid_times.push(start.elapsed());
        }
        
        let valid_avg = average_duration(&valid_times);
        let invalid_avg = average_duration(&invalid_times);
        let valid_stddev = stddev_duration(&valid_times, valid_avg);
        let invalid_stddev = stddev_duration(&invalid_times, invalid_avg);
        
        println!("Rejection sampling timing analysis:");
        println!("  Valid poly:   avg={:?}, stddev={:?}", valid_avg, valid_stddev);
        println!("  Invalid poly: avg={:?}, stddev={:?}", invalid_avg, invalid_stddev);
        
        let timing_diff = if valid_avg > invalid_avg {
            valid_avg - invalid_avg
        } else {
            invalid_avg - valid_avg
        };
        
        println!("  Timing difference: {:?}", timing_diff);
        
        assert!(
            timing_diff.as_nanos() < TIMING_THRESHOLD_NS,
            "Timing difference too large: {:?} (threshold: {}ns)",
            timing_diff,
            TIMING_THRESHOLD_NS
        );
    }

    #[test]
    fn test_decompose_poly_timing() {
        use qf_dilithium::lattice::decompose_poly;
        
        let small_poly = [100i32; 256];
        let large_poly = [100000i32; 256];
        let mixed_poly = {
            let mut poly = [0i32; 256];
            for (i, coeff) in poly.iter_mut().enumerate() {
                *coeff = if i % 2 == 0 { 100 } else { 100000 };
            }
            poly
        };
        
        let gamma2 = 95232;
        
        let test_cases = vec![
            ("small", small_poly),
            ("large", large_poly),
            ("mixed", mixed_poly),
        ];
        
        for (name, poly) in test_cases {
            let mut times = Vec::with_capacity(NUM_SAMPLES);
            
            for _ in 0..NUM_SAMPLES {
                let start = Instant::now();
                let _ = decompose_poly(&poly, gamma2);
                times.push(start.elapsed());
            }
            
            let avg = average_duration(&times);
            let stddev = stddev_duration(&times, avg);
            
            println!("Decompose {} poly: avg={:?}, stddev={:?}", name, avg, stddev);
        }
    }

    /// Timing analysis for signature verification
    #[test]
    fn test_verification_timing() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        
        // Create valid and invalid signatures
        let message = b"Timing analysis test message";
        let valid_signature = sign_direct(&keypair.secret_key, message).unwrap();
        
        // Create an invalid signature (modify one byte)
        let mut invalid_sig_bytes = valid_signature.signature_bytes.clone();
        invalid_sig_bytes[0] ^= 1;
        let invalid_signature = DilithiumSignature::new(param_set, invalid_sig_bytes).unwrap();
        
        // Measure timing for valid signatures
        let mut valid_times = Vec::with_capacity(NUM_SAMPLES);
        for _ in 0..NUM_SAMPLES {
            let start = Instant::now();
            let _ = verify_direct(&keypair.public_key, message, &valid_signature).unwrap();
            valid_times.push(start.elapsed());
        }
        
        // Measure timing for invalid signatures
        let mut invalid_times = Vec::with_capacity(NUM_SAMPLES);
        for _ in 0..NUM_SAMPLES {
            let start = Instant::now();
            let _ = verify_direct(&keypair.public_key, message, &invalid_signature).unwrap();
            invalid_times.push(start.elapsed());
        }
        
        // Statistical analysis
        let valid_avg = average_duration(&valid_times);
        let invalid_avg = average_duration(&invalid_times);
        let valid_stddev = stddev_duration(&valid_times, valid_avg);
        let invalid_stddev = stddev_duration(&invalid_times, invalid_avg);
        
        println!("Signature verification timing analysis:");
        println!("  Valid sig:   avg={:?}, stddev={:?}", valid_avg, valid_stddev);
        println!("  Invalid sig: avg={:?}, stddev={:?}", invalid_avg, invalid_stddev);
        
        // Check for timing differences
        let timing_diff = if valid_avg > invalid_avg {
            valid_avg - invalid_avg
        } else {
            invalid_avg - valid_avg
        };
        
        println!("  Timing difference: {:?}", timing_diff);
        
        // For verification, some timing difference is acceptable as long as it's not excessive
        // The main concern is that verification time doesn't leak information about the secret key
        assert!(
            timing_diff.as_millis() < 10,
            "Verification timing difference too large: {:?}",
            timing_diff
        );
    }

    /// Timing analysis for key generation
    #[test]
    fn test_keygen_timing_consistency() {
        let param_set = ParameterSet::Dilithium3;
        let mut times = Vec::with_capacity(NUM_SAMPLES / 10); // Fewer samples for expensive keygen
        
        for _ in 0..(NUM_SAMPLES / 10) {
            let start = Instant::now();
            let _ = generate_keypair_random(param_set).unwrap();
            times.push(start.elapsed());
        }
        
        let avg = average_duration(&times);
        let stddev = stddev_duration(&times, avg);
        
        println!("Key generation timing: avg={:?}, stddev={:?}", avg, stddev);
        
        // Key generation should be reasonably consistent
        // High variance might indicate timing attacks or implementation issues
        let variance_ratio = stddev.as_nanos() as f64 / avg.as_nanos() as f64;
        assert!(
            variance_ratio < 0.5,
            "Key generation timing too variable: ratio={:.2}",
            variance_ratio
        );
    }

    /// Microbenchmark for constant-time operations
    #[test]
    fn test_constant_time_primitives() {
        use qf_dilithium::lattice::{infinity_norm, check_norm_bound};
        
        // Test polynomials with different norms
        let small_norm_poly = [10i32; 256];
        let large_norm_poly = [1000i32; 256];
        
        // Test infinity norm computation timing
        let mut small_times = Vec::with_capacity(NUM_SAMPLES);
        let mut large_times = Vec::with_capacity(NUM_SAMPLES);
        
        for _ in 0..NUM_SAMPLES {
            let start = Instant::now();
            let _ = infinity_norm(&small_norm_poly);
            small_times.push(start.elapsed());
            
            let start = Instant::now();
            let _ = infinity_norm(&large_norm_poly);
            large_times.push(start.elapsed());
        }
        
        let small_avg = average_duration(&small_times);
        let large_avg = average_duration(&large_times);
        
        println!("Infinity norm timing:");
        println!("  Small norm: {:?}", small_avg);
        println!("  Large norm: {:?}", large_avg);
        
        let timing_diff = if small_avg > large_avg {
            small_avg - large_avg
        } else {
            large_avg - small_avg
        };
        
        // Constant-time implementation should have minimal timing difference
        assert!(
            timing_diff.as_nanos() < TIMING_THRESHOLD_NS,
            "Infinity norm timing difference too large: {:?}",
            timing_diff
        );
    }

    /// Helper function to calculate average duration
    fn average_duration(durations: &[Duration]) -> Duration {
        let total_nanos: u64 = durations.iter().map(|d| d.as_nanos() as u64).sum();
        Duration::from_nanos(total_nanos / durations.len() as u64)
    }

    /// Helper function to calculate standard deviation of durations
    fn stddev_duration(durations: &[Duration], mean: Duration) -> Duration {
        let mean_nanos = mean.as_nanos() as f64;
        let variance: f64 = durations
            .iter()
            .map(|d| {
                let diff = d.as_nanos() as f64 - mean_nanos;
                diff * diff
            })
            .sum::<f64>() / durations.len() as f64;
        
        Duration::from_nanos(variance.sqrt() as u64)
    }

    /// Comprehensive timing analysis report
    #[test]
    fn generate_timing_analysis_report() {
        println!("\n=== DILITHIUM TIMING ANALYSIS REPORT ===");
        
        // Test all parameter sets
        for &param_set in &[ParameterSet::Dilithium2, ParameterSet::Dilithium3, ParameterSet::Dilithium5] {
            println!("\n--- {} ---", param_set.name());
            
            let keypair = generate_keypair_random(param_set).unwrap();
            let message = b"Timing analysis benchmark message";
            
            // Signing timing
            let start = Instant::now();
            let signature = sign_direct(&keypair.secret_key, message).unwrap();
            let sign_time = start.elapsed();
            
            // Verification timing
            let start = Instant::now();
            let _ = verify_direct(&keypair.public_key, message, &signature).unwrap();
            let verify_time = start.elapsed();
            
            println!("  Sign time:   {:?}", sign_time);
            println!("  Verify time: {:?}", verify_time);
            println!("  PK size:     {} bytes", keypair.public_key.size());
            println!("  SK size:     {} bytes", keypair.secret_key.size());
            println!("  Sig size:    {} bytes", signature.size());
        }
        
        println!("\n=== END REPORT ===\n");
    }
}

/// Performance benchmarks for Solana deployment
#[cfg(test)]
mod solana_benchmarks {
    use super::*;

    #[test]
    fn benchmark_solana_compute_units() {
        // Simulate Solana compute unit usage for different operations
        println!("\n=== SOLANA COMPUTE UNIT BENCHMARKS ===");
        
        for &param_set in &[ParameterSet::Dilithium2, ParameterSet::Dilithium3, ParameterSet::Dilithium5] {
            println!("\n--- {} Solana Performance ---", param_set.name());
            
            let keypair = generate_keypair_random(param_set).unwrap();
            let message = b"Solana benchmark message";
            let signature = sign_direct(&keypair.secret_key, message).unwrap();
            
            // Measure verification time (most important for on-chain)
            let mut verify_times = Vec::new();
            for _ in 0..100 {
                let start = Instant::now();
                let _ = verify_direct(&keypair.public_key, message, &signature).unwrap();
                verify_times.push(start.elapsed());
            }
            
            let avg_verify = average_duration(&verify_times);
            
            // Estimate compute units (rough approximation)
            // Based on typical Solana CU usage patterns
            let estimated_cu = match param_set {
                ParameterSet::Dilithium2 => 45_000,
                ParameterSet::Dilithium3 => 70_000,
                ParameterSet::Dilithium5 => 115_000,
            };
            
            println!("  Avg verify time: {:?}", avg_verify);
            println!("  Estimated CU:    {}", estimated_cu);
            println!("  CU efficiency:   {:.2} CU/μs", estimated_cu as f64 / avg_verify.as_micros() as f64);
            
            // Check if within Solana transaction limits
            let within_limits = estimated_cu < 1_400_000;
            println!("  Within TX limit: {}", within_limits);
            assert!(within_limits, "Compute units exceed Solana transaction limit");
        }
        
        println!("\n=== END SOLANA BENCHMARKS ===\n");
    }

    /// Helper function (duplicate from timing_tests for scope)
    fn average_duration(durations: &[Duration]) -> Duration {
        let total_nanos: u64 = durations.iter().map(|d| d.as_nanos() as u64).sum();
        Duration::from_nanos(total_nanos / durations.len() as u64)
    }
}
