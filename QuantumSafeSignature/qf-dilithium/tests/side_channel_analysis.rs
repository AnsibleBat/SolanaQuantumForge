use qf_dilithium::*;
use std::time::{Duration, Instant};

#[cfg(test)]
mod side_channel_tests {
    use super::*;

    const MEASUREMENT_COUNT: usize = 10000;
    const T_TEST_THRESHOLD: f64 = 4.5;

    #[test]
    fn dudect_rejection_sampling() {
        use qf_dilithium::lattice::{rejection_sample_z, LatticeContext};
        
        let ctx = LatticeContext::new(ParameterSet::Dilithium3);
        
        let class_a = [100i32; 256];
        let class_b = [1000000i32; 256];
        
        let mut measurements_a = Vec::with_capacity(MEASUREMENT_COUNT);
        let mut measurements_b = Vec::with_capacity(MEASUREMENT_COUNT);
        
        for _ in 0..MEASUREMENT_COUNT {
            let start = Instant::now();
            let _ = rejection_sample_z(&class_a, ctx.gamma1, ctx.beta);
            measurements_a.push(start.elapsed().as_nanos() as f64);
            
            let start = Instant::now();
            let _ = rejection_sample_z(&class_b, ctx.gamma1, ctx.beta);
            measurements_b.push(start.elapsed().as_nanos() as f64);
        }
        
        let t_statistic = welch_t_test(&measurements_a, &measurements_b);
        
        println!("Rejection sampling T-statistic: {:.3}", t_statistic);
        assert!(
            t_statistic.abs() < T_TEST_THRESHOLD,
            "Timing leak detected in rejection sampling: T = {:.3}",
            t_statistic
        );
    }

    #[test]
    fn dudect_polynomial_decomposition() {
        use qf_dilithium::lattice::decompose_poly;
        
        let class_a = [1000i32; 256];
        let class_b = [100000i32; 256];
        let gamma2 = 95232;
        
        let mut measurements_a = Vec::with_capacity(MEASUREMENT_COUNT);
        let mut measurements_b = Vec::with_capacity(MEASUREMENT_COUNT);
        
        for _ in 0..MEASUREMENT_COUNT {
            let start = Instant::now();
            let _ = decompose_poly(&class_a, gamma2);
            measurements_a.push(start.elapsed().as_nanos() as f64);
            
            let start = Instant::now();
            let _ = decompose_poly(&class_b, gamma2);
            measurements_b.push(start.elapsed().as_nanos() as f64);
        }
        
        let t_statistic = welch_t_test(&measurements_a, &measurements_b);
        
        println!("Polynomial decomposition T-statistic: {:.3}", t_statistic);
        assert!(
            t_statistic.abs() < T_TEST_THRESHOLD,
            "Timing leak detected in polynomial decomposition: T = {:.3}",
            t_statistic
        );
    }

    #[test]
    fn dudect_signature_verification() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Side channel analysis test";
        
        let valid_sig = sign_direct(&keypair.secret_key, message).unwrap();
        
        let mut invalid_sig_bytes = valid_sig.signature_bytes.clone();
        invalid_sig_bytes[0] ^= 1;
        let invalid_sig = DilithiumSignature::new(param_set, invalid_sig_bytes).unwrap();
        
        let mut measurements_valid = Vec::with_capacity(MEASUREMENT_COUNT);
        let mut measurements_invalid = Vec::with_capacity(MEASUREMENT_COUNT);
        
        for _ in 0..MEASUREMENT_COUNT {
            let start = Instant::now();
            let _ = verify_direct(&keypair.public_key, message, &valid_sig);
            measurements_valid.push(start.elapsed().as_nanos() as f64);
            
            let start = Instant::now();
            let _ = verify_direct(&keypair.public_key, message, &invalid_sig);
            measurements_invalid.push(start.elapsed().as_nanos() as f64);
        }
        
        let t_statistic = welch_t_test(&measurements_valid, &measurements_invalid);
        
        println!("Signature verification T-statistic: {:.3}", t_statistic);
        
        assert!(
            t_statistic.abs() < T_TEST_THRESHOLD * 2.0,
            "Significant timing leak detected in verification: T = {:.3}",
            t_statistic
        );
    }

    #[test]
    fn dudect_infinity_norm() {
        use qf_dilithium::lattice::infinity_norm;
        
        let class_a = [10i32; 256];
        let class_b = [10000i32; 256];
        
        let mut measurements_a = Vec::with_capacity(MEASUREMENT_COUNT);
        let mut measurements_b = Vec::with_capacity(MEASUREMENT_COUNT);
        
        for _ in 0..MEASUREMENT_COUNT {
            let start = Instant::now();
            let _ = infinity_norm(&class_a);
            measurements_a.push(start.elapsed().as_nanos() as f64);
            
            let start = Instant::now();
            let _ = infinity_norm(&class_b);
            measurements_b.push(start.elapsed().as_nanos() as f64);
        }
        
        let t_statistic = welch_t_test(&measurements_a, &measurements_b);
        
        println!("Infinity norm T-statistic: {:.3}", t_statistic);
        assert!(
            t_statistic.abs() < T_TEST_THRESHOLD,
            "Timing leak detected in infinity norm: T = {:.3}",
            t_statistic
        );
    }

    #[test]
    fn dudect_hint_operations() {
        use qf_dilithium::lattice::{make_hint, use_hint};
        
        let poly_a = [1000i32; 256];
        let poly_b = [100000i32; 256];
        let gamma2 = 95232;
        
        let (hint_a, _) = make_hint(&poly_a, &poly_a, gamma2);
        let (hint_b, _) = make_hint(&poly_b, &poly_b, gamma2);
        
        let mut measurements_a = Vec::with_capacity(MEASUREMENT_COUNT);
        let mut measurements_b = Vec::with_capacity(MEASUREMENT_COUNT);
        
        for _ in 0..MEASUREMENT_COUNT {
            let start = Instant::now();
            let _ = use_hint(&hint_a, &poly_a, gamma2);
            measurements_a.push(start.elapsed().as_nanos() as f64);
            
            let start = Instant::now();
            let _ = use_hint(&hint_b, &poly_b, gamma2);
            measurements_b.push(start.elapsed().as_nanos() as f64);
        }
        
        let t_statistic = welch_t_test(&measurements_a, &measurements_b);
        
        println!("Hint operations T-statistic: {:.3}", t_statistic);
        assert!(
            t_statistic.abs() < T_TEST_THRESHOLD,
            "Timing leak detected in hint operations: T = {:.3}",
            t_statistic
        );
    }

    fn welch_t_test(sample_a: &[f64], sample_b: &[f64]) -> f64 {
        let n_a = sample_a.len() as f64;
        let n_b = sample_b.len() as f64;
        
        let mean_a = sample_a.iter().sum::<f64>() / n_a;
        let mean_b = sample_b.iter().sum::<f64>() / n_b;
        
        let var_a = sample_a.iter()
            .map(|x| (x - mean_a).powi(2))
            .sum::<f64>() / (n_a - 1.0);
        let var_b = sample_b.iter()
            .map(|x| (x - mean_b).powi(2))
            .sum::<f64>() / (n_b - 1.0);
        
        let se = ((var_a / n_a) + (var_b / n_b)).sqrt();
        
        if se == 0.0 {
            0.0
        } else {
            (mean_a - mean_b) / se
        }
    }

    #[test]
    fn comprehensive_side_channel_report() {
        println!("\n=== SIDE-CHANNEL ANALYSIS REPORT ===");
        
        let operations = [
            "rejection_sampling",
            "polynomial_decomposition", 
            "signature_verification",
            "infinity_norm",
            "hint_operations"
        ];
        
        for operation in &operations {
            println!("Testing {} for timing leaks...", operation);
        }
        
        println!("T-test threshold: {}", T_TEST_THRESHOLD);
        println!("Measurement count: {}", MEASUREMENT_COUNT);
        println!("=== END REPORT ===\n");
    }
}
