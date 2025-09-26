use qf_dilithium::*;
use qf_dilithium::lattice::*;

#[cfg(test)]
mod lattice_tests {
    use super::*;

    #[test]
    fn test_ntt_correctness() {
        use qf_ntt::{ntt, inv_ntt, Poly};
        
        let mut test_poly: Poly = [0i32; 256];
        for i in 0..10 {
            test_poly[i] = i as i32 + 1;
        }
        
        let original = test_poly;
        
        ntt(&mut test_poly);
        inv_ntt(&mut test_poly);
        
        for i in 0..256 {
            assert_eq!(test_poly[i], original[i], "NTT roundtrip failed at index {}", i);
        }
    }

    #[test]
    fn test_polynomial_arithmetic() {
        use qf_ntt::{poly_add, poly_sub, Poly};
        
        let a: Poly = [1i32; 256];
        let b: Poly = [2i32; 256];
        let mut result: Poly = [0i32; 256];
        
        poly_add(&a, &b, &mut result);
        for &coeff in &result {
            assert_eq!(coeff, 3);
        }
        
        poly_sub(&a, &b, &mut result);
        for &coeff in &result {
            assert_eq!(coeff, -1);
        }
    }

    #[test]
    fn test_rejection_sampling_correctness() {
        let ctx = LatticeContext::new(ParameterSet::Dilithium3);
        
        let valid_poly = [100i32; 256];
        let invalid_poly = [1000000i32; 256];
        
        assert!(rejection_sample_z(&valid_poly, ctx.gamma1, ctx.beta));
        assert!(!rejection_sample_z(&invalid_poly, ctx.gamma1, ctx.beta));
    }

    #[test]
    fn test_polynomial_decomposition() {
        let test_poly = [12345i32; 256];
        let gamma2 = 95232;
        
        let (high, low) = decompose_poly(&test_poly, gamma2);
        
        assert_ne!(high[0], 0);
        assert_ne!(low[0], 0);
    }

    #[test]
    fn test_hint_operations() {
        let z = [1000i32; 256];
        let r = [2000i32; 256];
        let gamma2 = 95232;
        
        let (hint, count) = make_hint(&z, &r, gamma2);
        let result = use_hint(&hint, &r, gamma2);
        
        assert!(count <= 256);
        assert_eq!(result.len(), 256);
    }

    #[test]
    fn test_infinity_norm() {
        let poly = {
            let mut p = [0i32; 256];
            p[0] = 100;
            p[1] = -200;
            p[2] = 150;
            p
        };
        
        let norm = infinity_norm(&poly);
        assert_eq!(norm, 200);
    }

    #[test]
    fn test_norm_bound_checking() {
        let small_poly = [10i32; 256];
        let large_poly = [1000i32; 256];
        
        assert!(check_norm_bound(&small_poly, 100));
        assert!(!check_norm_bound(&large_poly, 100));
    }

    #[test]
    fn test_challenge_polynomial() {
        let seed = [42u8; 32];
        let tau = 39;
        
        let challenge = poly_challenge(&seed, tau);
        
        let nonzero_count = challenge.iter().filter(|&&x| x != 0).count();
        assert!(nonzero_count <= tau);
        
        for &coeff in &challenge {
            assert!(coeff == -1 || coeff == 0 || coeff == 1);
        }
    }

    #[test]
    fn test_lattice_context_parameters() {
        let ctx2 = LatticeContext::new(ParameterSet::Dilithium2);
        assert_eq!(ctx2.k, 4);
        assert_eq!(ctx2.l, 4);
        assert_eq!(ctx2.eta, 2);
        
        let ctx3 = LatticeContext::new(ParameterSet::Dilithium3);
        assert_eq!(ctx3.k, 6);
        assert_eq!(ctx3.l, 5);
        assert_eq!(ctx3.eta, 4);
        
        let ctx5 = LatticeContext::new(ParameterSet::Dilithium5);
        assert_eq!(ctx5.k, 8);
        assert_eq!(ctx5.l, 7);
        assert_eq!(ctx5.eta, 2);
    }

    #[test]
    fn test_polynomial_matrix_operations() {
        let mut matrix = PolynomialMatrix::new(2, 2);
        let test_poly = [1i32; 256];
        
        *matrix.get_mut(0, 0) = test_poly;
        *matrix.get_mut(1, 1) = test_poly;
        
        let vector = vec![test_poly, test_poly];
        let mut result = vec![[0i32; 256]; 2];
        
        matrix.multiply_vector(&vector, &mut result).unwrap();
        
        assert_ne!(result[0][0], 0);
        assert_ne!(result[1][0], 0);
    }

    #[test]
    fn test_sampling_functions() {
        use rand::rngs::OsRng;
        let mut rng = OsRng;
        
        let uniform_poly = sample_uniform_poly(&mut rng);
        assert!(uniform_poly.iter().all(|&x| x >= 0 && x < 8380417));
        
        let eta_poly = sample_eta_poly(&mut rng, 2);
        assert!(eta_poly.iter().all(|&x| x >= -2 && x <= 2));
        
        let gamma1_poly = sample_gamma1_poly(&mut rng, 1000);
        assert!(gamma1_poly.iter().all(|&x| x >= -999 && x <= 1000));
    }
}
