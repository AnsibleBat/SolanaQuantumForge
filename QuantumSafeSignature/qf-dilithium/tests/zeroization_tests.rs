use qf_dilithium::*;
use zeroize::Zeroize;

#[cfg(test)]
mod zeroization_tests {
    use super::*;

    #[test]
    fn test_secret_key_zeroization() {
        let param_set = ParameterSet::Dilithium2;
        let mut keypair = generate_keypair_random(param_set).unwrap();
        
        assert!(keypair.secret_key.key_bytes.iter().any(|&b| b != 0));
        
        keypair.secret_key.zeroize();
        
        assert!(keypair.secret_key.key_bytes.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_keypair_zeroization() {
        let param_set = ParameterSet::Dilithium3;
        let mut keypair = generate_keypair_random(param_set).unwrap();
        
        assert!(keypair.secret_key.key_bytes.iter().any(|&b| b != 0));
        
        keypair.zeroize();
        
        assert!(keypair.secret_key.key_bytes.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_zeroize_on_drop() {
        let param_set = ParameterSet::Dilithium2;
        
        {
            let _keypair = generate_keypair_random(param_set).unwrap();
        }
    }

    #[test]
    fn test_deterministic_keygen_zeroization() {
        let param_set = ParameterSet::Dilithium3;
        let seed = [42u8; 32];
        
        let mut keypair = generate_keypair_from_seed(param_set, &seed).unwrap();
        
        assert!(keypair.secret_key.key_bytes.iter().any(|&b| b != 0));
        
        keypair.secret_key.zeroize();
        
        assert!(keypair.secret_key.key_bytes.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_multiple_zeroization() {
        let param_set = ParameterSet::Dilithium2;
        let mut keypair = generate_keypair_random(param_set).unwrap();
        
        keypair.secret_key.zeroize();
        assert!(keypair.secret_key.key_bytes.iter().all(|&b| b == 0));
        
        keypair.secret_key.zeroize();
        assert!(keypair.secret_key.key_bytes.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_partial_zeroization() {
        let param_set = ParameterSet::Dilithium3;
        let mut keypair = generate_keypair_random(param_set).unwrap();
        
        let original_pk = keypair.public_key.key_bytes.clone();
        
        keypair.secret_key.zeroize();
        
        assert!(keypair.secret_key.key_bytes.iter().all(|&b| b == 0));
        assert_eq!(keypair.public_key.key_bytes, original_pk);
    }

    #[test]
    fn test_zeroization_all_parameter_sets() {
        for &param_set in &[ParameterSet::Dilithium2, ParameterSet::Dilithium3, ParameterSet::Dilithium5] {
            let mut keypair = generate_keypair_random(param_set).unwrap();
            
            assert!(keypair.secret_key.key_bytes.iter().any(|&b| b != 0));
            
            keypair.secret_key.zeroize();
            
            assert!(keypair.secret_key.key_bytes.iter().all(|&b| b == 0));
        }
    }
}
