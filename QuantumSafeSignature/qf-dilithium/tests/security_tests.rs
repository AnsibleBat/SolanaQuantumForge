use qf_dilithium::*;
use rand::rngs::OsRng;
use std::collections::HashSet;

#[test]
fn test_secure_random_key_generation() {
    let param_set = ParameterSet::Dilithium3;
    
    // Generate multiple keypairs and ensure they are unique
    let mut public_keys = HashSet::new();
    let mut secret_keys = HashSet::new();
    
    for _ in 0..10 {
        let keypair = generate_keypair_random(param_set).unwrap();
        
        // Verify keys are unique
        assert!(public_keys.insert(keypair.public_key.to_hex()));
        assert!(secret_keys.insert(keypair.secret_key.to_hex()));
        
        // Verify key sizes are correct
        assert_eq!(keypair.public_key.size(), param_set.public_key_size());
        assert_eq!(keypair.secret_key.size(), param_set.secret_key_size());
    }
}

#[test]
fn test_deterministic_key_derivation() {
    let param_set = ParameterSet::Dilithium2;
    let seed = [42u8; 32];
    
    // Generate keypair twice with same seed
    let keypair1 = generate_keypair_from_seed(param_set, &seed).unwrap();
    let keypair2 = generate_keypair_from_seed(param_set, &seed).unwrap();
    
    // Should be identical
    assert_eq!(keypair1.public_key.key_bytes, keypair2.public_key.key_bytes);
    assert_eq!(keypair1.secret_key.key_bytes, keypair2.secret_key.key_bytes);
}

#[test]
fn test_hierarchical_key_derivation() {
    let param_set = ParameterSet::Dilithium3;
    let master_seed = [123u8; 32];
    let path1 = [0, 1, 2];
    let path2 = [0, 1, 3];
    
    let keypair1 = derive_keypair(param_set, &master_seed, &path1).unwrap();
    let keypair2 = derive_keypair(param_set, &master_seed, &path2).unwrap();
    
    // Different paths should produce different keys
    assert_ne!(keypair1.public_key.key_bytes, keypair2.public_key.key_bytes);
    assert_ne!(keypair1.secret_key.key_bytes, keypair2.secret_key.key_bytes);
    
    // Same path should produce same keys
    let keypair3 = derive_keypair(param_set, &master_seed, &path1).unwrap();
    assert_eq!(keypair1.public_key.key_bytes, keypair3.public_key.key_bytes);
}

#[test]
fn test_secure_rng_usage() {
    // Test that our RNG functions use OsRng internally
    let seed1 = utils::generate_random_seed();
    let seed2 = utils::generate_random_seed();
    
    // Seeds should be different (extremely high probability)
    assert_ne!(seed1, seed2);
    assert_eq!(seed1.len(), 32);
    assert_eq!(seed2.len(), 32);
}

#[test]
fn test_memory_zeroization() {
    let param_set = ParameterSet::Dilithium2;
    let mut keypair = generate_keypair_random(param_set).unwrap();
    
    // Verify key contains non-zero data
    assert!(keypair.secret_key.key_bytes.iter().any(|&b| b != 0));
    
    // Zeroize the secret key
    use zeroize::Zeroize;
    keypair.secret_key.zeroize();
    
    // Verify key is zeroized
    assert!(keypair.secret_key.key_bytes.iter().all(|&b| b == 0));
}

#[test]
fn test_input_validation() {
    let param_set = ParameterSet::Dilithium3;
    
    // Test invalid seed size
    let invalid_seed = [0u8; 16]; // Wrong size
    let result = generate_keypair_from_seed(param_set, &invalid_seed);
    assert!(result.is_err());
    
    // Test invalid public key size
    let invalid_pk_bytes = vec![0u8; 100]; // Wrong size for Dilithium3
    let result = DilithiumPublicKey::new(param_set, invalid_pk_bytes);
    assert!(result.is_err());
    
    // Test invalid signature size
    let invalid_sig_bytes = vec![0u8; 100]; // Wrong size for Dilithium3
    let result = DilithiumSignature::new(param_set, invalid_sig_bytes);
    assert!(result.is_err());
}

#[test]
fn test_parameter_set_consistency() {
    for &param_set in &[ParameterSet::Dilithium2, ParameterSet::Dilithium3, ParameterSet::Dilithium5] {
        let keypair = generate_keypair_random(param_set).unwrap();
        
        // Verify parameter set consistency
        assert_eq!(keypair.public_key.parameter_set, param_set);
        assert_eq!(keypair.secret_key.parameter_set, param_set);
        assert_eq!(keypair.parameter_set(), param_set);
        
        // Verify sizes match parameter set
        assert_eq!(keypair.public_key.size(), param_set.public_key_size());
        assert_eq!(keypair.secret_key.size(), param_set.secret_key_size());
    }
}

#[test]
fn test_sign_verify_cycle_security() {
    let param_set = ParameterSet::Dilithium3;
    let keypair = generate_keypair_random(param_set).unwrap();
    let message = b"Security test message";
    
    // Sign message
    let signature = sign_direct(&keypair.secret_key, message).unwrap();
    
    // Verify signature
    let is_valid = verify_direct(&keypair.public_key, message, &signature).unwrap();
    assert!(is_valid);
    
    // Verify wrong message fails
    let wrong_message = b"Wrong message";
    let is_valid = verify_direct(&keypair.public_key, wrong_message, &signature).unwrap();
    assert!(!is_valid);
    
    // Verify with wrong key fails
    let wrong_keypair = generate_keypair_random(param_set).unwrap();
    let is_valid = verify_direct(&wrong_keypair.public_key, message, &signature).unwrap();
    assert!(!is_valid);
}

#[test]
fn test_serialization_security() {
    let param_set = ParameterSet::Dilithium2;
    let keypair = generate_keypair_random(param_set).unwrap();
    
    // Test public key serialization
    let pk_borsh = keypair.public_key.to_borsh().unwrap();
    let pk_restored = DilithiumPublicKey::from_borsh(&pk_borsh).unwrap();
    assert_eq!(keypair.public_key, pk_restored);
    
    // Test hex serialization
    let pk_hex = keypair.public_key.to_hex();
    let pk_from_hex = DilithiumPublicKey::from_hex(param_set, &pk_hex).unwrap();
    assert_eq!(keypair.public_key, pk_from_hex);
    
    // Test base64 serialization
    let pk_b64 = keypair.public_key.to_base64();
    let pk_from_b64 = DilithiumPublicKey::from_base64(param_set, &pk_b64).unwrap();
    assert_eq!(keypair.public_key, pk_from_b64);
}

#[cfg(test)]
mod entropy_tests {
    use super::*;
    
    #[test]
    fn test_entropy_quality() {
        // Generate multiple random values and check for basic entropy
        let mut values = Vec::new();
        for _ in 0..100 {
            let seed = utils::generate_random_seed();
            values.push(seed[0]); // Just check first byte for simplicity
        }
        
        // Check that we have some variety (not all same value)
        let unique_values: HashSet<_> = values.iter().collect();
        assert!(unique_values.len() > 10, "Insufficient entropy detected");
    }
    
    #[test]
    fn test_no_weak_patterns() {
        // Generate seeds and check they don't have obvious weak patterns
        for _ in 0..10 {
            let seed = utils::generate_random_seed();
            
            // Check not all zeros
            assert!(seed.iter().any(|&b| b != 0));
            
            // Check not all same value
            let first_byte = seed[0];
            assert!(seed.iter().any(|&b| b != first_byte));
        }
    }
}
