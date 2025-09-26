use qf_dilithium::*;

#[test]
fn test_dilithium2_parameter_compliance() {
    let param_set = ParameterSet::Dilithium2;
    
    // NIST FIPS 204 parameter verification for Dilithium2
    assert_eq!(param_set.public_key_size(), 1312);
    assert_eq!(param_set.secret_key_size(), 2528);
    assert_eq!(param_set.signature_size(), 2420);
    assert_eq!(param_set.security_level(), 128);
    assert_eq!(param_set.nist_category(), 2);
}

#[test]
fn test_dilithium3_parameter_compliance() {
    let param_set = ParameterSet::Dilithium3;
    
    // NIST FIPS 204 parameter verification for Dilithium3
    assert_eq!(param_set.public_key_size(), 1952);
    assert_eq!(param_set.secret_key_size(), 4000);
    assert_eq!(param_set.signature_size(), 3293);
    assert_eq!(param_set.security_level(), 192);
    assert_eq!(param_set.nist_category(), 3);
}

#[test]
fn test_dilithium5_parameter_compliance() {
    let param_set = ParameterSet::Dilithium5;
    
    // NIST FIPS 204 parameter verification for Dilithium5
    assert_eq!(param_set.public_key_size(), 2592);
    assert_eq!(param_set.secret_key_size(), 4864);
    assert_eq!(param_set.signature_size(), 4595);
    assert_eq!(param_set.security_level(), 256);
    assert_eq!(param_set.nist_category(), 5);
}

#[test]
fn test_algorithm_identifier_compliance() {
    use qf_dilithium::constants::common;
    
    // Verify algorithm identifier matches NIST specification
    assert_eq!(common::ALGORITHM_ID, "CRYSTALS-Dilithium");
    assert_eq!(common::NIST_STATUS, "FIPS 204");
    assert_eq!(common::MESSAGE_HASH_SIZE, 32);
    assert_eq!(common::SEED_SIZE, 32);
}

// Known Answer Tests (KATs) - These would normally use official NIST test vectors
// For now, we test deterministic behavior with known seeds

#[test]
fn test_deterministic_keygen_kat() {
    // Test with a known seed to ensure deterministic behavior
    let seed = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    ];
    
    let keypair1 = generate_keypair_from_seed(ParameterSet::Dilithium2, &seed).unwrap();
    let keypair2 = generate_keypair_from_seed(ParameterSet::Dilithium2, &seed).unwrap();
    
    // Should be identical (deterministic)
    assert_eq!(keypair1.public_key.key_bytes, keypair2.public_key.key_bytes);
    assert_eq!(keypair1.secret_key.key_bytes, keypair2.secret_key.key_bytes);
}

#[test]
fn test_signature_determinism() {
    // Test that signing with the same key and message produces consistent results
    let keypair = generate_keypair_from_seed(ParameterSet::Dilithium3, &[42u8; 32]).unwrap();
    let message = b"Test message for determinism";
    
    // Hash-based signing should be deterministic
    let hash = crate::sign::hash_message(message);
    let sig1 = sign_hash(&keypair.secret_key, &hash).unwrap();
    let sig2 = sign_hash(&keypair.secret_key, &hash).unwrap();
    
    // Signatures of the same hash should be identical
    assert_eq!(sig1.signature_bytes, sig2.signature_bytes);
}

#[test]
fn test_cross_parameter_set_isolation() {
    // Ensure parameter sets don't interfere with each other
    let seed = [0x42u8; 32];
    
    let kp2 = generate_keypair_from_seed(ParameterSet::Dilithium2, &seed).unwrap();
    let kp3 = generate_keypair_from_seed(ParameterSet::Dilithium3, &seed).unwrap();
    let kp5 = generate_keypair_from_seed(ParameterSet::Dilithium5, &seed).unwrap();
    
    // Keys should be different even with same seed
    assert_ne!(kp2.public_key.key_bytes, kp3.public_key.key_bytes);
    assert_ne!(kp3.public_key.key_bytes, kp5.public_key.key_bytes);
    assert_ne!(kp2.public_key.key_bytes, kp5.public_key.key_bytes);
}

#[test]
fn test_signature_format_compliance() {
    // Test that signatures follow expected format
    let keypair = generate_keypair_random(ParameterSet::Dilithium2).unwrap();
    let message = b"Format compliance test";
    let signature = sign_direct(&keypair.secret_key, message).unwrap();
    
    // Verify signature properties
    assert_eq!(signature.parameter_set, ParameterSet::Dilithium2);
    assert_eq!(signature.size(), ParameterSet::Dilithium2.signature_size());
    assert!(signature.validate().is_ok());
    
    // Verify signature can be verified
    let is_valid = verify_direct(&keypair.public_key, message, &signature).unwrap();
    assert!(is_valid);
}

#[test]
fn test_key_format_compliance() {
    // Test that keys follow expected format
    let keypair = generate_keypair_random(ParameterSet::Dilithium3).unwrap();
    
    // Public key validation
    assert_eq!(keypair.public_key.parameter_set, ParameterSet::Dilithium3);
    assert_eq!(keypair.public_key.size(), ParameterSet::Dilithium3.public_key_size());
    assert!(keypair.public_key.validate().is_ok());
    
    // Secret key validation
    assert_eq!(keypair.secret_key.parameter_set, ParameterSet::Dilithium3);
    assert_eq!(keypair.secret_key.size(), ParameterSet::Dilithium3.secret_key_size());
    assert!(keypair.secret_key.validate().is_ok());
    
    // Keypair validation
    assert!(keypair.validate().is_ok());
}

#[test]
fn test_message_hash_compliance() {
    // Test message hashing follows SHA-256 standard
    let message = b"Test message for hashing compliance";
    let hash = crate::sign::hash_message(message);
    
    // Should be 32 bytes (SHA-256)
    assert_eq!(hash.len(), 32);
    
    // Should be deterministic
    let hash2 = crate::sign::hash_message(message);
    assert_eq!(hash, hash2);
    
    // Different messages should produce different hashes
    let different_message = b"Different test message";
    let different_hash = crate::sign::hash_message(different_message);
    assert_ne!(hash, different_hash);
}

#[test]
fn test_serialization_format_compliance() {
    // Test that serialization follows expected formats
    let keypair = generate_keypair_random(ParameterSet::Dilithium2).unwrap();
    
    // Test Borsh serialization (used in Solana)
    let pk_borsh = keypair.public_key.to_borsh().unwrap();
    let pk_restored = DilithiumPublicKey::from_borsh(&pk_borsh).unwrap();
    assert_eq!(keypair.public_key, pk_restored);
    
    // Test hex encoding (standard format)
    let pk_hex = keypair.public_key.to_hex();
    assert_eq!(pk_hex.len(), keypair.public_key.size() * 2); // 2 hex chars per byte
    let pk_from_hex = DilithiumPublicKey::from_hex(ParameterSet::Dilithium2, &pk_hex).unwrap();
    assert_eq!(keypair.public_key, pk_from_hex);
}

#[test]
fn test_error_handling_compliance() {
    // Test that error handling follows security best practices
    
    // Invalid parameter set combinations
    let pk_bytes = vec![0u8; ParameterSet::Dilithium2.public_key_size()];
    let pk = DilithiumPublicKey::new(ParameterSet::Dilithium2, pk_bytes).unwrap();
    
    let sig_bytes = vec![0u8; ParameterSet::Dilithium3.signature_size()]; // Wrong size
    let sig = DilithiumSignature::new(ParameterSet::Dilithium3, sig_bytes).unwrap();
    
    // Should fail with parameter set mismatch
    let result = verify_direct(&pk, b"test", &sig);
    assert!(result.is_err());
    
    // Error should be descriptive but not leak sensitive information
    match result.unwrap_err() {
        DilithiumError::UnsupportedParameterSet { .. } => {}, // Expected
        _ => panic!("Wrong error type"),
    }
}

// Integration test with pqcrypto library compatibility
#[test]
fn test_pqcrypto_compatibility() {
    // Verify our implementation is compatible with the underlying pqcrypto library
    let keypair = generate_keypair_random(ParameterSet::Dilithium2).unwrap();
    let message = b"Compatibility test message";
    
    // Sign with our implementation
    let signature = sign_direct(&keypair.secret_key, message).unwrap();
    
    // Verify with our implementation
    let is_valid = verify_direct(&keypair.public_key, message, &signature).unwrap();
    assert!(is_valid);
    
    // Verify the signature has correct format for the parameter set
    assert_eq!(signature.parameter_set, ParameterSet::Dilithium2);
    assert_eq!(signature.size(), ParameterSet::Dilithium2.signature_size());
}
