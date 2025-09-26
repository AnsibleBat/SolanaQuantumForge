use qf_dilithium::*;

#[cfg(test)]
mod attack_simulation_tests {
    use super::*;

    #[test]
    fn test_signature_forgery_resistance() {
        let param_set = ParameterSet::Dilithium3;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Original message";
        
        let valid_signature = sign_direct(&keypair.secret_key, message).unwrap();
        
        let mut forged_sig_bytes = valid_signature.signature_bytes.clone();
        forged_sig_bytes[0] ^= 1;
        let forged_signature = DilithiumSignature::new(param_set, forged_sig_bytes).unwrap();
        
        let is_valid = verify_direct(&keypair.public_key, message, &forged_signature).unwrap();
        assert!(!is_valid, "Forged signature should not verify");
    }

    #[test]
    fn test_message_modification_attack() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let original_message = b"Original message";
        let modified_message = b"Modified message";
        
        let signature = sign_direct(&keypair.secret_key, original_message).unwrap();
        
        let is_valid = verify_direct(&keypair.public_key, modified_message, &signature).unwrap();
        assert!(!is_valid, "Signature should not verify for modified message");
    }

    #[test]
    fn test_public_key_substitution_attack() {
        let param_set = ParameterSet::Dilithium3;
        let keypair1 = generate_keypair_random(param_set).unwrap();
        let keypair2 = generate_keypair_random(param_set).unwrap();
        let message = b"Test message";
        
        let signature = sign_direct(&keypair1.secret_key, message).unwrap();
        
        let is_valid = verify_direct(&keypair2.public_key, message, &signature).unwrap();
        assert!(!is_valid, "Signature should not verify with different public key");
    }

    #[test]
    fn test_zero_message_attack() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let zero_message = vec![0u8; 32];
        
        let signature = sign_direct(&keypair.secret_key, &zero_message).unwrap();
        let is_valid = verify_direct(&keypair.public_key, &zero_message, &signature).unwrap();
        
        assert!(is_valid, "Zero message should sign and verify correctly");
        
        let different_zero = vec![0u8; 64];
        let is_valid_different = verify_direct(&keypair.public_key, &different_zero, &signature).unwrap();
        assert!(!is_valid_different, "Different length zero message should not verify");
    }

    #[test]
    fn test_malformed_signature_attack() {
        let param_set = ParameterSet::Dilithium3;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Test message";
        
        let malformed_signatures = vec![
            vec![0u8; param_set.signature_size()],
            vec![0xFFu8; param_set.signature_size()],
            {
                let mut sig = vec![0u8; param_set.signature_size()];
                sig[0] = 1;
                sig
            },
        ];
        
        for malformed_bytes in malformed_signatures {
            if let Ok(malformed_sig) = DilithiumSignature::new(param_set, malformed_bytes) {
                let is_valid = verify_direct(&keypair.public_key, message, &malformed_sig).unwrap();
                assert!(!is_valid, "Malformed signature should not verify");
            }
        }
    }

    #[test]
    fn test_parameter_set_confusion_attack() {
        let keypair2 = generate_keypair_random(ParameterSet::Dilithium2).unwrap();
        let keypair3 = generate_keypair_random(ParameterSet::Dilithium3).unwrap();
        let message = b"Parameter confusion test";
        
        let sig2 = sign_direct(&keypair2.secret_key, message).unwrap();
        
        let result = verify_direct(&keypair3.public_key, message, &sig2);
        assert!(result.is_err(), "Cross-parameter verification should fail");
    }

    #[test]
    fn test_batch_signature_attack() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let messages = vec![
            b"Message 1".as_slice(),
            b"Message 2".as_slice(),
            b"Message 3".as_slice(),
        ];
        
        let signatures: Vec<_> = messages.iter()
            .map(|msg| sign_direct(&keypair.secret_key, msg).unwrap())
            .collect();
        
        let shuffled_messages = vec![messages[2], messages[0], messages[1]];
        
        for (i, &msg) in shuffled_messages.iter().enumerate() {
            let is_valid = verify_direct(&keypair.public_key, msg, &signatures[i]).unwrap();
            assert!(!is_valid, "Signature should not verify for wrong message in batch");
        }
    }

    #[test]
    fn test_replay_attack_simulation() {
        let param_set = ParameterSet::Dilithium3;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Replay attack test";
        
        let signature = sign_direct(&keypair.secret_key, message).unwrap();
        
        let is_valid1 = verify_direct(&keypair.public_key, message, &signature).unwrap();
        assert!(is_valid1, "First verification should succeed");
        
        let is_valid2 = verify_direct(&keypair.public_key, message, &signature).unwrap();
        assert!(is_valid2, "Signature reuse should be detected at protocol level, not crypto level");
    }

    #[test]
    fn test_length_extension_attack() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let short_message = b"Short";
        let extended_message = b"Short message extended";
        
        let signature = sign_direct(&keypair.secret_key, short_message).unwrap();
        
        let is_valid = verify_direct(&keypair.public_key, extended_message, &signature).unwrap();
        assert!(!is_valid, "Extended message should not verify with original signature");
    }

    #[test]
    fn test_deterministic_signature_attack() {
        let param_set = ParameterSet::Dilithium3;
        let seed = [42u8; 32];
        let keypair = generate_keypair_from_seed(param_set, &seed).unwrap();
        let message = b"Deterministic test";
        
        let hash = crate::sign::hash_message(message);
        let sig1 = sign_hash(&keypair.secret_key, &hash).unwrap();
        let sig2 = sign_hash(&keypair.secret_key, &hash).unwrap();
        
        assert_eq!(sig1.signature_bytes, sig2.signature_bytes, 
                   "Hash-based signatures should be deterministic");
        
        let is_valid = verify_hash(&keypair.public_key, &hash, &sig1).unwrap();
        assert!(is_valid, "Deterministic signature should verify");
    }

    #[test]
    fn test_cross_implementation_attack() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Cross implementation test";
        
        let signature = sign_direct(&keypair.secret_key, message).unwrap();
        
        let serialized_pk = keypair.public_key.to_borsh().unwrap();
        let serialized_sig = signature.to_borsh().unwrap();
        
        let restored_pk = DilithiumPublicKey::from_borsh(&serialized_pk).unwrap();
        let restored_sig = DilithiumSignature::from_borsh(&serialized_sig).unwrap();
        
        let is_valid = verify_direct(&restored_pk, message, &restored_sig).unwrap();
        assert!(is_valid, "Serialized/deserialized signature should verify");
    }

    #[test]
    fn test_timing_attack_resistance() {
        use std::time::Instant;
        
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Timing attack test";
        
        let valid_sig = sign_direct(&keypair.secret_key, message).unwrap();
        let mut invalid_sig_bytes = valid_sig.signature_bytes.clone();
        invalid_sig_bytes[0] ^= 1;
        let invalid_sig = DilithiumSignature::new(param_set, invalid_sig_bytes).unwrap();
        
        let mut valid_times = Vec::new();
        let mut invalid_times = Vec::new();
        
        for _ in 0..100 {
            let start = Instant::now();
            let _ = verify_direct(&keypair.public_key, message, &valid_sig);
            valid_times.push(start.elapsed());
            
            let start = Instant::now();
            let _ = verify_direct(&keypair.public_key, message, &invalid_sig);
            invalid_times.push(start.elapsed());
        }
        
        let avg_valid: f64 = valid_times.iter().map(|d| d.as_nanos() as f64).sum::<f64>() / valid_times.len() as f64;
        let avg_invalid: f64 = invalid_times.iter().map(|d| d.as_nanos() as f64).sum::<f64>() / invalid_times.len() as f64;
        
        let timing_ratio = if avg_valid > avg_invalid { 
            avg_valid / avg_invalid 
        } else { 
            avg_invalid / avg_valid 
        };
        
        assert!(timing_ratio < 2.0, "Timing difference too large: {:.2}x", timing_ratio);
    }
}
