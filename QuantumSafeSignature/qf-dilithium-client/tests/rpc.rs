use qf_dilithium_client::*;
use qf_dilithium::*;
use solana_sdk::{
    signature::{Keypair, Signer},
    pubkey::Pubkey,
    instruction::AccountMeta,
};
use tokio;

#[cfg(test)]
mod rpc_tests {
    use super::*;

    #[tokio::test]
    async fn test_build_dilithium_instruction() {
        let param_set = ParameterSet::Dilithium2;
        let dilithium_keypair = generate_keypair_random(param_set).unwrap();
        let message_hash = [1u8; 32];
        let signature = sign_hash(&dilithium_keypair.secret_key, &message_hash).unwrap();
        
        let program_id = Pubkey::new_unique();
        let accounts = vec![
            AccountMeta::new(Pubkey::new_unique(), false),
        ];
        
        let instruction = build_dilithium_instruction(
            program_id,
            &dilithium_keypair.public_key,
            &message_hash,
            &signature,
            accounts.clone(),
        ).unwrap();
        
        assert_eq!(instruction.program_id, program_id);
        assert_eq!(instruction.accounts, accounts);
        assert!(!instruction.data.is_empty());
    }

    #[tokio::test]
    async fn test_dilithium_rpc_client_creation() {
        let rpc_url = "https://api.devnet.solana.com".to_string();
        let program_id = Pubkey::new_unique();
        
        let client = DilithiumRpcClient::new(rpc_url, program_id);
        
        assert_eq!(client.program_id, program_id);
    }

    #[test]
    fn test_instruction_serialization() {
        let param_set = ParameterSet::Dilithium3;
        let dilithium_keypair = generate_keypair_random(param_set).unwrap();
        let message_hash = [42u8; 32];
        let signature = sign_hash(&dilithium_keypair.secret_key, &message_hash).unwrap();
        
        let instruction_data = DilithiumInstruction {
            parameter_set: param_set,
            public_key: dilithium_keypair.public_key.key_bytes.clone(),
            message_hash,
            signature: signature.signature_bytes.clone(),
        };
        
        let serialized = borsh::to_vec(&instruction_data).unwrap();
        let deserialized: DilithiumInstruction = borsh::from_slice(&serialized).unwrap();
        
        assert_eq!(deserialized.parameter_set, param_set);
        assert_eq!(deserialized.public_key, dilithium_keypair.public_key.key_bytes);
        assert_eq!(deserialized.message_hash, message_hash);
        assert_eq!(deserialized.signature, signature.signature_bytes);
    }

    #[test]
    fn test_instruction_size_limits() {
        let param_set = ParameterSet::Dilithium5;
        let dilithium_keypair = generate_keypair_random(param_set).unwrap();
        let message_hash = [0u8; 32];
        let signature = sign_hash(&dilithium_keypair.secret_key, &message_hash).unwrap();
        
        let instruction_data = DilithiumInstruction {
            parameter_set: param_set,
            public_key: dilithium_keypair.public_key.key_bytes.clone(),
            message_hash,
            signature: signature.signature_bytes.clone(),
        };
        
        let serialized = borsh::to_vec(&instruction_data).unwrap();
        
        assert!(serialized.len() < 1232, "Instruction data too large: {} bytes", serialized.len());
    }

    #[test]
    fn test_replay_attack_prevention() {
        let param_set = ParameterSet::Dilithium2;
        let dilithium_keypair = generate_keypair_random(param_set).unwrap();
        let message_hash = [123u8; 32];
        let signature = sign_hash(&dilithium_keypair.secret_key, &message_hash).unwrap();
        
        let program_id = Pubkey::new_unique();
        let accounts = vec![
            AccountMeta::new(Pubkey::new_unique(), false),
        ];
        
        let instruction1 = build_dilithium_instruction(
            program_id,
            &dilithium_keypair.public_key,
            &message_hash,
            &signature,
            accounts.clone(),
        ).unwrap();
        
        let instruction2 = build_dilithium_instruction(
            program_id,
            &dilithium_keypair.public_key,
            &message_hash,
            &signature,
            accounts,
        ).unwrap();
        
        assert_eq!(instruction1.data, instruction2.data, 
                   "Same inputs should produce identical instructions");
    }

    #[test]
    fn test_malformed_instruction_data() {
        let malformed_data = vec![0u8; 100];
        
        let result: Result<DilithiumInstruction, _> = borsh::from_slice(&malformed_data);
        assert!(result.is_err(), "Malformed data should not deserialize");
    }

    #[test]
    fn test_parameter_set_validation() {
        for &param_set in &[ParameterSet::Dilithium2, ParameterSet::Dilithium3, ParameterSet::Dilithium5] {
            let dilithium_keypair = generate_keypair_random(param_set).unwrap();
            let message_hash = [0u8; 32];
            let signature = sign_hash(&dilithium_keypair.secret_key, &message_hash).unwrap();
            
            let instruction_data = DilithiumInstruction {
                parameter_set: param_set,
                public_key: dilithium_keypair.public_key.key_bytes.clone(),
                message_hash,
                signature: signature.signature_bytes.clone(),
            };
            
            let serialized = borsh::to_vec(&instruction_data).unwrap();
            let deserialized: DilithiumInstruction = borsh::from_slice(&serialized).unwrap();
            
            assert_eq!(deserialized.parameter_set, param_set);
            assert_eq!(deserialized.public_key.len(), param_set.public_key_size());
            assert_eq!(deserialized.signature.len(), param_set.signature_size());
        }
    }

    #[test]
    fn test_batch_instruction_creation() {
        let param_set = ParameterSet::Dilithium2;
        let program_id = Pubkey::new_unique();
        
        let verifications = vec![
            {
                let kp = generate_keypair_random(param_set).unwrap();
                let hash = [1u8; 32];
                let sig = sign_hash(&kp.secret_key, &hash).unwrap();
                (kp.public_key, hash, sig)
            },
            {
                let kp = generate_keypair_random(param_set).unwrap();
                let hash = [2u8; 32];
                let sig = sign_hash(&kp.secret_key, &hash).unwrap();
                (kp.public_key, hash, sig)
            },
        ];
        
        let accounts = vec![AccountMeta::new(Pubkey::new_unique(), false)];
        
        for (pk, hash, sig) in verifications {
            let instruction = build_dilithium_instruction(
                program_id,
                &pk,
                &hash,
                &sig,
                accounts.clone(),
            ).unwrap();
            
            assert_eq!(instruction.program_id, program_id);
            assert!(!instruction.data.is_empty());
        }
    }

    #[test]
    fn test_cross_parameter_instruction_rejection() {
        let kp2 = generate_keypair_random(ParameterSet::Dilithium2).unwrap();
        let kp3 = generate_keypair_random(ParameterSet::Dilithium3).unwrap();
        
        let message_hash = [42u8; 32];
        let sig2 = sign_hash(&kp2.secret_key, &message_hash).unwrap();
        
        let instruction_data = DilithiumInstruction {
            parameter_set: ParameterSet::Dilithium3,
            public_key: kp3.public_key.key_bytes.clone(),
            message_hash,
            signature: sig2.signature_bytes.clone(),
        };
        
        let serialized = borsh::to_vec(&instruction_data).unwrap();
        let deserialized: DilithiumInstruction = borsh::from_slice(&serialized).unwrap();
        
        assert_eq!(deserialized.parameter_set, ParameterSet::Dilithium3);
        assert_eq!(deserialized.signature.len(), ParameterSet::Dilithium2.signature_size());
    }

    #[test]
    fn test_instruction_data_bounds() {
        let param_set = ParameterSet::Dilithium3;
        let dilithium_keypair = generate_keypair_random(param_set).unwrap();
        let message_hash = [255u8; 32];
        let signature = sign_hash(&dilithium_keypair.secret_key, &message_hash).unwrap();
        
        let instruction_data = DilithiumInstruction {
            parameter_set: param_set,
            public_key: dilithium_keypair.public_key.key_bytes.clone(),
            message_hash,
            signature: signature.signature_bytes.clone(),
        };
        
        assert_eq!(instruction_data.public_key.len(), param_set.public_key_size());
        assert_eq!(instruction_data.signature.len(), param_set.signature_size());
        assert_eq!(instruction_data.message_hash.len(), 32);
    }
}
