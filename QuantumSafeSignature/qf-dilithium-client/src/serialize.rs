use borsh::{BorshDeserialize, BorshSerialize};
use qf_dilithium::ParameterSet;
use serde::{Deserialize, Serialize};

#[derive(BorshSerialize, BorshDeserialize, Serialize, Deserialize, Debug, Clone)]
pub struct DilithiumInstruction {
    pub parameter_set: ParameterSet,
    pub public_key: Vec<u8>,
    pub message_hash: [u8; 32],
    pub signature: Vec<u8>,
}

impl DilithiumInstruction {
    pub fn new(
        parameter_set: ParameterSet,
        public_key: Vec<u8>,
        message_hash: [u8; 32],
        signature: Vec<u8>,
    ) -> Self {
        Self {
            parameter_set,
            public_key,
            message_hash,
            signature,
        }
    }
    
    pub fn validate(&self) -> Result<(), String> {
        if self.public_key.len() != self.parameter_set.public_key_size() {
            return Err(format!(
                "Invalid public key size: expected {}, got {}",
                self.parameter_set.public_key_size(),
                self.public_key.len()
            ));
        }
        
        if self.signature.len() != self.parameter_set.signature_size() {
            return Err(format!(
                "Invalid signature size: expected {}, got {}",
                self.parameter_set.signature_size(),
                self.signature.len()
            ));
        }
        
        Ok(())
    }
    
    pub fn to_bytes(&self) -> Result<Vec<u8>, borsh::io::Error> {
        borsh::to_vec(self)
    }
    
    pub fn from_bytes(data: &[u8]) -> Result<Self, borsh::io::Error> {
        borsh::from_slice(data)
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Deserialize, Debug, Clone)]
pub struct BatchDilithiumInstruction {
    pub verifications: Vec<DilithiumInstruction>,
    pub max_compute_units: u64,
}

impl BatchDilithiumInstruction {
    pub fn new(verifications: Vec<DilithiumInstruction>, max_compute_units: u64) -> Self {
        Self {
            verifications,
            max_compute_units,
        }
    }
    
    pub fn validate(&self) -> Result<(), String> {
        if self.verifications.is_empty() {
            return Err("Batch cannot be empty".to_string());
        }
        
        for (i, verification) in self.verifications.iter().enumerate() {
            verification.validate().map_err(|e| {
                format!("Verification {} invalid: {}", i, e)
            })?;
        }
        
        Ok(())
    }
    
    pub fn estimated_compute_units(&self) -> u64 {
        self.verifications.iter().map(|v| {
            match v.parameter_set {
                ParameterSet::Dilithium2 => 45_000,
                ParameterSet::Dilithium3 => 70_000,
                ParameterSet::Dilithium5 => 115_000,
            }
        }).sum()
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Deserialize, Debug, Clone)]
pub struct MultisigInstruction {
    pub parameter_set: ParameterSet,
    pub public_keys: Vec<Vec<u8>>,
    pub message_hash: [u8; 32],
    pub signatures: Vec<Vec<u8>>,
    pub threshold: u8,
}

impl MultisigInstruction {
    pub fn new(
        parameter_set: ParameterSet,
        public_keys: Vec<Vec<u8>>,
        message_hash: [u8; 32],
        signatures: Vec<Vec<u8>>,
        threshold: u8,
    ) -> Self {
        Self {
            parameter_set,
            public_keys,
            message_hash,
            signatures,
            threshold,
        }
    }
    
    pub fn validate(&self) -> Result<(), String> {
        if self.public_keys.is_empty() {
            return Err("No public keys provided".to_string());
        }
        
        if self.signatures.is_empty() {
            return Err("No signatures provided".to_string());
        }
        
        if self.threshold == 0 {
            return Err("Threshold cannot be zero".to_string());
        }
        
        if self.threshold as usize > self.public_keys.len() {
            return Err("Threshold exceeds number of public keys".to_string());
        }
        
        let expected_pk_size = self.parameter_set.public_key_size();
        let expected_sig_size = self.parameter_set.signature_size();
        
        for (i, pk) in self.public_keys.iter().enumerate() {
            if pk.len() != expected_pk_size {
                return Err(format!(
                    "Public key {} has invalid size: expected {}, got {}",
                    i, expected_pk_size, pk.len()
                ));
            }
        }
        
        for (i, sig) in self.signatures.iter().enumerate() {
            if sig.len() != expected_sig_size {
                return Err(format!(
                    "Signature {} has invalid size: expected {}, got {}",
                    i, expected_sig_size, sig.len()
                ));
            }
        }
        
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_dilithium::{generate_keypair_random, sign_hash};
    
    #[test]
    fn test_dilithium_instruction_serialization() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message_hash = [42u8; 32];
        let signature = sign_hash(&keypair.secret_key, &message_hash).unwrap();
        
        let instruction = DilithiumInstruction::new(
            param_set,
            keypair.public_key.key_bytes,
            message_hash,
            signature.signature_bytes,
        );
        
        instruction.validate().unwrap();
        
        let serialized = instruction.to_bytes().unwrap();
        let deserialized = DilithiumInstruction::from_bytes(&serialized).unwrap();
        
        assert_eq!(instruction.parameter_set, deserialized.parameter_set);
        assert_eq!(instruction.public_key, deserialized.public_key);
        assert_eq!(instruction.message_hash, deserialized.message_hash);
        assert_eq!(instruction.signature, deserialized.signature);
    }
    
    #[test]
    fn test_batch_instruction() {
        let param_set = ParameterSet::Dilithium3;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message_hash = [1u8; 32];
        let signature = sign_hash(&keypair.secret_key, &message_hash).unwrap();
        
        let instruction = DilithiumInstruction::new(
            param_set,
            keypair.public_key.key_bytes,
            message_hash,
            signature.signature_bytes,
        );
        
        let batch = BatchDilithiumInstruction::new(vec![instruction], 100_000);
        batch.validate().unwrap();
        
        let estimated_cu = batch.estimated_compute_units();
        assert_eq!(estimated_cu, 70_000);
    }
    
    #[test]
    fn test_multisig_instruction() {
        let param_set = ParameterSet::Dilithium2;
        let keypair1 = generate_keypair_random(param_set).unwrap();
        let keypair2 = generate_keypair_random(param_set).unwrap();
        let message_hash = [99u8; 32];
        let sig1 = sign_hash(&keypair1.secret_key, &message_hash).unwrap();
        let sig2 = sign_hash(&keypair2.secret_key, &message_hash).unwrap();
        
        let multisig = MultisigInstruction::new(
            param_set,
            vec![keypair1.public_key.key_bytes, keypair2.public_key.key_bytes],
            message_hash,
            vec![sig1.signature_bytes, sig2.signature_bytes],
            2,
        );
        
        multisig.validate().unwrap();
    }
}
