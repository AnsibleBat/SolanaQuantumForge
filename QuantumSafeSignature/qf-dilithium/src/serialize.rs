use crate::constants::ParameterSet;
use crate::errors::{DilithiumError, DilithiumResult};
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};


#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct DilithiumPublicKey {
    pub parameter_set: ParameterSet,
    pub key_bytes: Vec<u8>,
}


#[derive(Debug, Clone, BorshSerialize, BorshDeserialize, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DilithiumSecretKey {
    pub parameter_set: ParameterSet,
    #[zeroize(skip)]
    pub key_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct DilithiumSignature {
    pub parameter_set: ParameterSet,
    pub signature_bytes: Vec<u8>,
}

#[derive(Debug, Clone, BorshSerialize, BorshDeserialize, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DilithiumKeypair {
    pub public_key: DilithiumPublicKey,
    pub secret_key: DilithiumSecretKey,
}

impl DilithiumPublicKey {
    pub fn new(parameter_set: ParameterSet, key_bytes: Vec<u8>) -> DilithiumResult<Self> {
        if key_bytes.len() != parameter_set.public_key_size() {
            return Err(DilithiumError::BufferSizeError {
                expected: parameter_set.public_key_size(),
                actual: key_bytes.len(),
            });
        }
        
        Ok(Self {
            parameter_set,
            key_bytes,
        })
    }
    
    
    pub fn from_bytes(parameter_set: ParameterSet, bytes: &[u8]) -> DilithiumResult<Self> {
        Self::new(parameter_set, bytes.to_vec())
    }
    
    pub fn as_bytes(&self) -> &[u8] {
        &self.key_bytes
    }
    
    pub fn size(&self) -> usize {
        self.key_bytes.len()
    }
    
  
    pub fn to_hex(&self) -> String {
        hex::encode(&self.key_bytes)
    }
    
    pub fn from_hex(parameter_set: ParameterSet, hex_str: &str) -> DilithiumResult<Self> {
        let bytes = hex::decode(hex_str)?;
        Self::from_bytes(parameter_set, &bytes)
    }
    
   
    pub fn to_base64(&self) -> String {
        base64::encode(&self.key_bytes)
    }
    
   
    pub fn from_base64(parameter_set: ParameterSet, base64_str: &str) -> DilithiumResult<Self> {
        let bytes = base64::decode(base64_str)?;
        Self::from_bytes(parameter_set, &bytes)
    }
    
    
    pub fn to_borsh(&self) -> DilithiumResult<Vec<u8>> {
        borsh::to_vec(self).map_err(DilithiumError::from)
    }
    
    
    pub fn from_borsh(data: &[u8]) -> DilithiumResult<Self> {
        borsh::from_slice(data).map_err(DilithiumError::from)
    }
    
    
    pub fn validate(&self) -> DilithiumResult<()> {
        if self.key_bytes.len() != self.parameter_set.public_key_size() {
            return Err(DilithiumError::invalid_public_key(
                format!(
                    "Key size mismatch: expected {} bytes for {}, got {} bytes",
                    self.parameter_set.public_key_size(),
                    self.parameter_set.name(),
                    self.key_bytes.len()
                )
            ));
        }
        


        Ok(())
    }
}

impl DilithiumSecretKey {
    pub fn new(parameter_set: ParameterSet, key_bytes: Vec<u8>) -> DilithiumResult<Self> {
        if key_bytes.len() != parameter_set.secret_key_size() {
            return Err(DilithiumError::BufferSizeError {
                expected: parameter_set.secret_key_size(),
                actual: key_bytes.len(),
            });
        }
        
        Ok(Self {
            parameter_set,
            key_bytes,
        })
    }
    
    pub fn from_bytes(parameter_set: ParameterSet, bytes: &[u8]) -> DilithiumResult<Self> {
        Self::new(parameter_set, bytes.to_vec())
    }
    
    pub fn as_bytes(&self) -> &[u8] {
        &self.key_bytes
    }
    
    pub fn size(&self) -> usize {
        self.key_bytes.len()
    }
    
    pub fn to_hex(&self) -> String {
        hex::encode(&self.key_bytes)
    }
    
    pub fn from_hex(parameter_set: ParameterSet, hex_str: &str) -> DilithiumResult<Self> {
        let bytes = hex::decode(hex_str)?;
        Self::from_bytes(parameter_set, &bytes)
    }
    
    pub fn to_base64(&self) -> String {
        base64::encode(&self.key_bytes)
    }
    
    pub fn from_base64(parameter_set: ParameterSet, base64_str: &str) -> DilithiumResult<Self> {
        let bytes = base64::decode(base64_str)?;
        Self::from_bytes(parameter_set, &bytes)
    }
    
    pub fn to_base64(&self) -> String {
        base64::encode(&self.key_bytes)
    }
    
    pub fn from_base64(parameter_set: ParameterSet, base64_str: &str) -> DilithiumResult<Self> {
        let bytes = base64::decode(base64_str)?;
        Self::from_bytes(parameter_set, &bytes)
    }
    
    pub fn to_borsh(&self) -> DilithiumResult<Vec<u8>> {
        borsh::to_vec(self).map_err(DilithiumError::from)
    }
    
    pub fn from_borsh(data: &[u8]) -> DilithiumResult<Self> {
        borsh::from_slice(data).map_err(DilithiumError::from)
    }
    
    pub fn validate(&self) -> DilithiumResult<()> {
        if self.key_bytes.len() != self.parameter_set.secret_key_size() {
            return Err(DilithiumError::invalid_secret_key(
                format!(
                    "Key size mismatch: expected {} bytes for {}, got {} bytes",
                    self.parameter_set.secret_key_size(),
                    self.parameter_set.name(),
                    self.key_bytes.len()
                )
            ));
        }
        
        Ok(())
    }
}

impl PartialEq for DilithiumSecretKey {
    fn eq(&self, other: &Self) -> bool {
        self.parameter_set == other.parameter_set && self.key_bytes.len() == other.key_bytes.len()
    }
}

impl Eq for DilithiumSecretKey {}

impl DilithiumSignature {
    pub fn new(parameter_set: ParameterSet, signature_bytes: Vec<u8>) -> DilithiumResult<Self> {
        if signature_bytes.len() != parameter_set.signature_size() {
            return Err(DilithiumError::BufferSizeError {
                expected: parameter_set.signature_size(),
                actual: signature_bytes.len(),
            });
        }
        
        Ok(Self {
            parameter_set,
            signature_bytes,
        })
    }
    
    pub fn from_bytes(parameter_set: ParameterSet, bytes: &[u8]) -> DilithiumResult<Self> {
        Self::new(parameter_set, bytes.to_vec())
    }
    
    pub fn as_bytes(&self) -> &[u8] {
        &self.signature_bytes
    }
    

    pub fn size(&self) -> usize {
        self.signature_bytes.len()
    }
    
    pub fn to_hex(&self) -> String {
        hex::encode(&self.signature_bytes)
    }
  
    pub fn from_hex(parameter_set: ParameterSet, hex_str: &str) -> DilithiumResult<Self> {
        let bytes = hex::decode(hex_str)?;
        Self::from_bytes(parameter_set, &bytes)
    }
    
 
    pub fn to_base64(&self) -> String {
        base64::encode(&self.signature_bytes)
    }
    

    pub fn from_base64(parameter_set: ParameterSet, base64_str: &str) -> DilithiumResult<Self> {
        let bytes = base64::decode(base64_str)?;
        Self::from_bytes(parameter_set, &bytes)
    }
    
    pub fn to_borsh(&self) -> DilithiumResult<Vec<u8>> {
        borsh::to_vec(self).map_err(DilithiumError::from)
    }
    
    pub fn from_borsh(data: &[u8]) -> DilithiumResult<Self> {
        borsh::from_slice(data).map_err(DilithiumError::from)
    }
    
    pub fn validate(&self) -> DilithiumResult<()> {
        if self.signature_bytes.len() != self.parameter_set.signature_size() {
            return Err(DilithiumError::invalid_message(
                format!(
                    "Signature size mismatch: expected {} bytes for {}, got {} bytes",
                    self.parameter_set.signature_size(),
                    self.parameter_set.name(),
                    self.signature_bytes.len()
                )
            ));
        }
        
        Ok(())
    }
}

impl DilithiumKeypair {
    pub fn new(public_key: DilithiumPublicKey, secret_key: DilithiumSecretKey) -> DilithiumResult<Self> {
        if public_key.parameter_set != secret_key.parameter_set {
            return Err(DilithiumError::invalid_secret_key(
                "Public and secret keys must use the same parameter set"
            ));
        }
        
        Ok(Self {
            public_key,
            secret_key,
        })
    }
    
    pub fn parameter_set(&self) -> ParameterSet {
        self.public_key.parameter_set
    }
    
    
    pub fn validate(&self) -> DilithiumResult<()> {
        self.public_key.validate()?;
        self.secret_key.validate()?;
        
        if self.public_key.parameter_set != self.secret_key.parameter_set {
            return Err(DilithiumError::invalid_secret_key(
                "Parameter set mismatch between public and secret keys"
            ));
        }
        
        Ok(())
    }
    
    pub fn to_borsh(&self) -> DilithiumResult<Vec<u8>> {
        borsh::to_vec(self).map_err(DilithiumError::from)
    }
    
    pub fn from_borsh(data: &[u8]) -> DilithiumResult<Self> {
        let keypair: Self = borsh::from_slice(data).map_err(DilithiumError::from)?;
        keypair.validate()?;
        Ok(keypair)
    }
}

pub mod utils {
    use super::*;
    
    
    pub fn serialize_public_keys(keys: &[DilithiumPublicKey]) -> DilithiumResult<Vec<u8>> {
        borsh::to_vec(keys).map_err(DilithiumError::from)
    }
    
    
    pub fn deserialize_public_keys(data: &[u8]) -> DilithiumResult<Vec<DilithiumPublicKey>> {
        let keys: Vec<DilithiumPublicKey> = borsh::from_slice(data).map_err(DilithiumError::from)?;
        
    
        for key in &keys {
            key.validate()?;
        }
        
        Ok(keys)
    }
    
    
    pub fn compact_public_key(key: &DilithiumPublicKey) -> Vec<u8> {
        let mut result = Vec::new();
        result.push(key.parameter_set as u8);
        result.extend_from_slice(&key.key_bytes);
        result
    }
    
    
    pub fn parse_compact_public_key(data: &[u8]) -> DilithiumResult<DilithiumPublicKey> {
        if data.is_empty() {
            return Err(DilithiumError::deserialization_error(
                "Empty data for compact public key"
            ));
        }
        
        let param_set = match data[0] {
            0 => ParameterSet::Dilithium2,
            1 => ParameterSet::Dilithium3,
            2 => ParameterSet::Dilithium5,
            _ => return Err(DilithiumError::deserialization_error(
                "Invalid parameter set in compact public key"
            )),
        };
        
        let key_bytes = &data[1..];
        DilithiumPublicKey::from_bytes(param_set, key_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::ParameterSet;
    
    #[test]
    fn test_public_key_serialization() {
        let param_set = ParameterSet::Dilithium2;
        let key_bytes = vec![0u8; param_set.public_key_size()];
        let public_key = DilithiumPublicKey::new(param_set, key_bytes).unwrap();
        
        
        let hex = public_key.to_hex();
        let restored = DilithiumPublicKey::from_hex(param_set, &hex).unwrap();
        assert_eq!(public_key, restored);
        
        
        let b64 = public_key.to_base64();
        let restored = DilithiumPublicKey::from_base64(param_set, &b64).unwrap();
        assert_eq!(public_key, restored);
        
      
        let borsh = public_key.to_borsh().unwrap();
        let restored = DilithiumPublicKey::from_borsh(&borsh).unwrap();
        assert_eq!(public_key, restored);
    }
    
    #[test]
    fn test_secret_key_zeroization() {
        let param_set = ParameterSet::Dilithium2;
        let key_bytes = vec![42u8; param_set.secret_key_size()];
        let mut secret_key = DilithiumSecretKey::new(param_set, key_bytes).unwrap();
        
        
        assert!(secret_key.key_bytes.iter().any(|&b| b != 0));
        
        
        secret_key.zeroize();
        
      
        assert!(secret_key.key_bytes.iter().all(|&b| b == 0));
    }
    
    #[test]
    fn test_signature_validation() {
        let param_set = ParameterSet::Dilithium3;
        let wrong_size_bytes = vec![0u8; 100]; 
        
        let result = DilithiumSignature::new(param_set, wrong_size_bytes);
        assert!(result.is_err());
        
        let correct_size_bytes = vec![0u8; param_set.signature_size()];
        let signature = DilithiumSignature::new(param_set, correct_size_bytes).unwrap();
        assert!(signature.validate().is_ok());
    }
    
    #[test]
    fn test_compact_serialization() {
        let param_set = ParameterSet::Dilithium2;
        let key_bytes = vec![1u8; param_set.public_key_size()];
        let public_key = DilithiumPublicKey::new(param_set, key_bytes).unwrap();
        
        let compact = utils::compact_public_key(&public_key);
        let restored = utils::parse_compact_public_key(&compact).unwrap();
        
        assert_eq!(public_key, restored);
    }
}