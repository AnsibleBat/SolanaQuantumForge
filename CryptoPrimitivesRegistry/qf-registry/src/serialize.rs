use crate::{AlgoId, SecurityLevel, RegistryError, RegistryResult};
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct SerializableRegistryState {
    
    pub version: u32,
    
    pub enabled_algorithms: Vec<AlgoId>,
    
    pub algorithm_configs: HashMap<AlgoId, SerializableAlgorithmConfig>,
    
    pub min_security_level: u8,
    
    pub metadata: RegistryMetadata,
    
    pub last_updated: i64,
    
    pub checksum: [u8; 32],
}

impl SerializableRegistryState {
    
    pub fn new() -> Self {
        Self {
            version: REGISTRY_STATE_VERSION,
            enabled_algorithms: vec![],
            algorithm_configs: HashMap::new(),
            min_security_level: 1,
            metadata: RegistryMetadata::default(),
            last_updated: 0,
            checksum: [0u8; 32],
        }
    }

    
    pub fn add_algorithm(&mut self, algo_id: AlgoId, config: SerializableAlgorithmConfig) {
        self.enabled_algorithms.push(algo_id);
        self.algorithm_configs.insert(algo_id, config);
        self.update_checksum();
    }

    
    pub fn remove_algorithm(&mut self, algo_id: AlgoId) -> Option<SerializableAlgorithmConfig> {
        self.enabled_algorithms.retain(|&id| id != algo_id);
        let removed = self.algorithm_configs.remove(&algo_id);
        if removed.is_some() {
            self.update_checksum();
        }
        removed
    }

    
    pub fn update_checksum(&mut self) {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let mut hasher = DefaultHasher::new();
        
        
        self.version.hash(&mut hasher);
        self.enabled_algorithms.hash(&mut hasher);
        self.min_security_level.hash(&mut hasher);
        self.last_updated.hash(&mut hasher);
        
        
        for (algo_id, config) in &self.algorithm_configs {
            algo_id.hash(&mut hasher);
            config.hash(&mut hasher);
        }

        let hash = hasher.finish();
        self.checksum = hash.to_be_bytes().repeat(4).try_into().unwrap_or([0u8; 32]);
    }

    
    pub fn verify_checksum(&self) -> bool {
        let mut temp_state = self.clone();
        temp_state.checksum = [0u8; 32];
        temp_state.update_checksum();
        temp_state.checksum == self.checksum
    }

    
    pub fn validate(&self) -> RegistryResult<()> {
        if self.version != REGISTRY_STATE_VERSION {
            return Err(RegistryError::SerializationError(
                format!("Unsupported registry state version: {}", self.version)
            ));
        }

        if !(1..=5).contains(&self.min_security_level) {
            return Err(RegistryError::SerializationError(
                format!("Invalid security level: {}", self.min_security_level)
            ));
        }

        if !self.verify_checksum() {
            return Err(RegistryError::SerializationError("Checksum verification failed".to_string()));
        }

        
        for algo_id in &self.enabled_algorithms {
            if !self.algorithm_configs.contains_key(algo_id) {
                return Err(RegistryError::SerializationError(
                    format!("Missing configuration for enabled algorithm: {:?}", algo_id)
                ));
            }
        }

        Ok(())
    }

    
    pub fn to_borsh(&self) -> RegistryResult<Vec<u8>> {
        borsh::to_vec(self).map_err(|e| RegistryError::SerializationError(e.to_string()))
    }

    
    pub fn from_borsh(data: &[u8]) -> RegistryResult<Self> {
        let state: Self = borsh::from_slice(data)
            .map_err(|e| RegistryError::DeserializationError(e.to_string()))?;
        state.validate()?;
        Ok(state)
    }

    
    pub fn to_json(&self) -> RegistryResult<String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| RegistryError::SerializationError(e.to_string()))
    }

    
    pub fn from_json(json: &str) -> RegistryResult<Self> {
        let state: Self = serde_json::from_str(json)
            .map_err(|e| RegistryError::DeserializationError(e.to_string()))?;
        state.validate()?;
        Ok(state)
    }

    
    pub fn to_cross_chain_bytes(&self) -> RegistryResult<Vec<u8>> {
        
        let cross_chain_data = CrossChainRegistryData {
            algorithms: self.enabled_algorithms.clone(),
            min_security_level: self.min_security_level,
            version: self.version,
            timestamp: self.last_updated,
        };

        borsh::to_vec(&cross_chain_data)
            .map_err(|e| RegistryError::SerializationError(e.to_string()))
    }

    
    pub fn from_cross_chain_bytes(data: &[u8]) -> RegistryResult<Self> {
        let cross_chain_data: CrossChainRegistryData = borsh::from_slice(data)
            .map_err(|e| RegistryError::DeserializationError(e.to_string()))?;

        let mut state = Self::new();
        state.enabled_algorithms = cross_chain_data.algorithms;
        state.min_security_level = cross_chain_data.min_security_level;
        state.version = cross_chain_data.version;
        state.last_updated = cross_chain_data.timestamp;

        
        for algo_id in &state.enabled_algorithms {
            let config = SerializableAlgorithmConfig::default_for_algorithm(*algo_id);
            state.algorithm_configs.insert(*algo_id, config);
        }

        state.update_checksum();
        Ok(state)
    }
}

impl Default for SerializableRegistryState {
    fn default() -> Self {
        Self::new()
    }
}

pub const REGISTRY_STATE_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct RegistryMetadata {
    
    pub name: String,
    
    pub description: String,
    
    pub authority: Option<String>,
    
    pub created_at: i64,
    
    pub extra_fields: HashMap<String, String>,
}

impl Default for RegistryMetadata {
    fn default() -> Self {
        Self {
            name: "QuantumForge Registry".to_string(),
            description: "Crypto Primitives Registry for Solana QuantumForge Framework".to_string(),
            authority: None,
            created_at: 0,
            extra_fields: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Hash, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct SerializableAlgorithmConfig {
    
    pub algorithm_id: AlgoId,
    
    pub security_level: u8,
    
    pub key_sizes: KeySizeConfig,
    
    pub parameters: HashMap<String, SerializableValue>,
    
    pub priority: u32,
    
    pub enabled: bool,
}

impl SerializableAlgorithmConfig {
    
    pub fn default_for_algorithm(algo_id: AlgoId) -> Self {
        let metadata = crate::AlgorithmMetadata::for_algorithm(algo_id);
        
        Self {
            algorithm_id: algo_id,
            security_level: metadata.security_level.as_u8(),
            key_sizes: KeySizeConfig {
                public_key_size: metadata.public_key_size,
                private_key_size: metadata.private_key_size,
                signature_size: metadata.signature_size.unwrap_or(0),
                ciphertext_size: metadata.ciphertext_size.unwrap_or(0),
                shared_secret_size: metadata.shared_secret_size.unwrap_or(0),
            },
            parameters: HashMap::new(),
            priority: 100,
            enabled: true,
        }
    }

    
    pub fn validate(&self) -> RegistryResult<()> {
        if !(1..=5).contains(&self.security_level) {
            return Err(RegistryError::SerializationError(
                format!("Invalid security level: {}", self.security_level)
            ));
        }

        self.key_sizes.validate(self.algorithm_id)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Hash, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct KeySizeConfig {
    
    pub public_key_size: usize,
    
    pub private_key_size: usize,
    
    pub signature_size: usize,
    
    pub ciphertext_size: usize,
    
    pub shared_secret_size: usize,
}

impl KeySizeConfig {
    
    pub fn validate(&self, algo_id: AlgoId) -> RegistryResult<()> {
        if self.public_key_size == 0 {
            return Err(RegistryError::SerializationError("Public key size cannot be zero".to_string()));
        }

        if self.private_key_size == 0 {
            return Err(RegistryError::SerializationError("Private key size cannot be zero".to_string()));
        }

        if algo_id.is_signature() && self.signature_size == 0 {
            return Err(RegistryError::SerializationError(
                format!("Signature size required for signature algorithm: {:?}", algo_id)
            ));
        }

        if algo_id.is_kem() && (self.ciphertext_size == 0 || self.shared_secret_size == 0) {
            return Err(RegistryError::SerializationError(
                format!("Ciphertext and shared secret sizes required for KEM algorithm: {:?}", algo_id)
            ));
        }

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Hash, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum SerializableValue {
    
    String(String),
    
    Integer(i64),
    
    Boolean(bool),
    
    Bytes(Vec<u8>),
    
    Float(f64),
}

impl SerializableValue {
    
    pub fn as_string(&self) -> Option<&str> {
        match self {
            SerializableValue::String(s) => Some(s),
            _ => None,
        }
    }

    
    pub fn as_integer(&self) -> Option<i64> {
        match self {
            SerializableValue::Integer(i) => Some(*i),
            _ => None,
        }
    }

    
    pub fn as_boolean(&self) -> Option<bool> {
        match self {
            SerializableValue::Boolean(b) => Some(*b),
            _ => None,
        }
    }

    
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            SerializableValue::Bytes(b) => Some(b),
            _ => None,
        }
    }

    
    pub fn as_float(&self) -> Option<f64> {
        match self {
            SerializableValue::Float(f) => Some(*f),
            _ => None,
        }
    }
}

impl From<String> for SerializableValue {
    fn from(value: String) -> Self {
        SerializableValue::String(value)
    }
}

impl From<&str> for SerializableValue {
    fn from(value: &str) -> Self {
        SerializableValue::String(value.to_string())
    }
}

impl From<i64> for SerializableValue {
    fn from(value: i64) -> Self {
        SerializableValue::Integer(value)
    }
}

impl From<bool> for SerializableValue {
    fn from(value: bool) -> Self {
        SerializableValue::Boolean(value)
    }
}

impl From<Vec<u8>> for SerializableValue {
    fn from(value: Vec<u8>) -> Self {
        SerializableValue::Bytes(value)
    }
}

impl From<f64> for SerializableValue {
    fn from(value: f64) -> Self {
        SerializableValue::Float(value)
    }
}

#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct CrossChainRegistryData {
    
    pub algorithms: Vec<AlgoId>,
    
    pub min_security_level: u8,
    
    pub version: u32,
    
    pub timestamp: i64,
}

pub mod utils {
    use super::*;

    
    pub fn compress_data(data: &[u8]) -> RegistryResult<Vec<u8>> {
        use std::io::Write;
        
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data)
            .map_err(|e| RegistryError::SerializationError(format!("Compression failed: {}", e)))?;
        
        encoder.finish()
            .map_err(|e| RegistryError::SerializationError(format!("Compression finalization failed: {}", e)))
    }

    
    pub fn decompress_data(compressed: &[u8]) -> RegistryResult<Vec<u8>> {
        use std::io::Read;
        
        let mut decoder = flate2::read::GzDecoder::new(compressed);
        let mut decompressed = Vec::new();
        
        decoder.read_to_end(&mut decompressed)
            .map_err(|e| RegistryError::DeserializationError(format!("Decompression failed: {}", e)))?;
        
        Ok(decompressed)
    }

    
    pub fn hash_data(data: &[u8]) -> [u8; 32] {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let mut hasher = DefaultHasher::new();
        data.hash(&mut hasher);
        let hash = hasher.finish();
        
        
        let hash_bytes = hash.to_be_bytes();
        let mut result = [0u8; 32];
        for i in 0..4 {
            result[i*8..(i+1)*8].copy_from_slice(&hash_bytes);
        }
        result
    }

    
    pub fn verify_data_integrity(data: &[u8], expected_hash: &[u8; 32]) -> bool {
        let actual_hash = hash_data(data);
        actual_hash == *expected_hash
    }

    
    pub fn create_versioned_data<T: BorshSerialize>(data: &T, version: u32) -> RegistryResult<Vec<u8>> {
        let mut result = Vec::new();
        
        
        result.extend_from_slice(&version.to_le_bytes());
        
        
        let serialized = borsh::to_vec(data)
            .map_err(|e| RegistryError::SerializationError(e.to_string()))?;
        result.extend_from_slice(&serialized);
        
        Ok(result)
    }

    
    pub fn parse_versioned_data<T: BorshDeserialize>(data: &[u8]) -> RegistryResult<(u32, T)> {
        if data.len() < 4 {
            return Err(RegistryError::DeserializationError("Data too short for version header".to_string()));
        }

        
        let version = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        
        
        let payload = &data[4..];
        let deserialized = borsh::from_slice(payload)
            .map_err(|e| RegistryError::DeserializationError(e.to_string()))?;
        
        Ok((version, deserialized))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_serializable_registry_state() {
        let mut state = SerializableRegistryState::new();
        assert_eq!(state.version, REGISTRY_STATE_VERSION);
        assert!(state.enabled_algorithms.is_empty());
        
        let config = SerializableAlgorithmConfig::default_for_algorithm(AlgoId::Dilithium2);
        state.add_algorithm(AlgoId::Dilithium2, config);
        
        assert_eq!(state.enabled_algorithms.len(), 1);
        assert!(state.algorithm_configs.contains_key(&AlgoId::Dilithium2));
        assert!(state.verify_checksum());
    }

    #[test]
    fn test_borsh_serialization() {
        let mut state = SerializableRegistryState::new();
        let config = SerializableAlgorithmConfig::default_for_algorithm(AlgoId::Ed25519);
        state.add_algorithm(AlgoId::Ed25519, config);
        
        let serialized = state.to_borsh().unwrap();
        let deserialized = SerializableRegistryState::from_borsh(&serialized).unwrap();
        
        assert_eq!(state, deserialized);
        assert!(deserialized.verify_checksum());
    }

    #[test]
    fn test_json_serialization() {
        let mut state = SerializableRegistryState::new();
        let config = SerializableAlgorithmConfig::default_for_algorithm(AlgoId::Kyber512);
        state.add_algorithm(AlgoId::Kyber512, config);
        
        let json = state.to_json().unwrap();
        let deserialized = SerializableRegistryState::from_json(&json).unwrap();
        
        assert_eq!(state, deserialized);
    }

    #[test]
    fn test_cross_chain_compatibility() {
        let mut state = SerializableRegistryState::new();
        state.enabled_algorithms = vec![AlgoId::Dilithium2, AlgoId::Kyber512];
        state.min_security_level = 2;
        
        let cross_chain_bytes = state.to_cross_chain_bytes().unwrap();
        let restored_state = SerializableRegistryState::from_cross_chain_bytes(&cross_chain_bytes).unwrap();
        
        assert_eq!(state.enabled_algorithms, restored_state.enabled_algorithms);
        assert_eq!(state.min_security_level, restored_state.min_security_level);
    }

    #[test]
    fn test_serializable_value() {
        let string_val = SerializableValue::from("test");
        assert_eq!(string_val.as_string(), Some("test"));
        
        let int_val = SerializableValue::from(42i64);
        assert_eq!(int_val.as_integer(), Some(42));
        
        let bool_val = SerializableValue::from(true);
        assert_eq!(bool_val.as_boolean(), Some(true));
    }

    #[test]
    fn test_checksum_verification() {
        let mut state = SerializableRegistryState::new();
        state.update_checksum();
        assert!(state.verify_checksum());
        
        
        state.min_security_level = 3;
        assert!(!state.verify_checksum());
        
        
        state.update_checksum();
        assert!(state.verify_checksum());
    }

    #[test]
    fn test_compression_utils() {
        let data = b"Hello, world! This is some test data for compression.";
        
        let compressed = utils::compress_data(data).unwrap();
        assert!(compressed.len() < data.len()); 
        
        let decompressed = utils::decompress_data(&compressed).unwrap();
        assert_eq!(data, decompressed.as_slice());
    }

    #[test]
    fn test_versioned_data() {
        let test_data = SerializableRegistryState::new();
        let version = 42u32;
        
        let versioned = utils::create_versioned_data(&test_data, version).unwrap();
        let (parsed_version, parsed_data): (u32, SerializableRegistryState) = 
            utils::parse_versioned_data(&versioned).unwrap();
        
        assert_eq!(version, parsed_version);
        assert_eq!(test_data, parsed_data);
    }

    #[test]
    fn test_algorithm_config_validation() {
        let mut config = SerializableAlgorithmConfig::default_for_algorithm(AlgoId::Dilithium2);
        assert!(config.validate().is_ok());
        
        config.security_level = 10; 
        assert!(config.validate().is_err());
        
        config.security_level = 2;
        config.key_sizes.public_key_size = 0; 
        assert!(config.validate().is_err());
    }
}
