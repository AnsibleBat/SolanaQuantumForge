
use crate::{
    AlgoId, SecurityLevel, RegistryError, RegistryResult,
    PublicKey, PrivateKey, Signature, Ciphertext, SharedSecret,
    serialize::{SerializableRegistryState, CrossChainRegistryData}
};
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct CrossChainAlgorithmMap {
    
    pub outbound_mapping: HashMap<AlgoId, Vec<ExternalAlgorithmId>>,
    
    pub inbound_mapping: HashMap<ExternalAlgorithmId, AlgoId>,
    
    pub supported_chains: Vec<ChainId>,
}

impl CrossChainAlgorithmMap {
    
    pub fn new() -> Self {
        let mut map = Self {
            outbound_mapping: HashMap::new(),
            inbound_mapping: HashMap::new(),
            supported_chains: vec![],
        };
        
        
        map.initialize_default_mappings();
        map
    }

    
    fn initialize_default_mappings(&mut self) {
        
        self.add_mapping(
            AlgoId::Dilithium2,
            ExternalAlgorithmId::new(ChainId::Ethereum, "dilithium2".to_string(), 1)
        );
        self.add_mapping(
            AlgoId::Kyber512,
            ExternalAlgorithmId::new(ChainId::Ethereum, "kyber512".to_string(), 1)
        );
        self.add_mapping(
            AlgoId::Ed25519,
            ExternalAlgorithmId::new(ChainId::Ethereum, "ed25519".to_string(), 1)
        );

        
        self.add_mapping(
            AlgoId::Dilithium3,
            ExternalAlgorithmId::new(ChainId::Polkadot, "dilithium-3".to_string(), 1)
        );
        self.add_mapping(
            AlgoId::Kyber768,
            ExternalAlgorithmId::new(ChainId::Polkadot, "kyber-768".to_string(), 1)
        );

        
        self.add_mapping(
            AlgoId::Falcon512,
            ExternalAlgorithmId::new(ChainId::Cosmos, "falcon512".to_string(), 1)
        );

        
        self.supported_chains = vec![
            ChainId::Ethereum,
            ChainId::Polkadot,
            ChainId::Cosmos,
            ChainId::Solana,
        ];
    }

    
    pub fn add_mapping(&mut self, internal_id: AlgoId, external_id: ExternalAlgorithmId) {
        
        self.outbound_mapping
            .entry(internal_id)
            .or_insert_with(Vec::new)
            .push(external_id.clone());

        
        self.inbound_mapping.insert(external_id, internal_id);
    }

    
    pub fn get_external_ids(&self, internal_id: AlgoId) -> Vec<&ExternalAlgorithmId> {
        self.outbound_mapping
            .get(&internal_id)
            .map(|ids| ids.iter().collect())
            .unwrap_or_default()
    }

    
    pub fn get_internal_id(&self, external_id: &ExternalAlgorithmId) -> Option<AlgoId> {
        self.inbound_mapping.get(external_id).copied()
    }

    
    pub fn is_chain_supported(&self, chain_id: ChainId) -> bool {
        self.supported_chains.contains(&chain_id)
    }

    
    pub fn get_algorithms_for_chain(&self, chain_id: ChainId) -> Vec<AlgoId> {
        self.inbound_mapping
            .iter()
            .filter(|(external_id, _)| external_id.chain_id == chain_id)
            .map(|(_, internal_id)| *internal_id)
            .collect()
    }
}

impl Default for CrossChainAlgorithmMap {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct ExternalAlgorithmId {
    
    pub chain_id: ChainId,
    
    pub algorithm_name: String,
    
    pub version: u32,
}

impl ExternalAlgorithmId {
    
    pub fn new(chain_id: ChainId, algorithm_name: String, version: u32) -> Self {
        Self {
            chain_id,
            algorithm_name,
            version,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum ChainId {
    
    Solana,
    
    Ethereum,
    
    Polkadot,
    
    Cosmos,
    
    Bitcoin,
    
    Custom(u32),
}

impl ChainId {
    
    pub fn name(&self) -> &'static str {
        match self {
            ChainId::Solana => "solana",
            ChainId::Ethereum => "ethereum",
            ChainId::Polkadot => "polkadot",
            ChainId::Cosmos => "cosmos",
            ChainId::Bitcoin => "bitcoin",
            ChainId::Custom(_) => "custom",
        }
    }

    
    pub fn supports_post_quantum(&self) -> bool {
        match self {
            ChainId::Solana => true,  
            ChainId::Ethereum => false, 
            ChainId::Polkadot => true,  
            ChainId::Cosmos => true,   
            ChainId::Bitcoin => false, 
            ChainId::Custom(_) => false, 
        }
    }
}

#[derive(Debug)]
pub struct CrossChainKeyConverter {
    
    algorithm_map: CrossChainAlgorithmMap,
}

impl CrossChainKeyConverter {
    
    pub fn new() -> Self {
        Self {
            algorithm_map: CrossChainAlgorithmMap::new(),
        }
    }

    
    pub fn export_public_key(
        &self,
        public_key: &PublicKey,
        target_chain: ChainId,
    ) -> RegistryResult<ExternalPublicKey> {
        let external_ids = self.algorithm_map.get_external_ids(public_key.algorithm);
        
        let external_id = external_ids
            .iter()
            .find(|id| id.chain_id == target_chain)
            .ok_or_else(|| RegistryError::UnsupportedOperation(
                format!("Algorithm {:?} not supported on chain {:?}", public_key.algorithm, target_chain)
            ))?;

        
        let converted_bytes = self.convert_key_format(
            public_key.as_bytes(),
            public_key.algorithm,
            target_chain,
            KeyType::Public,
        )?;

        Ok(ExternalPublicKey {
            algorithm_id: (*external_id).clone(),
            key_bytes: converted_bytes,
            metadata: self.create_key_metadata(public_key.algorithm, target_chain)?,
        })
    }

    
    pub fn import_public_key(&self, external_key: &ExternalPublicKey) -> RegistryResult<PublicKey> {
        let internal_id = self.algorithm_map
            .get_internal_id(&external_key.algorithm_id)
            .ok_or_else(|| RegistryError::UnsupportedOperation(
                format!("External algorithm {:?} not supported", external_key.algorithm_id)
            ))?;

        
        let converted_bytes = self.convert_key_format(
            &external_key.key_bytes,
            internal_id,
            external_key.algorithm_id.chain_id,
            KeyType::Public,
        )?;

        Ok(PublicKey::new(converted_bytes, internal_id))
    }

    
    pub fn export_signature(
        &self,
        signature: &Signature,
        target_chain: ChainId,
    ) -> RegistryResult<ExternalSignature> {
        let external_ids = self.algorithm_map.get_external_ids(signature.algorithm);
        
        let external_id = external_ids
            .iter()
            .find(|id| id.chain_id == target_chain)
            .ok_or_else(|| RegistryError::UnsupportedOperation(
                format!("Algorithm {:?} not supported on chain {:?}", signature.algorithm, target_chain)
            ))?;

        
        let converted_bytes = self.convert_signature_format(
            signature.as_bytes(),
            signature.algorithm,
            target_chain,
        )?;

        Ok(ExternalSignature {
            algorithm_id: (*external_id).clone(),
            signature_bytes: converted_bytes,
            metadata: self.create_signature_metadata(signature.algorithm, target_chain)?,
        })
    }

    
    pub fn import_signature(&self, external_sig: &ExternalSignature) -> RegistryResult<Signature> {
        let internal_id = self.algorithm_map
            .get_internal_id(&external_sig.algorithm_id)
            .ok_or_else(|| RegistryError::UnsupportedOperation(
                format!("External algorithm {:?} not supported", external_sig.algorithm_id)
            ))?;

        
        let converted_bytes = self.convert_signature_format(
            &external_sig.signature_bytes,
            internal_id,
            external_sig.algorithm_id.chain_id,
        )?;

        Ok(Signature::new(converted_bytes, internal_id))
    }

    
    fn convert_key_format(
        &self,
        key_bytes: &[u8],
        algorithm: AlgoId,
        target_chain: ChainId,
        key_type: KeyType,
    ) -> RegistryResult<Vec<u8>> {
        match (algorithm, target_chain) {
            
            (AlgoId::Ed25519, _) => Ok(key_bytes.to_vec()),
            
            
            (AlgoId::Dilithium2 | AlgoId::Dilithium3 | AlgoId::Dilithium5, ChainId::Ethereum) => {
                
                self.convert_dilithium_for_ethereum(key_bytes, algorithm, key_type)
            },
            
            (AlgoId::Dilithium2 | AlgoId::Dilithium3 | AlgoId::Dilithium5, ChainId::Polkadot) => {
                
                self.convert_dilithium_for_polkadot(key_bytes, algorithm, key_type)
            },
            
            
            (AlgoId::Kyber512 | AlgoId::Kyber768 | AlgoId::Kyber1024, _) => {
                
                Ok(key_bytes.to_vec())
            },
            
            _ => {
                
                log::warn!("No specific conversion for {:?} on {:?}, using raw bytes", algorithm, target_chain);
                Ok(key_bytes.to_vec())
            }
        }
    }

    
    fn convert_dilithium_for_ethereum(
        &self,
        key_bytes: &[u8],
        _algorithm: AlgoId,
        _key_type: KeyType,
    ) -> RegistryResult<Vec<u8>> {
        
        
        Ok(key_bytes.to_vec())
    }

    
    fn convert_dilithium_for_polkadot(
        &self,
        key_bytes: &[u8],
        _algorithm: AlgoId,
        _key_type: KeyType,
    ) -> RegistryResult<Vec<u8>> {
        
        
        let mut result = Vec::new();
        
        
        let len = key_bytes.len();
        if len < 64 {
            result.push(len as u8 * 4); 
        } else {
            
            result.push(((len & 0x3F) as u8) | 0x40);
            result.extend_from_slice(&(len >> 6).to_le_bytes());
        }
        
        result.extend_from_slice(key_bytes);
        Ok(result)
    }

    
    fn convert_signature_format(
        &self,
        sig_bytes: &[u8],
        algorithm: AlgoId,
        target_chain: ChainId,
    ) -> RegistryResult<Vec<u8>> {
        match (algorithm, target_chain) {
            
            (AlgoId::Ed25519, _) => Ok(sig_bytes.to_vec()),
            
            
            (AlgoId::Dilithium2 | AlgoId::Dilithium3 | AlgoId::Dilithium5, ChainId::Ethereum) => {
                
                Ok(sig_bytes.to_vec()) 
            },
            
            _ => Ok(sig_bytes.to_vec()),
        }
    }

    
    fn create_key_metadata(
        &self,
        algorithm: AlgoId,
        target_chain: ChainId,
    ) -> RegistryResult<KeyMetadata> {
        let algo_metadata = crate::AlgorithmMetadata::for_algorithm(algorithm);
        
        Ok(KeyMetadata {
            algorithm_name: algorithm.name().to_string(),
            security_level: algo_metadata.security_level.as_u8(),
            key_size: algo_metadata.public_key_size,
            is_post_quantum: algorithm.is_post_quantum(),
            chain_specific: self.create_chain_specific_metadata(algorithm, target_chain)?,
        })
    }

    
    fn create_signature_metadata(
        &self,
        algorithm: AlgoId,
        target_chain: ChainId,
    ) -> RegistryResult<SignatureMetadata> {
        let algo_metadata = crate::AlgorithmMetadata::for_algorithm(algorithm);
        
        Ok(SignatureMetadata {
            algorithm_name: algorithm.name().to_string(),
            security_level: algo_metadata.security_level.as_u8(),
            signature_size: algo_metadata.signature_size.unwrap_or(0),
            is_post_quantum: algorithm.is_post_quantum(),
            chain_specific: self.create_chain_specific_metadata(algorithm, target_chain)?,
        })
    }

    
    fn create_chain_specific_metadata(
        &self,
        algorithm: AlgoId,
        target_chain: ChainId,
    ) -> RegistryResult<HashMap<String, String>> {
        let mut metadata = HashMap::new();
        
        match target_chain {
            ChainId::Ethereum => {
                metadata.insert("encoding".to_string(), "ethereum-standard".to_string());
                if algorithm.is_post_quantum() {
                    metadata.insert("pq_support".to_string(), "experimental".to_string());
                }
            },
            ChainId::Polkadot => {
                metadata.insert("encoding".to_string(), "scale".to_string());
                metadata.insert("runtime_version".to_string(), "latest".to_string());
            },
            ChainId::Cosmos => {
                metadata.insert("encoding".to_string(), "protobuf".to_string());
                metadata.insert("sdk_version".to_string(), "v0.47".to_string());
            },
            _ => {
                metadata.insert("encoding".to_string(), "raw".to_string());
            }
        }
        
        Ok(metadata)
    }
}

impl Default for CrossChainKeyConverter {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy)]
enum KeyType {
    Public,
    Private,
}

#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct ExternalPublicKey {
    
    pub algorithm_id: ExternalAlgorithmId,
    
    pub key_bytes: Vec<u8>,
    
    pub metadata: KeyMetadata,
}

#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct ExternalSignature {
    
    pub algorithm_id: ExternalAlgorithmId,
    
    pub signature_bytes: Vec<u8>,
    
    pub metadata: SignatureMetadata,
}

#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct KeyMetadata {
    
    pub algorithm_name: String,
    
    pub security_level: u8,
    
    pub key_size: usize,
    
    pub is_post_quantum: bool,
    
    pub chain_specific: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct SignatureMetadata {
    
    pub algorithm_name: String,
    
    pub security_level: u8,
    
    pub signature_size: usize,
    
    pub is_post_quantum: bool,
    
    pub chain_specific: HashMap<String, String>,
}

pub struct LegacyCompatibility {
    
    key_converter: CrossChainKeyConverter,
}

impl LegacyCompatibility {
    
    pub fn new() -> Self {
        Self {
            key_converter: CrossChainKeyConverter::new(),
        }
    }

    
    pub fn to_legacy_ed25519(&self, public_key: &PublicKey) -> RegistryResult<Vec<u8>> {
        if public_key.algorithm != AlgoId::Ed25519 {
            return Err(RegistryError::UnsupportedOperation(
                format!("Cannot convert {:?} to Ed25519", public_key.algorithm)
            ));
        }
        
        
        Ok(public_key.as_bytes().to_vec())
    }

    
    pub fn from_legacy_ed25519(&self, key_bytes: &[u8]) -> RegistryResult<PublicKey> {
        if key_bytes.len() != 32 {
            return Err(RegistryError::InvalidKeyFormat(
                format!("Invalid Ed25519 key length: {} (expected 32)", key_bytes.len())
            ));
        }
        
        Ok(PublicKey::new(key_bytes.to_vec(), AlgoId::Ed25519))
    }

    
    pub fn is_legacy_compatible(&self, algorithm: AlgoId) -> bool {
        matches!(algorithm, AlgoId::Ed25519 | AlgoId::X25519)
    }

    
    pub fn get_migration_path(&self, legacy_algorithm: AlgoId) -> Vec<AlgoId> {
        match legacy_algorithm {
            AlgoId::Ed25519 => vec![AlgoId::Dilithium2, AlgoId::Dilithium3],
            AlgoId::X25519 => vec![AlgoId::Kyber512, AlgoId::Kyber768],
            _ => vec![], 
        }
    }
}

impl Default for LegacyCompatibility {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cross_chain_algorithm_map() {
        let map = CrossChainAlgorithmMap::new();
        
        
        let external_ids = map.get_external_ids(AlgoId::Dilithium2);
        assert!(!external_ids.is_empty());
        
        
        let ethereum_dilithium = ExternalAlgorithmId::new(
            ChainId::Ethereum,
            "dilithium2".to_string(),
            1
        );
        assert_eq!(map.get_internal_id(&ethereum_dilithium), Some(AlgoId::Dilithium2));
        
        
        assert!(map.is_chain_supported(ChainId::Ethereum));
        assert!(map.is_chain_supported(ChainId::Solana));
    }

    #[test]
    fn test_chain_id_properties() {
        assert_eq!(ChainId::Solana.name(), "solana");
        assert!(ChainId::Solana.supports_post_quantum());
        
        assert_eq!(ChainId::Ethereum.name(), "ethereum");
        assert!(!ChainId::Ethereum.supports_post_quantum());
        
        assert_eq!(ChainId::Polkadot.name(), "polkadot");
        assert!(ChainId::Polkadot.supports_post_quantum());
    }

    #[test]
    fn test_key_converter() {
        let converter = CrossChainKeyConverter::new();
        let public_key = PublicKey::new(vec![1; 32], AlgoId::Ed25519);
        
        
        let external_key = converter.export_public_key(&public_key, ChainId::Ethereum).unwrap();
        assert_eq!(external_key.algorithm_id.chain_id, ChainId::Ethereum);
        assert_eq!(external_key.key_bytes, vec![1; 32]);
        
        
        let imported_key = converter.import_public_key(&external_key).unwrap();
        assert_eq!(imported_key.algorithm, AlgoId::Ed25519);
        assert_eq!(imported_key.as_bytes(), &vec![1; 32]);
    }

    #[test]
    fn test_signature_conversion() {
        let converter = CrossChainKeyConverter::new();
        let signature = Signature::new(vec![2; 64], AlgoId::Ed25519);
        
        
        let external_sig = converter.export_signature(&signature, ChainId::Polkadot).unwrap();
        assert_eq!(external_sig.algorithm_id.chain_id, ChainId::Polkadot);
        
        
        let imported_sig = converter.import_signature(&external_sig).unwrap();
        assert_eq!(imported_sig.algorithm, AlgoId::Ed25519);
        assert_eq!(imported_sig.as_bytes(), &vec![2; 64]);
    }

    #[test]
    fn test_legacy_compatibility() {
        let legacy = LegacyCompatibility::new();
        
        
        assert!(legacy.is_legacy_compatible(AlgoId::Ed25519));
        assert!(!legacy.is_legacy_compatible(AlgoId::Dilithium2));
        
        
        let ed25519_migration = legacy.get_migration_path(AlgoId::Ed25519);
        assert!(ed25519_migration.contains(&AlgoId::Dilithium2));
        
        let x25519_migration = legacy.get_migration_path(AlgoId::X25519);
        assert!(x25519_migration.contains(&AlgoId::Kyber512));
    }

    #[test]
    fn test_legacy_key_conversion() {
        let legacy = LegacyCompatibility::new();
        let ed25519_key = PublicKey::new(vec![3; 32], AlgoId::Ed25519);
        
        
        let legacy_bytes = legacy.to_legacy_ed25519(&ed25519_key).unwrap();
        assert_eq!(legacy_bytes, vec![3; 32]);
        
        
        let restored_key = legacy.from_legacy_ed25519(&legacy_bytes).unwrap();
        assert_eq!(restored_key.algorithm, AlgoId::Ed25519);
        assert_eq!(restored_key.as_bytes(), &vec![3; 32]);
    }

    #[test]
    fn test_external_algorithm_id() {
        let external_id = ExternalAlgorithmId::new(
            ChainId::Ethereum,
            "dilithium2".to_string(),
            1
        );
        
        assert_eq!(external_id.chain_id, ChainId::Ethereum);
        assert_eq!(external_id.algorithm_name, "dilithium2");
        assert_eq!(external_id.version, 1);
    }

    #[test]
    fn test_algorithms_for_chain() {
        let map = CrossChainAlgorithmMap::new();
        
        let ethereum_algos = map.get_algorithms_for_chain(ChainId::Ethereum);
        assert!(ethereum_algos.contains(&AlgoId::Dilithium2));
        assert!(ethereum_algos.contains(&AlgoId::Ed25519));
        
        let polkadot_algos = map.get_algorithms_for_chain(ChainId::Polkadot);
        assert!(polkadot_algos.contains(&AlgoId::Dilithium3));
        assert!(polkadot_algos.contains(&AlgoId::Kyber768));
    }
}
