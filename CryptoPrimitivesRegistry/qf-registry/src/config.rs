use crate::{AlgoId, SecurityLevel, RegistryError, RegistryResult};
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistryConfig {
    
    pub registry: RegistrySettings,
    
    pub algorithms: HashMap<String, AlgorithmConfig>,
    
    #[cfg(feature = "plugin-support")]
    pub plugins: Option<PluginConfig>,
}

impl Default for RegistryConfig {
    fn default() -> Self {
        Self {
            registry: RegistrySettings::default(),
            algorithms: HashMap::new(),
            #[cfg(feature = "plugin-support")]
            plugins: None,
        }
    }
}

impl RegistryConfig {
    
    pub fn new() -> Self {
        Self::default()
    }

    
    pub fn from_file<P: AsRef<Path>>(path: P) -> RegistryResult<Self> {
        let content = std::fs::read_to_string(path.as_ref())
            .map_err(|e| RegistryError::ConfigError(format!("Failed to read config file: {}", e)))?;
        
        Self::from_toml(&content)
    }

    
    pub fn from_toml(content: &str) -> RegistryResult<Self> {
        toml::from_str(content)
            .map_err(|e| RegistryError::ConfigError(format!("Failed to parse TOML: {}", e)))
    }

    
    pub fn to_file<P: AsRef<Path>>(&self, path: P) -> RegistryResult<()> {
        let content = self.to_toml()?;
        std::fs::write(path.as_ref(), content)
            .map_err(|e| RegistryError::ConfigError(format!("Failed to write config file: {}", e)))
    }

    
    pub fn to_toml(&self) -> RegistryResult<String> {
        toml::to_string_pretty(self)
            .map_err(|e| RegistryError::ConfigError(format!("Failed to serialize to TOML: {}", e)))
    }

    
    pub fn enabled_algorithms(&self) -> Vec<AlgoId> {
        self.registry.enabled_algos.iter()
            .filter_map(|name| name.parse().ok())
            .collect()
    }

    
    pub fn is_algorithm_enabled(&self, algo_id: AlgoId) -> bool {
        self.registry.enabled_algos.contains(&algo_id.to_string())
    }

    
    pub fn get_algorithm_config(&self, algo_id: AlgoId) -> Option<&AlgorithmConfig> {
        self.algorithms.get(&algo_id.to_string())
    }

    
    pub fn add_algorithm_config(&mut self, algo_id: AlgoId, config: AlgorithmConfig) {
        self.algorithms.insert(algo_id.to_string(), config);
        if !self.registry.enabled_algos.contains(&algo_id.to_string()) {
            self.registry.enabled_algos.push(algo_id.to_string());
        }
    }

    
    pub fn remove_algorithm_config(&mut self, algo_id: AlgoId) -> Option<AlgorithmConfig> {
        self.registry.enabled_algos.retain(|name| name != &algo_id.to_string());
        self.algorithms.remove(&algo_id.to_string())
    }

    
    pub fn validate(&self) -> RegistryResult<()> {
        
        self.registry.validate()?;

        
        for (name, config) in &self.algorithms {
            let algo_id: AlgoId = name.parse()
                .map_err(|_| RegistryError::ConfigError(format!("Invalid algorithm name: {}", name)))?;
            
            config.validate(algo_id)?;
        }

        
        for algo_name in &self.registry.enabled_algos {
            if !self.algorithms.contains_key(algo_name) {
                return Err(RegistryError::ConfigError(
                    format!("Enabled algorithm '{}' has no configuration", algo_name)
                ));
            }
        }

        #[cfg(feature = "plugin-support")]
        if let Some(plugin_config) = &self.plugins {
            plugin_config.validate()?;
        }

        Ok(())
    }

    
    pub fn default_with_algorithms() -> Self {
        let mut config = Self::default();
        
        
        config.add_algorithm_config(AlgoId::Dilithium2, AlgorithmConfig::default_for_algorithm(AlgoId::Dilithium2));
        config.add_algorithm_config(AlgoId::Kyber512, AlgorithmConfig::default_for_algorithm(AlgoId::Kyber512));
        
        
        config.add_algorithm_config(AlgoId::Ed25519, AlgorithmConfig::default_for_algorithm(AlgoId::Ed25519));
        config.add_algorithm_config(AlgoId::X25519, AlgorithmConfig::default_for_algorithm(AlgoId::X25519));
        
        config
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistrySettings {
    
    pub enabled_algos: Vec<String>,
    
    pub security_level: u8,
    
    pub max_algorithms: Option<usize>,
    
    pub strict_validation: bool,
    
    pub cache: CacheSettings,
    
    pub security: SecuritySettings,
}

impl Default for RegistrySettings {
    fn default() -> Self {
        Self {
            enabled_algos: vec![
                "Dilithium2".to_string(),
                "Kyber512".to_string(),
                "Ed25519".to_string(),
            ],
            security_level: 1,
            max_algorithms: Some(crate::MAX_REGISTERED_ALGORITHMS),
            strict_validation: true,
            cache: CacheSettings::default(),
            security: SecuritySettings::default(),
        }
    }
}

impl RegistrySettings {
    
    pub fn validate(&self) -> RegistryResult<()> {
        if self.enabled_algos.is_empty() {
            return Err(RegistryError::ConfigError("No algorithms enabled".to_string()));
        }

        if !(1..=5).contains(&self.security_level) {
            return Err(RegistryError::ConfigError(
                format!("Invalid security level: {} (must be 1-5)", self.security_level)
            ));
        }

        if let Some(max) = self.max_algorithms {
            if max == 0 {
                return Err(RegistryError::ConfigError("max_algorithms cannot be zero".to_string()));
            }
            if self.enabled_algos.len() > max {
                return Err(RegistryError::ConfigError(
                    format!("Too many enabled algorithms: {} > {}", self.enabled_algos.len(), max)
                ));
            }
        }

        self.cache.validate()?;
        self.security.validate()?;

        Ok(())
    }

    
    pub fn min_security_level(&self) -> SecurityLevel {
        SecurityLevel::from_u8(self.security_level).unwrap_or(SecurityLevel::Level1)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheSettings {
    
    pub enabled: bool,
    
    pub ttl_seconds: u64,
    
    pub max_size: usize,
}

impl Default for CacheSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            ttl_seconds: crate::constants::limits::CACHE_TTL_SECONDS,
            max_size: 1000,
        }
    }
}

impl CacheSettings {
    
    pub fn validate(&self) -> RegistryResult<()> {
        if self.enabled && self.max_size == 0 {
            return Err(RegistryError::ConfigError("Cache max_size cannot be zero when enabled".to_string()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecuritySettings {
    
    pub constant_time: bool,
    
    pub zeroize_memory: bool,
    
    pub secure_random: bool,
    
    pub side_channel_protection: bool,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            constant_time: true,
            zeroize_memory: true,
            secure_random: true,
            side_channel_protection: true,
        }
    }
}

impl SecuritySettings {
    
    pub fn validate(&self) -> RegistryResult<()> {
        
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlgorithmConfig {
    
    pub security_level: Option<u8>,
    
    pub key_sizes: Option<KeySizes>,
    
    pub parameters: HashMap<String, toml::Value>,
    
    pub enabled: bool,
    
    pub priority: u32,
}

impl Default for AlgorithmConfig {
    fn default() -> Self {
        Self {
            security_level: None,
            key_sizes: None,
            parameters: HashMap::new(),
            enabled: true,
            priority: 100,
        }
    }
}

impl AlgorithmConfig {
    
    pub fn default_for_algorithm(algo_id: AlgoId) -> Self {
        let metadata = crate::AlgorithmMetadata::for_algorithm(algo_id);
        let mut config = Self::default();
        
        config.security_level = Some(metadata.security_level.as_u8());
        config.key_sizes = Some(KeySizes {
            public_key: Some(metadata.public_key_size),
            private_key: Some(metadata.private_key_size),
            signature: metadata.signature_size,
            ciphertext: metadata.ciphertext_size,
            shared_secret: metadata.shared_secret_size,
        });

        
        match algo_id {
            AlgoId::Dilithium2 | AlgoId::Dilithium3 | AlgoId::Dilithium5 => {
                config.parameters.insert("mode".to_string(), toml::Value::String("aes".to_string()));
            },
            AlgoId::Kyber512 | AlgoId::Kyber768 | AlgoId::Kyber1024 => {
                config.parameters.insert("mode".to_string(), toml::Value::String("90s".to_string()));
            },
            _ => {}
        }

        config
    }

    
    pub fn validate(&self, algo_id: AlgoId) -> RegistryResult<()> {
        if let Some(level) = self.security_level {
            if !(1..=5).contains(&level) {
                return Err(RegistryError::ConfigError(
                    format!("Invalid security level for {}: {} (must be 1-5)", algo_id, level)
                ));
            }
        }

        if let Some(key_sizes) = &self.key_sizes {
            key_sizes.validate(algo_id)?;
        }

        Ok(())
    }

    
    pub fn effective_security_level(&self, algo_id: AlgoId) -> SecurityLevel {
        self.security_level
            .and_then(SecurityLevel::from_u8)
            .unwrap_or_else(|| crate::AlgorithmMetadata::for_algorithm(algo_id).security_level)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeySizes {
    
    pub public_key: Option<usize>,
    
    pub private_key: Option<usize>,
    
    pub signature: Option<usize>,
    
    pub ciphertext: Option<usize>,
    
    pub shared_secret: Option<usize>,
}

impl KeySizes {
    
    pub fn validate(&self, algo_id: AlgoId) -> RegistryResult<()> {
        let metadata = crate::AlgorithmMetadata::for_algorithm(algo_id);

        if let Some(size) = self.public_key {
            if size == 0 {
                return Err(RegistryError::ConfigError("Public key size cannot be zero".to_string()));
            }
        }

        if let Some(size) = self.private_key {
            if size == 0 {
                return Err(RegistryError::ConfigError("Private key size cannot be zero".to_string()));
            }
        }

        if algo_id.is_signature() && self.signature.is_none() && metadata.signature_size.is_some() {
            return Err(RegistryError::ConfigError(
                format!("Signature size required for signature algorithm {}", algo_id)
            ));
        }

        if algo_id.is_kem() {
            if self.ciphertext.is_none() && metadata.ciphertext_size.is_some() {
                return Err(RegistryError::ConfigError(
                    format!("Ciphertext size required for KEM algorithm {}", algo_id)
                ));
            }
            if self.shared_secret.is_none() && metadata.shared_secret_size.is_some() {
                return Err(RegistryError::ConfigError(
                    format!("Shared secret size required for KEM algorithm {}", algo_id)
                ));
            }
        }

        Ok(())
    }
}

#[cfg(feature = "plugin-support")]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginConfig {
    
    pub plugin_paths: Vec<PathBuf>,
    
    pub verify_signatures: bool,
    
    pub trusted_signers: Vec<String>,
    
    pub max_plugin_size: usize,
    
    pub load_timeout_seconds: u64,
}

#[cfg(feature = "plugin-support")]
impl Default for PluginConfig {
    fn default() -> Self {
        Self {
            plugin_paths: vec![PathBuf::from("./plugins")],
            verify_signatures: true,
            trusted_signers: vec![],
            max_plugin_size: crate::MAX_PLUGIN_SIZE,
            load_timeout_seconds: 30,
        }
    }
}

#[cfg(feature = "plugin-support")]
impl PluginConfig {
    
    pub fn validate(&self) -> RegistryResult<()> {
        if self.plugin_paths.is_empty() {
            return Err(RegistryError::ConfigError("No plugin paths specified".to_string()));
        }

        if self.max_plugin_size == 0 {
            return Err(RegistryError::ConfigError("max_plugin_size cannot be zero".to_string()));
        }

        if self.verify_signatures && self.trusted_signers.is_empty() {
            return Err(RegistryError::ConfigError(
                "Plugin signature verification enabled but no trusted signers specified".to_string()
            ));
        }

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct OnChainRegistryConfig {
    
    pub enabled_algorithms: Vec<AlgoId>,
    
    pub min_security_level: u8,
    
    pub authority: [u8; 32],
    
    pub version: u64,
    
    pub last_updated: i64,
}

impl OnChainRegistryConfig {
    
    pub fn new(authority: [u8; 32]) -> Self {
        Self {
            enabled_algorithms: vec![AlgoId::Dilithium2, AlgoId::Kyber512, AlgoId::Ed25519],
            min_security_level: 1,
            authority,
            version: 1,
            last_updated: 0,
        }
    }

    
    pub fn is_algorithm_enabled(&self, algo_id: AlgoId) -> bool {
        self.enabled_algorithms.contains(&algo_id)
    }

    
    pub fn add_algorithm(&mut self, algo_id: AlgoId) {
        if !self.enabled_algorithms.contains(&algo_id) {
            self.enabled_algorithms.push(algo_id);
            self.version += 1;
        }
    }

    
    pub fn remove_algorithm(&mut self, algo_id: AlgoId) {
        if let Some(pos) = self.enabled_algorithms.iter().position(|&x| x == algo_id) {
            self.enabled_algorithms.remove(pos);
            self.version += 1;
        }
    }

    
    pub fn set_min_security_level(&mut self, level: u8) -> RegistryResult<()> {
        if !(1..=5).contains(&level) {
            return Err(RegistryError::ConfigError(
                format!("Invalid security level: {} (must be 1-5)", level)
            ));
        }
        self.min_security_level = level;
        self.version += 1;
        Ok(())
    }

    
    pub fn validate(&self) -> RegistryResult<()> {
        if self.enabled_algorithms.is_empty() {
            return Err(RegistryError::ConfigError("No algorithms enabled".to_string()));
        }

        if !(1..=5).contains(&self.min_security_level) {
            return Err(RegistryError::ConfigError(
                format!("Invalid security level: {} (must be 1-5)", self.min_security_level)
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registry_config_default() {
        let config = RegistryConfig::default();
        assert!(!config.registry.enabled_algos.is_empty());
        assert_eq!(config.registry.security_level, 1);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_registry_config_with_algorithms() {
        let config = RegistryConfig::default_with_algorithms();
        assert!(config.is_algorithm_enabled(AlgoId::Dilithium2));
        assert!(config.is_algorithm_enabled(AlgoId::Kyber512));
        assert!(config.is_algorithm_enabled(AlgoId::Ed25519));
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_algorithm_config() {
        let config = AlgorithmConfig::default_for_algorithm(AlgoId::Dilithium2);
        assert_eq!(config.security_level, Some(2));
        assert!(config.enabled);
        assert!(config.validate(AlgoId::Dilithium2).is_ok());
    }

    #[test]
    fn test_toml_serialization() {
        let config = RegistryConfig::default_with_algorithms();
        let toml_str = config.to_toml().unwrap();
        assert!(!toml_str.is_empty());
        
        let parsed_config = RegistryConfig::from_toml(&toml_str).unwrap();
        assert_eq!(config.registry.enabled_algos, parsed_config.registry.enabled_algos);
    }

    #[test]
    fn test_on_chain_config() {
        let authority = [1u8; 32];
        let mut config = OnChainRegistryConfig::new(authority);
        
        assert!(config.is_algorithm_enabled(AlgoId::Dilithium2));
        assert!(!config.is_algorithm_enabled(AlgoId::Falcon512));
        
        config.add_algorithm(AlgoId::Falcon512);
        assert!(config.is_algorithm_enabled(AlgoId::Falcon512));
        
        config.remove_algorithm(AlgoId::Dilithium2);
        assert!(!config.is_algorithm_enabled(AlgoId::Dilithium2));
        
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_config_validation() {
        let mut config = RegistryConfig::default();
        config.registry.enabled_algos.clear();
        assert!(config.validate().is_err());
        
        config.registry.enabled_algos.push("Dilithium2".to_string());
        config.registry.security_level = 10; 
        assert!(config.validate().is_err());
        
        config.registry.security_level = 3;
        assert!(config.validate().is_err()); 
        
        config.add_algorithm_config(AlgoId::Dilithium2, AlgorithmConfig::default());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_key_sizes_validation() {
        let key_sizes = KeySizes {
            public_key: Some(1312),
            private_key: Some(2528),
            signature: Some(2420),
            ciphertext: None,
            shared_secret: None,
        };
        
        assert!(key_sizes.validate(AlgoId::Dilithium2).is_ok());
        
        let invalid_key_sizes = KeySizes {
            public_key: Some(0), 
            private_key: Some(2528),
            signature: Some(2420),
            ciphertext: None,
            shared_secret: None,
        };
        
        assert!(invalid_key_sizes.validate(AlgoId::Dilithium2).is_err());
    }
}
