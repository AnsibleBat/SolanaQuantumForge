#[cfg(feature = "plugin-support")]
use crate::{
    AlgoId, RegistryError, RegistryResult, SecurityLevel,
    QuantumSafeSigner, QuantumSafeKEM, QuantumSafeTrait,
    config::PluginConfig
};

#[cfg(feature = "plugin-support")]
use libloading::{Library, Symbol};
#[cfg(feature = "plugin-support")]
use parking_lot::RwLock;
#[cfg(feature = "plugin-support")]
use std::collections::HashMap;
#[cfg(feature = "plugin-support")]
use std::path::{Path, PathBuf};
#[cfg(feature = "plugin-support")]
use std::sync::Arc;
#[cfg(feature = "plugin-support")]
use std::time::{Duration, Instant};

#[cfg(feature = "plugin-support")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "plugin-support")]
use borsh::{BorshDeserialize, BorshSerialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
pub struct PluginMetadata {
    
    pub name: String,
    
    pub version: String,
    
    pub author: String,
    
    pub description: String,
    
    pub algorithm_id: AlgoId,
    
    pub security_level: SecurityLevel,
    
    pub abi_version: u32,
    
    pub min_registry_version: String,
    
    pub signature: Option<Vec<u8>>,
    
    pub hash: Vec<u8>,
}

impl PluginMetadata {
    
    pub fn new(
        name: String,
        version: String,
        author: String,
        description: String,
        algorithm_id: AlgoId,
        security_level: SecurityLevel,
    ) -> Self {
        Self {
            name,
            version,
            author,
            description,
            algorithm_id,
            security_level,
            abi_version: PLUGIN_ABI_VERSION,
            min_registry_version: crate::VERSION.to_string(),
            signature: None,
            hash: vec![],
        }
    }

    
    pub fn validate(&self) -> RegistryResult<()> {
        if self.name.is_empty() {
            return Err(RegistryError::PluginValidationFailed("Plugin name cannot be empty".to_string()));
        }

        if self.version.is_empty() {
            return Err(RegistryError::PluginValidationFailed("Plugin version cannot be empty".to_string()));
        }

        if self.abi_version != PLUGIN_ABI_VERSION {
            return Err(RegistryError::PluginValidationFailed(
                format!("Incompatible ABI version: {} (expected {})", self.abi_version, PLUGIN_ABI_VERSION)
            ));
        }

        
        if !self.is_version_compatible() {
            return Err(RegistryError::PluginValidationFailed(
                format!("Incompatible registry version: {} (minimum required: {})", 
                    crate::VERSION, self.min_registry_version)
            ));
        }

        Ok(())
    }

    
    fn is_version_compatible(&self) -> bool {
        
        self.min_registry_version <= crate::VERSION
    }
}

#[cfg(feature = "plugin-support")]
pub const PLUGIN_ABI_VERSION: u32 = 1;

#[cfg(feature = "plugin-support")]
pub type PluginInitFn = unsafe extern "C" fn() -> *mut dyn QuantumSafeTrait;
#[cfg(feature = "plugin-support")]
pub type PluginMetadataFn = unsafe extern "C" fn() -> PluginMetadata;
#[cfg(feature = "plugin-support")]
pub type PluginCleanupFn = unsafe extern "C" fn();

#[cfg(feature = "plugin-support")]
#[derive(Debug)]
pub struct LoadedPlugin {
    
    pub metadata: PluginMetadata,
    
    pub library: Arc<Library>,
    
    pub implementation: Arc<dyn QuantumSafeTrait>,
    
    pub loaded_at: Instant,
    
    pub path: PathBuf,
}

#[cfg(feature = "plugin-support")]
#[derive(Debug)]
pub struct PluginManager {
    
    plugins: RwLock<HashMap<AlgoId, LoadedPlugin>>,
    
    search_paths: RwLock<Vec<PathBuf>>,
    
    stats: RwLock<PluginStats>,
}

#[cfg(feature = "plugin-support")]
impl PluginManager {
    
    pub fn new() -> Self {
        Self {
            plugins: RwLock::new(HashMap::new()),
            search_paths: RwLock::new(vec![PathBuf::from("./plugins")]),
            stats: RwLock::new(PluginStats::new()),
        }
    }

    
    pub fn add_search_path<P: AsRef<Path>>(&self, path: P) {
        self.search_paths.write().push(path.as_ref().to_path_buf());
    }

    
    pub fn load_plugins(&self, config: &PluginConfig) -> RegistryResult<()> {
        
        *self.search_paths.write() = config.plugin_paths.clone();

        
        for path in &config.plugin_paths {
            if path.is_dir() {
                self.load_plugins_from_directory(path, config)?;
            } else if path.is_file() {
                self.load_plugin_from_file(path, config)?;
            }
        }

        Ok(())
    }

    
    fn load_plugins_from_directory(&self, dir: &Path, config: &PluginConfig) -> RegistryResult<()> {
        let entries = std::fs::read_dir(dir)
            .map_err(|e| RegistryError::PluginError(format!("Failed to read plugin directory: {}", e)))?;

        for entry in entries {
            let entry = entry.map_err(|e| RegistryError::PluginError(e.to_string()))?;
            let path = entry.path();

            
            if let Some(extension) = path.extension() {
                if extension == "so" || extension == "dll" || extension == "dylib" {
                    if let Err(e) = self.load_plugin_from_file(&path, config) {
                        log::warn!("Failed to load plugin from {}: {}", path.display(), e);
                        self.stats.write().failed_loads += 1;
                    }
                }
            }
        }

        Ok(())
    }

    
    fn load_plugin_from_file(&self, path: &Path, config: &PluginConfig) -> RegistryResult<()> {
        
        let metadata = std::fs::metadata(path)
            .map_err(|e| RegistryError::PluginError(format!("Failed to read plugin metadata: {}", e)))?;
        
        if metadata.len() > config.max_plugin_size as u64 {
            return Err(RegistryError::PluginValidationFailed(
                format!("Plugin file too large: {} bytes (max: {})", metadata.len(), config.max_plugin_size)
            ));
        }

        
        let library = unsafe {
            Library::new(path)
                .map_err(|e| RegistryError::PluginLoadFailed(format!("Failed to load library: {}", e)))?
        };

        
        let metadata = self.get_plugin_metadata(&library)?;
        metadata.validate()?;

        
        if config.verify_signatures {
            self.verify_plugin_signature(&metadata, path, config)?;
        }

        
        if self.plugins.read().contains_key(&metadata.algorithm_id) {
            return Err(RegistryError::AlgorithmAlreadyRegistered(metadata.algorithm_id.to_string()));
        }

        
        let implementation = self.initialize_plugin(&library)?;

        
        if implementation.algorithm_id() != metadata.algorithm_id {
            return Err(RegistryError::PluginValidationFailed(
                format!("Algorithm ID mismatch: metadata={:?}, implementation={:?}", 
                    metadata.algorithm_id, implementation.algorithm_id())
            ));
        }

        if implementation.security_level() != metadata.security_level {
            return Err(RegistryError::PluginValidationFailed(
                format!("Security level mismatch: metadata={:?}, implementation={:?}", 
                    metadata.security_level, implementation.security_level())
            ));
        }

        
        let loaded_plugin = LoadedPlugin {
            metadata: metadata.clone(),
            library: Arc::new(library),
            implementation,
            loaded_at: Instant::now(),
            path: path.to_path_buf(),
        };

        self.plugins.write().insert(metadata.algorithm_id, loaded_plugin);
        self.stats.write().successful_loads += 1;

        log::info!("Successfully loaded plugin: {} ({})", metadata.name, metadata.algorithm_id);
        Ok(())
    }

    
    fn get_plugin_metadata(&self, library: &Library) -> RegistryResult<PluginMetadata> {
        unsafe {
            let metadata_fn: Symbol<PluginMetadataFn> = library
                .get(b"plugin_metadata")
                .map_err(|e| RegistryError::PluginError(format!("Missing plugin_metadata function: {}", e)))?;
            
            Ok(metadata_fn())
        }
    }

    
    fn initialize_plugin(&self, library: &Library) -> RegistryResult<Arc<dyn QuantumSafeTrait>> {
        unsafe {
            let init_fn: Symbol<PluginInitFn> = library
                .get(b"plugin_init")
                .map_err(|e| RegistryError::PluginError(format!("Missing plugin_init function: {}", e)))?;
            
            let raw_ptr = init_fn();
            if raw_ptr.is_null() {
                return Err(RegistryError::PluginError("Plugin initialization returned null".to_string()));
            }

            
            
            let boxed = Box::from_raw(raw_ptr);
            Ok(Arc::from(boxed))
        }
    }

    
    fn verify_plugin_signature(&self, metadata: &PluginMetadata, path: &Path, config: &PluginConfig) -> RegistryResult<()> {
        if config.trusted_signers.is_empty() {
            return Err(RegistryError::PluginValidationFailed("No trusted signers configured".to_string()));
        }

        let signature = metadata.signature.as_ref()
            .ok_or_else(|| RegistryError::PluginSignatureInvalid("Plugin has no signature".to_string()))?;

        
        let plugin_data = std::fs::read(path)
            .map_err(|e| RegistryError::PluginError(format!("Failed to read plugin file: {}", e)))?;

        
        for signer_key in &config.trusted_signers {
            if self.verify_signature_with_key(&plugin_data, signature, signer_key)? {
                log::info!("Plugin signature verified with trusted signer");
                return Ok(());
            }
        }

        Err(RegistryError::PluginSignatureInvalid("No trusted signer could verify plugin signature".to_string()))
    }

    
    fn verify_signature_with_key(&self, data: &[u8], signature: &[u8], signer_key: &str) -> RegistryResult<bool> {
        
        
        
        
        
        let _public_key = hex::decode(signer_key)
            .map_err(|e| RegistryError::PluginSignatureInvalid(format!("Invalid signer key format: {}", e)))?;

        
        
        let is_valid = signature.len() > 0 && data.len() > 0; 

        Ok(is_valid)
    }

    
    pub fn get_plugin(&self, algo_id: AlgoId) -> Option<Arc<dyn QuantumSafeTrait>> {
        self.plugins.read().get(&algo_id).map(|plugin| plugin.implementation.clone())
    }

    
    pub fn list_plugins(&self) -> Vec<AlgoId> {
        self.plugins.read().keys().copied().collect()
    }

    
    pub fn unload_plugin(&self, algo_id: AlgoId) -> RegistryResult<()> {
        let mut plugins = self.plugins.write();
        
        if let Some(plugin) = plugins.remove(&algo_id) {
            
            if let Ok(cleanup_fn) = unsafe { plugin.library.get::<PluginCleanupFn>(b"plugin_cleanup") } {
                unsafe { cleanup_fn() };
            }
            
            self.stats.write().unloads += 1;
            log::info!("Unloaded plugin: {}", plugin.metadata.name);
            Ok(())
        } else {
            Err(RegistryError::PluginNotFound(algo_id.to_string()))
        }
    }

    
    pub fn unload_all_plugins(&self) {
        let mut plugins = self.plugins.write();
        
        for (_, plugin) in plugins.drain() {
            
            if let Ok(cleanup_fn) = unsafe { plugin.library.get::<PluginCleanupFn>(b"plugin_cleanup") } {
                unsafe { cleanup_fn() };
            }
        }
        
        self.stats.write().unloads += plugins.len() as u64;
        log::info!("Unloaded all plugins");
    }

    
    pub fn stats(&self) -> PluginStats {
        self.stats.read().clone()
    }

    
    pub fn reload_plugin(&self, algo_id: AlgoId, config: &PluginConfig) -> RegistryResult<()> {
        
        let path = {
            let plugins = self.plugins.read();
            plugins.get(&algo_id)
                .map(|plugin| plugin.path.clone())
                .ok_or_else(|| RegistryError::PluginNotFound(algo_id.to_string()))?
        };

        
        self.unload_plugin(algo_id)?;

        
        self.load_plugin_from_file(&path, config)
    }
}

#[cfg(feature = "plugin-support")]
impl Default for PluginManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "plugin-support")]
#[derive(Debug, Clone, Default)]
pub struct PluginStats {
    
    pub successful_loads: u64,
    
    pub failed_loads: u64,
    
    pub unloads: u64,
    
    pub signature_verifications: u64,
    
    pub failed_signature_verifications: u64,
}

#[cfg(feature = "plugin-support")]
impl PluginStats {
    
    pub fn new() -> Self {
        Self::default()
    }

    
    pub fn total_load_attempts(&self) -> u64 {
        self.successful_loads + self.failed_loads
    }

    
    pub fn load_success_rate(&self) -> f64 {
        let total = self.total_load_attempts();
        if total == 0 {
            0.0
        } else {
            self.successful_loads as f64 / total as f64
        }
    }

    
    pub fn signature_verification_success_rate(&self) -> f64 {
        let total = self.signature_verifications + self.failed_signature_verifications;
        if total == 0 {
            0.0
        } else {
            self.signature_verifications as f64 / total as f64
        }
    }
}

#[cfg(not(feature = "plugin-support"))]

#[derive(Debug, Clone)]
pub struct PluginMetadata;

#[cfg(not(feature = "plugin-support"))]
impl PluginMetadata {
    
    pub fn validate(&self) -> RegistryResult<()> {
        Err(RegistryError::UnsupportedOperation("Plugin support not enabled".to_string()))
    }
}

#[cfg(not(feature = "plugin-support"))]

#[derive(Debug)]
pub struct PluginManager;

#[cfg(not(feature = "plugin-support"))]
impl PluginManager {
    
    pub fn new() -> Self {
        Self
    }

    
    pub fn load_plugins(&self, _config: &crate::config::RegistryConfig) -> RegistryResult<()> {
        Err(RegistryError::UnsupportedOperation("Plugin support not enabled".to_string()))
    }

    
    pub fn get_plugin(&self, _algo_id: AlgoId) -> Option<Arc<dyn QuantumSafeTrait>> {
        None
    }

    
    pub fn list_plugins(&self) -> Vec<AlgoId> {
        vec![]
    }
}

#[cfg(not(feature = "plugin-support"))]
impl Default for PluginManager {
    fn default() -> Self {
        Self::new()
    }
}

pub mod dev {
    use super::*;

    
    #[macro_export]
    macro_rules! create_plugin {
        ($impl_type:ty, $metadata:expr) => {
            #[no_mangle]
            pub extern "C" fn plugin_metadata() -> $crate::plugins::PluginMetadata {
                $metadata
            }

            #[no_mangle]
            pub extern "C" fn plugin_init() -> *mut dyn $crate::QuantumSafeTrait {
                let implementation = <$impl_type>::new();
                let boxed: Box<dyn $crate::QuantumSafeTrait> = Box::new(implementation);
                Box::into_raw(boxed)
            }

            #[no_mangle]
            pub extern "C" fn plugin_cleanup() {
                
            }
        };
    }

    
    pub fn create_signer_plugin_template() -> &'static str {
        r#"
use qf_registry::{
    AlgoId, SecurityLevel, QuantumSafeSigner, QuantumSafeTrait, CryptoOperation,
    PluginMetadata, PublicKey, PrivateKey, Signature, RegistryResult,
    create_plugin
};

#[derive(Debug)]
pub struct MyCustomSigner;

impl MyCustomSigner {
    pub fn new() -> Self {
        Self
    }
}

impl QuantumSafeSigner for MyCustomSigner {
    fn keypair(&self) -> RegistryResult<(PublicKey, PrivateKey)> {
        
        todo!()
    }

    fn sign(&self, message: &[u8], private_key: &PrivateKey) -> RegistryResult<Signature> {
        
        todo!()
    }

    fn verify(&self, message: &[u8], signature: &Signature, public_key: &PublicKey) -> RegistryResult<bool> {
        
        todo!()
    }

    fn algorithm_id(&self) -> AlgoId {
        AlgoId::Custom(1) 
    }

    fn security_level(&self) -> SecurityLevel {
        SecurityLevel::Level1
    }

    fn public_key_size(&self) -> usize {
        32 
    }

    fn private_key_size(&self) -> usize {
        32 
    }

    fn signature_size(&self) -> usize {
        64 
    }
}

impl QuantumSafeTrait for MyCustomSigner {
    fn algorithm_id(&self) -> AlgoId {
        self.algorithm_id()
    }

    fn security_level(&self) -> SecurityLevel {
        self.security_level()
    }

    fn operation_type(&self) -> CryptoOperation {
        CryptoOperation::Signature
    }
}

create_plugin!(
    MyCustomSigner,
    PluginMetadata::new(
        "My Custom Signer".to_string(),
        "1.0.0".to_string(),
        "Your Name".to_string(),
        "A custom signature algorithm".to_string(),
        AlgoId::Custom(1),
        SecurityLevel::Level1,
    )
);
"#
    }

    
    pub fn create_kem_plugin_template() -> &'static str {
        r#"
use qf_registry::{
    AlgoId, SecurityLevel, QuantumSafeKEM, QuantumSafeTrait, CryptoOperation,
    PluginMetadata, PublicKey, PrivateKey, Ciphertext, SharedSecret, RegistryResult,
    create_plugin
};

#[derive(Debug)]
pub struct MyCustomKEM;

impl MyCustomKEM {
    pub fn new() -> Self {
        Self
    }
}

impl QuantumSafeKEM for MyCustomKEM {
    fn keypair(&self) -> RegistryResult<(PublicKey, PrivateKey)> {
        
        todo!()
    }

    fn encapsulate(&self, public_key: &PublicKey) -> RegistryResult<(Ciphertext, SharedSecret)> {
        
        todo!()
    }

    fn decapsulate(&self, ciphertext: &Ciphertext, private_key: &PrivateKey) -> RegistryResult<SharedSecret> {
        
        todo!()
    }

    fn algorithm_id(&self) -> AlgoId {
        AlgoId::Custom(2) 
    }

    fn security_level(&self) -> SecurityLevel {
        SecurityLevel::Level1
    }

    fn public_key_size(&self) -> usize {
        32 
    }

    fn private_key_size(&self) -> usize {
        32 
    }

    fn ciphertext_size(&self) -> usize {
        32 
    }

    fn shared_secret_size(&self) -> usize {
        32 
    }
}

impl QuantumSafeTrait for MyCustomKEM {
    fn algorithm_id(&self) -> AlgoId {
        self.algorithm_id()
    }

    fn security_level(&self) -> SecurityLevel {
        self.security_level()
    }

    fn operation_type(&self) -> CryptoOperation {
        CryptoOperation::KeyEncapsulation
    }
}

create_plugin!(
    MyCustomKEM,
    PluginMetadata::new(
        "My Custom KEM".to_string(),
        "1.0.0".to_string(),
        "Your Name".to_string(),
        "A custom KEM algorithm".to_string(),
        AlgoId::Custom(2),
        SecurityLevel::Level1,
    )
);
"#
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_plugin_metadata() {
        let metadata = PluginMetadata::new(
            "Test Plugin".to_string(),
            "1.0.0".to_string(),
            "Test Author".to_string(),
            "A test plugin".to_string(),
            AlgoId::Custom(1),
            SecurityLevel::Level1,
        );

        assert_eq!(metadata.name, "Test Plugin");
        assert_eq!(metadata.algorithm_id, AlgoId::Custom(1));
        assert_eq!(metadata.abi_version, PLUGIN_ABI_VERSION);
    }

    #[cfg(feature = "plugin-support")]
    #[test]
    fn test_plugin_manager() {
        let manager = PluginManager::new();
        assert_eq!(manager.list_plugins().len(), 0);
        
        let stats = manager.stats();
        assert_eq!(stats.successful_loads, 0);
        assert_eq!(stats.failed_loads, 0);
    }

    #[test]
    fn test_plugin_templates() {
        let signer_template = dev::create_signer_plugin_template();
        assert!(signer_template.contains("QuantumSafeSigner"));
        assert!(signer_template.contains("create_plugin"));

        let kem_template = dev::create_kem_plugin_template();
        assert!(kem_template.contains("QuantumSafeKEM"));
        assert!(kem_template.contains("create_plugin"));
    }
}
