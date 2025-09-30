use crate::{AlgoId, SecurityLevel, RegistryError, RegistryResult};
use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::{
    account_info::AccountInfo,
    clock::Clock,
    pubkey::Pubkey,
    sysvar::Sysvar,
};


#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct RegistryConfig {
    
    pub discriminator: [u8; 8],
    
    pub version: u8,
    
    pub authority: Pubkey,
    
    pub min_security_level: SecurityLevel,
    
    pub max_algorithms: u8,
    
    pub algorithm_count: u8,
    
    pub enabled_algorithms: u64,
    
    pub created_at: i64,
    
    pub updated_at: i64,
    
    pub flags: RegistryFlags,
    
    pub reserved: [u8; 32],
}

impl RegistryConfig {
    
    pub const DISCRIMINATOR: [u8; 8] = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
    
    
    pub const SIZE: usize = 8 + 1 + 32 + 1 + 1 + 1 + 8 + 8 + 8 + 4 + 32; 

    
    pub fn new(authority: Pubkey, min_security_level: SecurityLevel) -> Self {
        let now = Clock::get().unwrap().unix_timestamp;
        
        Self {
            discriminator: Self::DISCRIMINATOR,
            version: crate::PROGRAM_VERSION,
            authority,
            min_security_level,
            max_algorithms: crate::constants::limits::MAX_ALGORITHMS as u8,
            algorithm_count: 0,
            enabled_algorithms: 0,
            created_at: now,
            updated_at: now,
            flags: RegistryFlags::default(),
            reserved: [0; 32],
        }
    }

    
    pub fn is_algorithm_enabled(&self, algo_id: AlgoId) -> bool {
        let bit_position = algo_id.to_u8() as u64;
        if bit_position >= 64 {
            return false; 
        }
        (self.enabled_algorithms & (1 << bit_position)) != 0
    }

    
    pub fn enable_algorithm(&mut self, algo_id: AlgoId) -> RegistryResult<()> {
        let bit_position = algo_id.to_u8() as u64;
        if bit_position >= 64 {
            return Err(RegistryError::InvalidAlgorithmId(algo_id.to_u8()));
        }

        if !self.is_algorithm_enabled(algo_id) {
            if self.algorithm_count >= self.max_algorithms {
                return Err(RegistryError::RegistryFull(self.max_algorithms));
            }
            
            self.enabled_algorithms |= 1 << bit_position;
            self.algorithm_count += 1;
            self.updated_at = Clock::get().unwrap().unix_timestamp;
        }
        
        Ok(())
    }

    
    pub fn disable_algorithm(&mut self, algo_id: AlgoId) -> RegistryResult<()> {
        let bit_position = algo_id.to_u8() as u64;
        if bit_position >= 64 {
            return Err(RegistryError::InvalidAlgorithmId(algo_id.to_u8()));
        }

        if self.is_algorithm_enabled(algo_id) {
            self.enabled_algorithms &= !(1 << bit_position);
            self.algorithm_count = self.algorithm_count.saturating_sub(1);
            self.updated_at = Clock::get().unwrap().unix_timestamp;
        }
        
        Ok(())
    }

    
    pub fn get_enabled_algorithms(&self) -> heapless::Vec<AlgoId, 64> {
        let mut algorithms = heapless::Vec::new();
        
        for i in 0..64 {
            if (self.enabled_algorithms & (1 << i)) != 0 {
                if let Some(algo_id) = AlgoId::from_u8(i as u8) {
                    let _ = algorithms.push(algo_id); 
                }
            }
        }
        
        algorithms
    }

    
    pub fn validate(&self) -> RegistryResult<()> {
        if self.discriminator != Self::DISCRIMINATOR {
            return Err(RegistryError::DeserializationError);
        }

        if self.version != crate::PROGRAM_VERSION {
            return Err(RegistryError::Custom(0x2001)); 
        }

        if self.algorithm_count > self.max_algorithms {
            return Err(RegistryError::RegistryFull(self.max_algorithms));
        }

        
        let actual_count = self.enabled_algorithms.count_ones() as u8;
        if actual_count != self.algorithm_count {
            return Err(RegistryError::Custom(0x2002)); 
        }

        Ok(())
    }

    
    pub fn update_authority(&mut self, new_authority: Pubkey) {
        self.authority = new_authority;
        self.updated_at = Clock::get().unwrap().unix_timestamp;
    }

    
    pub fn update_min_security_level(&mut self, level: SecurityLevel) {
        self.min_security_level = level;
        self.updated_at = Clock::get().unwrap().unix_timestamp;
    }
}


#[derive(Debug, Clone, Copy, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct RegistryFlags {
    
    pub value: u32,
}

impl RegistryFlags {
    
    pub const STRICT_VALIDATION: u32 = 1 << 0;
    
    
    pub const AUDIT_LOGGING: u32 = 1 << 1;
    
    
    pub const EMERGENCY_PAUSE: u32 = 1 << 2;
    
    
    pub const DEVELOPMENT_MODE: u32 = 1 << 3;

    
    pub const fn new(value: u32) -> Self {
        Self { value }
    }

    
    pub const fn has_flag(&self, flag: u32) -> bool {
        (self.value & flag) != 0
    }

    
    pub fn set_flag(&mut self, flag: u32) {
        self.value |= flag;
    }

    
    pub fn clear_flag(&mut self, flag: u32) {
        self.value &= !flag;
    }

    
    pub fn toggle_flag(&mut self, flag: u32) {
        self.value ^= flag;
    }
}

impl Default for RegistryFlags {
    fn default() -> Self {
        Self::new(Self::STRICT_VALIDATION | Self::AUDIT_LOGGING)
    }
}


#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct AlgorithmInfo {
    
    pub discriminator: [u8; 8],
    
    pub algorithm_id: AlgoId,
    
    pub security_level: SecurityLevel,
    
    pub public_key_size: u16,
    
    pub private_key_size: u16,
    
    pub signature_size: u16,
    
    pub ciphertext_size: u16,
    
    pub shared_secret_size: u16,
    
    pub flags: AlgorithmFlags,
    
    pub usage_stats: UsageStats,
    
    pub reserved: [u8; 16],
}

impl AlgorithmInfo {
    
    pub const DISCRIMINATOR: [u8; 8] = [0xAB, 0xCD, 0xEF, 0x12, 0x34, 0x56, 0x78, 0x9A];
    
    
    pub const SIZE: usize = 8 + 1 + 1 + 2 + 2 + 2 + 2 + 2 + 4 + 16 + 16; 

    
    pub fn new(algorithm_id: AlgoId) -> Self {
        Self {
            discriminator: Self::DISCRIMINATOR,
            algorithm_id,
            security_level: algorithm_id.security_level(),
            public_key_size: algorithm_id.public_key_size(),
            private_key_size: algorithm_id.private_key_size(),
            signature_size: algorithm_id.signature_size(),
            ciphertext_size: algorithm_id.ciphertext_size(),
            shared_secret_size: if algorithm_id.is_kem() { 32 } else { 0 }, 
            flags: AlgorithmFlags::from_algorithm(algorithm_id),
            usage_stats: UsageStats::new(),
            reserved: [0; 16],
        }
    }

    
    pub fn validate(&self) -> RegistryResult<()> {
        if self.discriminator != Self::DISCRIMINATOR {
            return Err(RegistryError::DeserializationError);
        }

        
        if self.public_key_size != self.algorithm_id.public_key_size() {
            return Err(RegistryError::InvalidKeySize(
                self.algorithm_id.public_key_size(),
                self.public_key_size,
            ));
        }

        if self.private_key_size != self.algorithm_id.private_key_size() {
            return Err(RegistryError::InvalidKeySize(
                self.algorithm_id.private_key_size(),
                self.private_key_size,
            ));
        }

        if self.algorithm_id.is_signature() && self.signature_size != self.algorithm_id.signature_size() {
            return Err(RegistryError::InvalidSignatureSize(
                self.algorithm_id.signature_size(),
                self.signature_size,
            ));
        }

        Ok(())
    }

    
    pub fn update_usage(&mut self) {
        self.usage_stats.increment_usage();
    }

    
    pub fn is_post_quantum(&self) -> bool {
        self.flags.has_flag(AlgorithmFlags::POST_QUANTUM)
    }

    
    pub fn is_nist_standard(&self) -> bool {
        self.flags.has_flag(AlgorithmFlags::NIST_STANDARD)
    }
}


#[derive(Debug, Clone, Copy, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct AlgorithmFlags {
    
    pub value: u32,
}

impl AlgorithmFlags {
    
    pub const POST_QUANTUM: u32 = 1 << 0;
    
    
    pub const NIST_STANDARD: u32 = 1 << 1;
    
    
    pub const SIGNATURE: u32 = 1 << 2;
    
    
    pub const KEM: u32 = 1 << 3;
    
    
    pub const CONSTANT_TIME: u32 = 1 << 4;
    
    
    pub const SIDE_CHANNEL_RESISTANT: u32 = 1 << 5;

    
    pub fn from_algorithm(algo_id: AlgoId) -> Self {
        let mut flags = 0;
        
        if algo_id.is_post_quantum() {
            flags |= Self::POST_QUANTUM;
        }
        
        if algo_id.is_signature() {
            flags |= Self::SIGNATURE;
        }
        
        if algo_id.is_kem() {
            flags |= Self::KEM;
        }
        
        
        flags |= Self::CONSTANT_TIME | Self::SIDE_CHANNEL_RESISTANT;
        
        
        match algo_id {
            AlgoId::Dilithium2 | AlgoId::Dilithium3 | AlgoId::Dilithium5 |
            AlgoId::Kyber512 | AlgoId::Kyber768 | AlgoId::Kyber1024 => {
                flags |= Self::NIST_STANDARD;
            }
            _ => {}
        }
        
        Self { value: flags }
    }

    
    pub const fn has_flag(&self, flag: u32) -> bool {
        (self.value & flag) != 0
    }
}


#[derive(Debug, Clone, Copy, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct UsageStats {
    
    pub usage_count: u32,
    
    pub last_used: i64,
    
    pub avg_compute_units: u32,
    
    pub reserved: u32,
}

impl UsageStats {
    
    pub fn new() -> Self {
        Self {
            usage_count: 0,
            last_used: 0,
            avg_compute_units: 0,
            reserved: 0,
        }
    }

    
    pub fn increment_usage(&mut self) {
        self.usage_count = self.usage_count.saturating_add(1);
        self.last_used = Clock::get().unwrap().unix_timestamp;
    }

    
    pub fn update_compute_units(&mut self, cu_used: u32) {
        if self.usage_count == 0 {
            self.avg_compute_units = cu_used;
        } else {
            
            self.avg_compute_units = (self.avg_compute_units + cu_used) / 2;
        }
    }
}

impl Default for UsageStats {
    fn default() -> Self {
        Self::new()
    }
}


pub struct RegistryState;

impl RegistryState {
    
    pub fn load_config(account: &AccountInfo) -> RegistryResult<RegistryConfig> {
        let data = account.try_borrow_data().map_err(|_| RegistryError::AccountValidationFailed(0))?;
        let config = RegistryConfig::try_from_slice(&data)
            .map_err(|_| RegistryError::DeserializationError)?;
        config.validate()?;
        Ok(config)
    }

    
    pub fn save_config(account: &AccountInfo, config: &RegistryConfig) -> RegistryResult<()> {
        config.validate()?;
        let mut data = account.try_borrow_mut_data().map_err(|_| RegistryError::AccountValidationFailed(1))?;
        let serialized = borsh::to_vec(config).map_err(|_| RegistryError::SerializationError)?;
        
        if serialized.len() > data.len() {
            return Err(RegistryError::AccountValidationFailed(2));
        }
        
        data[..serialized.len()].copy_from_slice(&serialized);
        Ok(())
    }

    
    pub fn load_algorithm_info(account: &AccountInfo) -> RegistryResult<AlgorithmInfo> {
        let data = account.try_borrow_data().map_err(|_| RegistryError::AccountValidationFailed(3))?;
        let info = AlgorithmInfo::try_from_slice(&data)
            .map_err(|_| RegistryError::DeserializationError)?;
        info.validate()?;
        Ok(info)
    }

    
    pub fn save_algorithm_info(account: &AccountInfo, info: &AlgorithmInfo) -> RegistryResult<()> {
        info.validate()?;
        let mut data = account.try_borrow_mut_data().map_err(|_| RegistryError::AccountValidationFailed(4))?;
        let serialized = borsh::to_vec(info).map_err(|_| RegistryError::SerializationError)?;
        
        if serialized.len() > data.len() {
            return Err(RegistryError::AccountValidationFailed(5));
        }
        
        data[..serialized.len()].copy_from_slice(&serialized);
        Ok(())
    }

    
    pub fn initialize_config(
        account: &AccountInfo,
        authority: Pubkey,
        min_security_level: SecurityLevel,
    ) -> RegistryResult<()> {
        
        if !account.data_is_empty() {
            let data = account.try_borrow_data().map_err(|_| RegistryError::AccountValidationFailed(6))?;
            if data.len() >= 8 {
                let discriminator: [u8; 8] = data[0..8].try_into().unwrap();
                if discriminator == RegistryConfig::DISCRIMINATOR {
                    return Err(RegistryError::RegistryAlreadyInitialized);
                }
            }
        }

        let config = RegistryConfig::new(authority, min_security_level);
        Self::save_config(account, &config)
    }

    
    pub fn initialize_algorithm_info(
        account: &AccountInfo,
        algorithm_id: AlgoId,
    ) -> RegistryResult<()> {
        let info = AlgorithmInfo::new(algorithm_id);
        Self::save_algorithm_info(account, &info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registry_config() {
        let authority = Pubkey::new_unique();
        let mut config = RegistryConfig::new(authority, SecurityLevel::Level1);
        
        assert_eq!(config.authority, authority);
        assert_eq!(config.min_security_level, SecurityLevel::Level1);
        assert_eq!(config.algorithm_count, 0);
        assert!(config.validate().is_ok());

        
        assert!(config.enable_algorithm(AlgoId::Ed25519).is_ok());
        assert_eq!(config.algorithm_count, 1);
        assert!(config.is_algorithm_enabled(AlgoId::Ed25519));

        assert!(config.enable_algorithm(AlgoId::Dilithium2).is_ok());
        assert_eq!(config.algorithm_count, 2);
        assert!(config.is_algorithm_enabled(AlgoId::Dilithium2));

        
        assert!(config.disable_algorithm(AlgoId::Ed25519).is_ok());
        assert_eq!(config.algorithm_count, 1);
        assert!(!config.is_algorithm_enabled(AlgoId::Ed25519));
    }

    #[test]
    fn test_registry_flags() {
        let mut flags = RegistryFlags::default();
        
        assert!(flags.has_flag(RegistryFlags::STRICT_VALIDATION));
        assert!(flags.has_flag(RegistryFlags::AUDIT_LOGGING));
        assert!(!flags.has_flag(RegistryFlags::EMERGENCY_PAUSE));

        flags.set_flag(RegistryFlags::EMERGENCY_PAUSE);
        assert!(flags.has_flag(RegistryFlags::EMERGENCY_PAUSE));

        flags.clear_flag(RegistryFlags::STRICT_VALIDATION);
        assert!(!flags.has_flag(RegistryFlags::STRICT_VALIDATION));
    }

    #[test]
    fn test_algorithm_info() {
        let info = AlgorithmInfo::new(AlgoId::Dilithium2);
        
        assert_eq!(info.algorithm_id, AlgoId::Dilithium2);
        assert_eq!(info.security_level, SecurityLevel::Level2);
        assert_eq!(info.public_key_size, 1312);
        assert_eq!(info.signature_size, 2420);
        assert!(info.is_post_quantum());
        assert!(info.validate().is_ok());
    }

    #[test]
    fn test_algorithm_flags() {
        let flags = AlgorithmFlags::from_algorithm(AlgoId::Dilithium2);
        
        assert!(flags.has_flag(AlgorithmFlags::POST_QUANTUM));
        assert!(flags.has_flag(AlgorithmFlags::SIGNATURE));
        assert!(flags.has_flag(AlgorithmFlags::NIST_STANDARD));
        assert!(flags.has_flag(AlgorithmFlags::CONSTANT_TIME));
        assert!(!flags.has_flag(AlgorithmFlags::KEM));

        let kem_flags = AlgorithmFlags::from_algorithm(AlgoId::Kyber512);
        assert!(kem_flags.has_flag(AlgorithmFlags::KEM));
        assert!(!kem_flags.has_flag(AlgorithmFlags::SIGNATURE));
    }

    #[test]
    fn test_usage_stats() {
        let mut stats = UsageStats::new();
        
        assert_eq!(stats.usage_count, 0);
        assert_eq!(stats.avg_compute_units, 0);

        stats.increment_usage();
        assert_eq!(stats.usage_count, 1);
        assert!(stats.last_used > 0);

        stats.update_compute_units(1000);
        assert_eq!(stats.avg_compute_units, 1000);

        stats.update_compute_units(800);
        assert_eq!(stats.avg_compute_units, 900); 
    }

    #[test]
    fn test_enabled_algorithms_list() {
        let authority = Pubkey::new_unique();
        let mut config = RegistryConfig::new(authority, SecurityLevel::Level1);
        
        config.enable_algorithm(AlgoId::Ed25519).unwrap();
        config.enable_algorithm(AlgoId::Dilithium2).unwrap();
        config.enable_algorithm(AlgoId::Kyber512).unwrap();
        
        let enabled = config.get_enabled_algorithms();
        assert_eq!(enabled.len(), 3);
        assert!(enabled.contains(&AlgoId::Ed25519));
        assert!(enabled.contains(&AlgoId::Dilithium2));
        assert!(enabled.contains(&AlgoId::Kyber512));
    }
}
