pub mod dilithium2 {
    pub const PUBLIC_KEY_SIZE: usize = 1312;
    pub const SECRET_KEY_SIZE: usize = 2528;
    pub const SIGNATURE_SIZE: usize = 2420;
    pub const SECURITY_LEVEL: u32 = 128;
    pub const PARAMETER_SET: &str = "Dilithium2";
    pub const NIST_CATEGORY: u8 = 2;
}

pub mod dilithium3 {
    pub const PUBLIC_KEY_SIZE: usize = 1952;
    pub const SECRET_KEY_SIZE: usize = 4000;
    pub const SIGNATURE_SIZE: usize = 3293;
    pub const SECURITY_LEVEL: u32 = 192;
    pub const PARAMETER_SET: &str = "Dilithium3";
    pub const NIST_CATEGORY: u8 = 3;
}

pub mod dilithium5 {
    pub const PUBLIC_KEY_SIZE: usize = 2592;
    pub const SECRET_KEY_SIZE: usize = 4864;
    pub const SIGNATURE_SIZE: usize = 4595;
    pub const SECURITY_LEVEL: u32 = 256;
    pub const PARAMETER_SET: &str = "Dilithium5";
    pub const NIST_CATEGORY: u8 = 5;
}

pub mod common {
    pub const MESSAGE_HASH_SIZE: usize = 32;
    pub const SEED_SIZE: usize = 32;
    pub const MAX_MESSAGE_SIZE: usize = 1024;
    pub const ALGORITHM_ID: &str = "CRYSTALS-Dilithium";
    pub const NIST_STATUS: &str = "FIPS 204";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParameterSet {
    Dilithium2,
    Dilithium3,
    Dilithium5,
}

impl ParameterSet {
    pub const fn public_key_size(&self) -> usize {
        match self {
            ParameterSet::Dilithium2 => dilithium2::PUBLIC_KEY_SIZE,
            ParameterSet::Dilithium3 => dilithium3::PUBLIC_KEY_SIZE,
            ParameterSet::Dilithium5 => dilithium5::PUBLIC_KEY_SIZE,
        }
    }
    
    pub const fn secret_key_size(&self) -> usize {
        match self {
            ParameterSet::Dilithium2 => dilithium2::SECRET_KEY_SIZE,
            ParameterSet::Dilithium3 => dilithium3::SECRET_KEY_SIZE,
            ParameterSet::Dilithium5 => dilithium5::SECRET_KEY_SIZE,
        }
    }
    
    pub const fn signature_size(&self) -> usize {
        match self {
            ParameterSet::Dilithium2 => dilithium2::SIGNATURE_SIZE,
            ParameterSet::Dilithium3 => dilithium3::SIGNATURE_SIZE,
            ParameterSet::Dilithium5 => dilithium5::SIGNATURE_SIZE,
        }
    }
    
    pub const fn security_level(&self) -> u32 {
        match self {
            ParameterSet::Dilithium2 => dilithium2::SECURITY_LEVEL,
            ParameterSet::Dilithium3 => dilithium3::SECURITY_LEVEL,
            ParameterSet::Dilithium5 => dilithium5::SECURITY_LEVEL,
        }
    }
    
    pub const fn name(&self) -> &'static str {
        match self {
            ParameterSet::Dilithium2 => dilithium2::PARAMETER_SET,
            ParameterSet::Dilithium3 => dilithium3::PARAMETER_SET,
            ParameterSet::Dilithium5 => dilithium5::PARAMETER_SET,
        }
    }
    
    pub const fn nist_category(&self) -> u8 {
        match self {
            ParameterSet::Dilithium2 => dilithium2::NIST_CATEGORY,
            ParameterSet::Dilithium3 => dilithium3::NIST_CATEGORY,
            ParameterSet::Dilithium5 => dilithium5::NIST_CATEGORY,
        }
    }
}

impl Default for ParameterSet {
    fn default() -> Self {
        ParameterSet::Dilithium3
    }
}

impl std::fmt::Display for ParameterSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.name())
    }
}

pub mod tradeoffs {
    use super::*;
    
    pub struct PerformanceProfile {
        pub keygen_cycles: u64,
        pub sign_cycles: u64,
        pub verify_cycles: u64,
        pub memory_usage_kb: u32,
    }
    
    pub const fn get_performance_profile(param_set: ParameterSet) -> PerformanceProfile {
        match param_set {
            ParameterSet::Dilithium2 => PerformanceProfile {
                keygen_cycles: 150_000,
                sign_cycles: 300_000,
                verify_cycles: 100_000,
                memory_usage_kb: 8,
            },
            ParameterSet::Dilithium3 => PerformanceProfile {
                keygen_cycles: 250_000,
                sign_cycles: 500_000,
                verify_cycles: 150_000,
                memory_usage_kb: 12,
            },
            ParameterSet::Dilithium5 => PerformanceProfile {
                keygen_cycles: 400_000,
                sign_cycles: 800_000,
                verify_cycles: 250_000,
                memory_usage_kb: 18,
            },
        }
    }
    
    pub fn recommended_for_use_case(use_case: &str) -> ParameterSet {
        match use_case {
            "high_throughput" | "gaming" | "defi" => ParameterSet::Dilithium2,
            "general" | "wallet" | "nft" => ParameterSet::Dilithium3,
            "high_security" | "enterprise" | "government" => ParameterSet::Dilithium5,
            _ => ParameterSet::default(),
        }
    }
}