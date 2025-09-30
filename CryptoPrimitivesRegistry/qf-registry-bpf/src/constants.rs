
use borsh::{BorshDeserialize, BorshSerialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[repr(u8)]
pub enum AlgoId {
    
    Ed25519 = 0,
    
    X25519 = 1,
    
    Dilithium2 = 2,
    
    Dilithium3 = 3,
    
    Dilithium5 = 4,
    
    Kyber512 = 5,
    
    Kyber768 = 6,
    
    Kyber1024 = 7,
    
    Falcon512 = 8,
    
    Falcon1024 = 9,
    
    NTRU = 10,
    
    Custom = 255,
}

impl AlgoId {
    
    pub const fn name(self) -> &'static str {
        match self {
            AlgoId::Ed25519 => "Ed25519",
            AlgoId::X25519 => "X25519",
            AlgoId::Dilithium2 => "Dilithium2",
            AlgoId::Dilithium3 => "Dilithium3",
            AlgoId::Dilithium5 => "Dilithium5",
            AlgoId::Kyber512 => "Kyber512",
            AlgoId::Kyber768 => "Kyber768",
            AlgoId::Kyber1024 => "Kyber1024",
            AlgoId::Falcon512 => "Falcon512",
            AlgoId::Falcon1024 => "Falcon1024",
            AlgoId::NTRU => "NTRU",
            AlgoId::Custom => "Custom",
        }
    }

    
    pub const fn is_post_quantum(self) -> bool {
        match self {
            AlgoId::Ed25519 | AlgoId::X25519 => false,
            _ => true,
        }
    }

    
    pub const fn is_signature(self) -> bool {
        match self {
            AlgoId::Ed25519 | AlgoId::Dilithium2 | AlgoId::Dilithium3 | 
            AlgoId::Dilithium5 | AlgoId::Falcon512 | AlgoId::Falcon1024 => true,
            _ => false,
        }
    }

    
    pub const fn is_kem(self) -> bool {
        match self {
            AlgoId::X25519 | AlgoId::Kyber512 | AlgoId::Kyber768 | 
            AlgoId::Kyber1024 | AlgoId::NTRU => true,
            _ => false,
        }
    }

    
    pub const fn security_level(self) -> SecurityLevel {
        match self {
            AlgoId::Ed25519 | AlgoId::X25519 | AlgoId::Kyber512 | AlgoId::Falcon512 => SecurityLevel::Level1,
            AlgoId::Dilithium2 => SecurityLevel::Level2,
            AlgoId::Dilithium3 | AlgoId::Kyber768 => SecurityLevel::Level3,
            AlgoId::Dilithium5 | AlgoId::Kyber1024 | AlgoId::Falcon1024 => SecurityLevel::Level5,
            AlgoId::NTRU => SecurityLevel::Level1,
            AlgoId::Custom => SecurityLevel::Level1,
        }
    }

    
    pub const fn public_key_size(self) -> u16 {
        match self {
            AlgoId::Ed25519 | AlgoId::X25519 => 32,
            AlgoId::Dilithium2 => 1312,
            AlgoId::Dilithium3 => 1952,
            AlgoId::Dilithium5 => 2592,
            AlgoId::Kyber512 => 800,
            AlgoId::Kyber768 => 1184,
            AlgoId::Kyber1024 => 1568,
            AlgoId::Falcon512 => 897,
            AlgoId::Falcon1024 => 1793,
            AlgoId::NTRU => 1230,
            AlgoId::Custom => 0,
        }
    }

    
    pub const fn private_key_size(self) -> u16 {
        match self {
            AlgoId::Ed25519 | AlgoId::X25519 => 32,
            AlgoId::Dilithium2 => 2528,
            AlgoId::Dilithium3 => 4000,
            AlgoId::Dilithium5 => 4864,
            AlgoId::Kyber512 => 1632,
            AlgoId::Kyber768 => 2400,
            AlgoId::Kyber1024 => 3168,
            AlgoId::Falcon512 => 1281,
            AlgoId::Falcon1024 => 2305,
            AlgoId::NTRU => 1450,
            AlgoId::Custom => 0,
        }
    }

    
    pub const fn signature_size(self) -> u16 {
        match self {
            AlgoId::Ed25519 => 64,
            AlgoId::Dilithium2 => 2420,
            AlgoId::Dilithium3 => 3293,
            AlgoId::Dilithium5 => 4595,
            AlgoId::Falcon512 => 690,
            AlgoId::Falcon1024 => 1330,
            _ => 0, 
        }
    }

    
    pub const fn ciphertext_size(self) -> u16 {
        match self {
            AlgoId::X25519 => 32,
            AlgoId::Kyber512 => 768,
            AlgoId::Kyber768 => 1088,
            AlgoId::Kyber1024 => 1568,
            AlgoId::NTRU => 1022,
            _ => 0, 
        }
    }

    
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(AlgoId::Ed25519),
            1 => Some(AlgoId::X25519),
            2 => Some(AlgoId::Dilithium2),
            3 => Some(AlgoId::Dilithium3),
            4 => Some(AlgoId::Dilithium5),
            5 => Some(AlgoId::Kyber512),
            6 => Some(AlgoId::Kyber768),
            7 => Some(AlgoId::Kyber1024),
            8 => Some(AlgoId::Falcon512),
            9 => Some(AlgoId::Falcon1024),
            10 => Some(AlgoId::NTRU),
            255 => Some(AlgoId::Custom),
            _ => None,
        }
    }

    
    pub const fn to_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, BorshSerialize, BorshDeserialize)]
#[repr(u8)]
pub enum SecurityLevel {
    
    Level1 = 1,
    
    Level2 = 2,
    
    Level3 = 3,
    
    Level4 = 4,
    
    Level5 = 5,
}

impl SecurityLevel {
    
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(SecurityLevel::Level1),
            2 => Some(SecurityLevel::Level2),
            3 => Some(SecurityLevel::Level3),
            4 => Some(SecurityLevel::Level4),
            5 => Some(SecurityLevel::Level5),
            _ => None,
        }
    }

    
    pub const fn meets_minimum(self, minimum: SecurityLevel) -> bool {
        self.to_u8() >= minimum.to_u8()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[repr(u8)]
pub enum RegistryOperation {
    
    Initialize = 0,
    
    UpdateConfig = 1,
    
    AddAlgorithm = 2,
    
    RemoveAlgorithm = 3,
    
    ValidateAlgorithm = 4,
    
    QueryAlgorithm = 5,
}

impl RegistryOperation {
    
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(RegistryOperation::Initialize),
            1 => Some(RegistryOperation::UpdateConfig),
            2 => Some(RegistryOperation::AddAlgorithm),
            3 => Some(RegistryOperation::RemoveAlgorithm),
            4 => Some(RegistryOperation::ValidateAlgorithm),
            5 => Some(RegistryOperation::QueryAlgorithm),
            _ => None,
        }
    }

    
    pub const fn to_u8(self) -> u8 {
        self as u8
    }
}

pub mod limits {
    
    pub const MAX_ALGORITHMS: usize = 64;
    
    
    pub const MAX_ALGO_NAME_LEN: usize = 32;
    
    
    pub const MAX_AUTHORITY_CHANGES: usize = 1;
    
    
    pub const MIN_RENT_EXEMPT_BALANCE: u64 = 1_000_000; 
    
    
    pub const MAX_INSTRUCTION_DATA_SIZE: usize = 1024;
    
    
    pub const MAX_STACK_USAGE: usize = 4096; 
    
    
    pub const TARGET_CU_INITIALIZE: u64 = 800;
    pub const TARGET_CU_UPDATE: u64 = 600;
    pub const TARGET_CU_VALIDATE: u64 = 400;
    pub const TARGET_CU_QUERY: u64 = 200;
}

pub mod seeds {
    
    pub const REGISTRY_CONFIG: &[u8] = b"registry_config";
    
    
    pub const ALGORITHM_INFO: &[u8] = b"algorithm_info";
    
    
    pub const REGISTRY_AUTHORITY: &[u8] = b"registry_authority";
}

pub mod error_codes {
    
    pub const INVALID_ALGORITHM_ID: u32 = 0x1001;
    
    
    pub const SECURITY_LEVEL_TOO_LOW: u32 = 0x1002;
    
    
    pub const ALGORITHM_NOT_ENABLED: u32 = 0x1003;
    
    
    pub const REGISTRY_NOT_INITIALIZED: u32 = 0x1004;
    
    
    pub const UNAUTHORIZED: u32 = 0x1005;
    
    
    pub const INVALID_INSTRUCTION_DATA: u32 = 0x1006;
    
    
    pub const ACCOUNT_VALIDATION_FAILED: u32 = 0x1007;
    
    
    pub const REGISTRY_FULL: u32 = 0x1008;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_algo_id_properties() {
        assert_eq!(AlgoId::Ed25519.name(), "Ed25519");
        assert!(!AlgoId::Ed25519.is_post_quantum());
        assert!(AlgoId::Ed25519.is_signature());
        assert!(!AlgoId::Ed25519.is_kem());
        assert_eq!(AlgoId::Ed25519.security_level(), SecurityLevel::Level1);
        assert_eq!(AlgoId::Ed25519.public_key_size(), 32);
        assert_eq!(AlgoId::Ed25519.signature_size(), 64);

        assert!(AlgoId::Dilithium2.is_post_quantum());
        assert!(AlgoId::Dilithium2.is_signature());
        assert_eq!(AlgoId::Dilithium2.security_level(), SecurityLevel::Level2);

        assert!(AlgoId::Kyber512.is_kem());
        assert!(!AlgoId::Kyber512.is_signature());
        assert_eq!(AlgoId::Kyber512.ciphertext_size(), 768);
    }

    #[test]
    fn test_algo_id_conversion() {
        assert_eq!(AlgoId::from_u8(0), Some(AlgoId::Ed25519));
        assert_eq!(AlgoId::from_u8(2), Some(AlgoId::Dilithium2));
        assert_eq!(AlgoId::from_u8(255), Some(AlgoId::Custom));
        assert_eq!(AlgoId::from_u8(100), None);

        assert_eq!(AlgoId::Ed25519.to_u8(), 0);
        assert_eq!(AlgoId::Dilithium2.to_u8(), 2);
    }

    #[test]
    fn test_security_level() {
        assert_eq!(SecurityLevel::Level1.to_u8(), 1);
        assert_eq!(SecurityLevel::from_u8(3), Some(SecurityLevel::Level3));
        assert_eq!(SecurityLevel::from_u8(6), None);

        assert!(SecurityLevel::Level3.meets_minimum(SecurityLevel::Level1));
        assert!(!SecurityLevel::Level1.meets_minimum(SecurityLevel::Level3));
    }

    #[test]
    fn test_registry_operation() {
        assert_eq!(RegistryOperation::from_u8(0), Some(RegistryOperation::Initialize));
        assert_eq!(RegistryOperation::ValidateAlgorithm.to_u8(), 4);
        assert_eq!(RegistryOperation::from_u8(10), None);
    }

    #[test]
    fn test_constants() {
        assert!(limits::MAX_ALGORITHMS > 0);
        assert!(limits::MAX_STACK_USAGE > 0);
        assert!(limits::TARGET_CU_INITIALIZE < 1000);
        assert!(!seeds::REGISTRY_CONFIG.is_empty());
    }
}
