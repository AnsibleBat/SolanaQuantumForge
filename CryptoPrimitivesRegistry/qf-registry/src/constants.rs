use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum AlgoId {
    
    
    Dilithium2,
    
    Dilithium3,
    
    Dilithium5,
    
    Falcon512,
    
    Falcon1024,
    
    
    
    Kyber512,
    
    Kyber768,
    
    Kyber1024,
    
    NTRU,
    
    
    
    Ed25519,
    
    X25519,
    
    
    
    Custom(u32),
}

impl AlgoId {
    
    pub fn name(&self) -> &'static str {
        match self {
            AlgoId::Dilithium2 => "Dilithium2",
            AlgoId::Dilithium3 => "Dilithium3", 
            AlgoId::Dilithium5 => "Dilithium5",
            AlgoId::Falcon512 => "Falcon512",
            AlgoId::Falcon1024 => "Falcon1024",
            AlgoId::Kyber512 => "Kyber512",
            AlgoId::Kyber768 => "Kyber768",
            AlgoId::Kyber1024 => "Kyber1024",
            AlgoId::NTRU => "NTRU",
            AlgoId::Ed25519 => "Ed25519",
            AlgoId::X25519 => "X25519",
            AlgoId::Custom(_) => "Custom",
        }
    }

    
    pub fn is_signature(&self) -> bool {
        matches!(self, 
            AlgoId::Dilithium2 | AlgoId::Dilithium3 | AlgoId::Dilithium5 |
            AlgoId::Falcon512 | AlgoId::Falcon1024 | AlgoId::Ed25519
        )
    }

    
    pub fn is_kem(&self) -> bool {
        matches!(self,
            AlgoId::Kyber512 | AlgoId::Kyber768 | AlgoId::Kyber1024 |
            AlgoId::NTRU | AlgoId::X25519
        )
    }

    
    pub fn is_post_quantum(&self) -> bool {
        !matches!(self, AlgoId::Ed25519 | AlgoId::X25519)
    }

    
    pub fn signature_algorithms() -> Vec<AlgoId> {
        vec![
            AlgoId::Dilithium2,
            AlgoId::Dilithium3,
            AlgoId::Dilithium5,
            AlgoId::Falcon512,
            AlgoId::Falcon1024,
            AlgoId::Ed25519,
        ]
    }

    
    pub fn kem_algorithms() -> Vec<AlgoId> {
        vec![
            AlgoId::Kyber512,
            AlgoId::Kyber768,
            AlgoId::Kyber1024,
            AlgoId::NTRU,
            AlgoId::X25519,
        ]
    }
}

impl std::fmt::Display for AlgoId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.name())
    }
}

impl std::str::FromStr for AlgoId {
    type Err = crate::errors::RegistryError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "Dilithium2" => Ok(AlgoId::Dilithium2),
            "Dilithium3" => Ok(AlgoId::Dilithium3),
            "Dilithium5" => Ok(AlgoId::Dilithium5),
            "Falcon512" => Ok(AlgoId::Falcon512),
            "Falcon1024" => Ok(AlgoId::Falcon1024),
            "Kyber512" => Ok(AlgoId::Kyber512),
            "Kyber768" => Ok(AlgoId::Kyber768),
            "Kyber1024" => Ok(AlgoId::Kyber1024),
            "NTRU" => Ok(AlgoId::NTRU),
            "Ed25519" => Ok(AlgoId::Ed25519),
            "X25519" => Ok(AlgoId::X25519),
            _ => Err(crate::errors::RegistryError::InvalidAlgorithmId(s.to_string())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum SecurityLevel {
    
    Level1 = 1,
    
    Level2 = 2,
    
    Level3 = 3,
    
    Level4 = 4,
    
    Level5 = 5,
}

impl SecurityLevel {
    
    pub fn as_u8(&self) -> u8 {
        *self as u8
    }

    
    pub fn from_u8(level: u8) -> Option<Self> {
        match level {
            1 => Some(SecurityLevel::Level1),
            2 => Some(SecurityLevel::Level2),
            3 => Some(SecurityLevel::Level3),
            4 => Some(SecurityLevel::Level4),
            5 => Some(SecurityLevel::Level5),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct AlgorithmMetadata {
    
    pub algo_id: AlgoId,
    
    pub security_level: SecurityLevel,
    
    pub public_key_size: usize,
    
    pub private_key_size: usize,
    
    pub signature_size: Option<usize>,
    
    pub ciphertext_size: Option<usize>,
    
    pub shared_secret_size: Option<usize>,
    
    pub is_nist_standard: bool,
    
    pub description: String,
}

impl AlgorithmMetadata {
    
    pub fn for_algorithm(algo_id: AlgoId) -> Self {
        match algo_id {
            AlgoId::Dilithium2 => AlgorithmMetadata {
                algo_id,
                security_level: SecurityLevel::Level2,
                public_key_size: 1312,
                private_key_size: 2528,
                signature_size: Some(2420),
                ciphertext_size: None,
                shared_secret_size: None,
                is_nist_standard: true,
                description: "CRYSTALS-Dilithium security level 2 (NIST FIPS 204)".to_string(),
            },
            AlgoId::Dilithium3 => AlgorithmMetadata {
                algo_id,
                security_level: SecurityLevel::Level3,
                public_key_size: 1952,
                private_key_size: 4000,
                signature_size: Some(3293),
                ciphertext_size: None,
                shared_secret_size: None,
                is_nist_standard: true,
                description: "CRYSTALS-Dilithium security level 3 (NIST FIPS 204)".to_string(),
            },
            AlgoId::Dilithium5 => AlgorithmMetadata {
                algo_id,
                security_level: SecurityLevel::Level5,
                public_key_size: 2592,
                private_key_size: 4864,
                signature_size: Some(4595),
                ciphertext_size: None,
                shared_secret_size: None,
                is_nist_standard: true,
                description: "CRYSTALS-Dilithium security level 5 (NIST FIPS 204)".to_string(),
            },
            AlgoId::Falcon512 => AlgorithmMetadata {
                algo_id,
                security_level: SecurityLevel::Level1,
                public_key_size: 897,
                private_key_size: 1281,
                signature_size: Some(690),
                ciphertext_size: None,
                shared_secret_size: None,
                is_nist_standard: false,
                description: "Falcon-512 (NIST alternate candidate)".to_string(),
            },
            AlgoId::Falcon1024 => AlgorithmMetadata {
                algo_id,
                security_level: SecurityLevel::Level5,
                public_key_size: 1793,
                private_key_size: 2305,
                signature_size: Some(1330),
                ciphertext_size: None,
                shared_secret_size: None,
                is_nist_standard: false,
                description: "Falcon-1024 (NIST alternate candidate)".to_string(),
            },
            AlgoId::Kyber512 => AlgorithmMetadata {
                algo_id,
                security_level: SecurityLevel::Level1,
                public_key_size: 800,
                private_key_size: 1632,
                signature_size: None,
                ciphertext_size: Some(768),
                shared_secret_size: Some(32),
                is_nist_standard: true,
                description: "CRYSTALS-Kyber-512 (NIST FIPS 203)".to_string(),
            },
            AlgoId::Kyber768 => AlgorithmMetadata {
                algo_id,
                security_level: SecurityLevel::Level3,
                public_key_size: 1184,
                private_key_size: 2400,
                signature_size: None,
                ciphertext_size: Some(1088),
                shared_secret_size: Some(32),
                is_nist_standard: true,
                description: "CRYSTALS-Kyber-768 (NIST FIPS 203)".to_string(),
            },
            AlgoId::Kyber1024 => AlgorithmMetadata {
                algo_id,
                security_level: SecurityLevel::Level5,
                public_key_size: 1568,
                private_key_size: 3168,
                signature_size: None,
                ciphertext_size: Some(1568),
                shared_secret_size: Some(32),
                is_nist_standard: true,
                description: "CRYSTALS-Kyber-1024 (NIST FIPS 203)".to_string(),
            },
            AlgoId::NTRU => AlgorithmMetadata {
                algo_id,
                security_level: SecurityLevel::Level1,
                public_key_size: 1230,
                private_key_size: 1450,
                signature_size: None,
                ciphertext_size: Some(1022),
                shared_secret_size: Some(32),
                is_nist_standard: false,
                description: "NTRU (NIST alternate candidate)".to_string(),
            },
            AlgoId::Ed25519 => AlgorithmMetadata {
                algo_id,
                security_level: SecurityLevel::Level1,
                public_key_size: 32,
                private_key_size: 32,
                signature_size: Some(64),
                ciphertext_size: None,
                shared_secret_size: None,
                is_nist_standard: false,
                description: "Ed25519 signature scheme".to_string(),
            },
            AlgoId::X25519 => AlgorithmMetadata {
                algo_id,
                security_level: SecurityLevel::Level1,
                public_key_size: 32,
                private_key_size: 32,
                signature_size: None,
                ciphertext_size: None,
                shared_secret_size: Some(32),
                is_nist_standard: false,
                description: "X25519 key exchange (ECDH)".to_string(),
            },
            AlgoId::Custom(_) => AlgorithmMetadata {
                algo_id,
                security_level: SecurityLevel::Level1,
                public_key_size: 0,
                private_key_size: 0,
                signature_size: None,
                ciphertext_size: None,
                shared_secret_size: None,
                is_nist_standard: false,
                description: "Custom algorithm (plugin-based)".to_string(),
            },
        }
    }

    
    pub fn validate(&self) -> Result<(), crate::errors::RegistryError> {
        if self.public_key_size == 0 && !matches!(self.algo_id, AlgoId::Custom(_)) {
            return Err(crate::errors::RegistryError::InvalidMetadata(
                "Public key size cannot be zero".to_string()
            ));
        }

        if self.private_key_size == 0 && !matches!(self.algo_id, AlgoId::Custom(_)) {
            return Err(crate::errors::RegistryError::InvalidMetadata(
                "Private key size cannot be zero".to_string()
            ));
        }

        if self.algo_id.is_signature() && self.signature_size.is_none() {
            return Err(crate::errors::RegistryError::InvalidMetadata(
                "Signature algorithms must have signature size".to_string()
            ));
        }

        if self.algo_id.is_kem() && (self.ciphertext_size.is_none() || self.shared_secret_size.is_none()) {
            return Err(crate::errors::RegistryError::InvalidMetadata(
                "KEM algorithms must have ciphertext and shared secret sizes".to_string()
            ));
        }

        Ok(())
    }
}

pub mod limits {
    
    pub const MAX_ALGORITHMS: usize = 256;
    
    
    pub const MAX_PLUGIN_SIZE: usize = 10 * 1024 * 1024;
    
    
    pub const MAX_ALGO_NAME_LEN: usize = 64;
    
    
    pub const MAX_DESCRIPTION_LEN: usize = 512;
    
    
    pub const MAX_CONCURRENT_PLUGIN_LOADS: usize = 8;
    
    
    pub const CACHE_TTL_SECONDS: u64 = 3600;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_algo_id_properties() {
        assert!(AlgoId::Dilithium2.is_signature());
        assert!(!AlgoId::Dilithium2.is_kem());
        assert!(AlgoId::Dilithium2.is_post_quantum());

        assert!(AlgoId::Kyber512.is_kem());
        assert!(!AlgoId::Kyber512.is_signature());
        assert!(AlgoId::Kyber512.is_post_quantum());

        assert!(AlgoId::Ed25519.is_signature());
        assert!(!AlgoId::Ed25519.is_post_quantum());

        assert!(AlgoId::X25519.is_kem());
        assert!(!AlgoId::X25519.is_post_quantum());
    }

    #[test]
    fn test_algo_id_parsing() {
        assert_eq!("Dilithium2".parse::<AlgoId>().unwrap(), AlgoId::Dilithium2);
        assert_eq!("Kyber512".parse::<AlgoId>().unwrap(), AlgoId::Kyber512);
        assert!("InvalidAlgo".parse::<AlgoId>().is_err());
    }

    #[test]
    fn test_security_levels() {
        assert_eq!(SecurityLevel::Level1.as_u8(), 1);
        assert_eq!(SecurityLevel::from_u8(3), Some(SecurityLevel::Level3));
        assert_eq!(SecurityLevel::from_u8(6), None);
    }

    #[test]
    fn test_algorithm_metadata() {
        let metadata = AlgorithmMetadata::for_algorithm(AlgoId::Dilithium2);
        assert_eq!(metadata.algo_id, AlgoId::Dilithium2);
        assert_eq!(metadata.security_level, SecurityLevel::Level2);
        assert!(metadata.signature_size.is_some());
        assert!(metadata.ciphertext_size.is_none());
        assert!(metadata.validate().is_ok());

        let kem_metadata = AlgorithmMetadata::for_algorithm(AlgoId::Kyber512);
        assert!(kem_metadata.ciphertext_size.is_some());
        assert!(kem_metadata.shared_secret_size.is_some());
        assert!(kem_metadata.signature_size.is_none());
        assert!(kem_metadata.validate().is_ok());
    }

    #[test]
    fn test_algorithm_lists() {
        let sig_algos = AlgoId::signature_algorithms();
        assert!(sig_algos.contains(&AlgoId::Dilithium2));
        assert!(sig_algos.contains(&AlgoId::Ed25519));
        assert!(!sig_algos.contains(&AlgoId::Kyber512));

        let kem_algos = AlgoId::kem_algorithms();
        assert!(kem_algos.contains(&AlgoId::Kyber512));
        assert!(kem_algos.contains(&AlgoId::X25519));
        assert!(!kem_algos.contains(&AlgoId::Dilithium2));
    }
}
