#![cfg_attr(not(feature = "std"), no_std)]

pub mod dilithium2 {
    pub const PUBLIC_KEY_SIZE: usize = 1312;
    pub const SIGNATURE_SIZE: usize = 2420;
    pub const SECURITY_LEVEL: u32 = 128;
    pub const PARAMETER_SET: &str = "Dilithium2";
    pub const NIST_CATEGORY: u8 = 2;
}

pub mod dilithium3 {
    pub const PUBLIC_KEY_SIZE: usize = 1952;
    pub const SIGNATURE_SIZE: usize = 3293;
    pub const SECURITY_LEVEL: u32 = 192;
    pub const PARAMETER_SET: &str = "Dilithium3";
    pub const NIST_CATEGORY: u8 = 3;
}

pub mod dilithium5 {
    pub const PUBLIC_KEY_SIZE: usize = 2592;
    pub const SIGNATURE_SIZE: usize = 4595;
    pub const SECURITY_LEVEL: u32 = 256;
    pub const PARAMETER_SET: &str = "Dilithium5";
    pub const NIST_CATEGORY: u8 = 5;
}

pub mod common {
    pub const MESSAGE_HASH_SIZE: usize = 32;
    pub const ALGORITHM_ID: &str = "CRYSTALS-Dilithium";
    pub const NIST_STATUS: &str = "FIPS 204";
    pub const MAX_STACK_FRAME: usize = 4096;
    pub const MAX_HEAP_USAGE: usize = 8192;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ParameterSet {
    Dilithium2 = 0,
    Dilithium3 = 1,
    Dilithium5 = 2,
}

impl ParameterSet {
    pub const fn public_key_size(&self) -> usize {
        match self {
            ParameterSet::Dilithium2 => dilithium2::PUBLIC_KEY_SIZE,
            ParameterSet::Dilithium3 => dilithium3::PUBLIC_KEY_SIZE,
            ParameterSet::Dilithium5 => dilithium5::PUBLIC_KEY_SIZE,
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
    
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(ParameterSet::Dilithium2),
            1 => Some(ParameterSet::Dilithium3),
            2 => Some(ParameterSet::Dilithium5),
            _ => None,
        }
    }
    
    pub const fn to_u8(&self) -> u8 {
        *self as u8
    }
}

impl Default for ParameterSet {
    fn default() -> Self {
        ParameterSet::Dilithium3
    }
}

pub mod compute_units {
    use super::ParameterSet;
    
    pub const fn verification_cost(param_set: ParameterSet) -> u64 {
        match param_set {
            ParameterSet::Dilithium2 => 50_000,
            ParameterSet::Dilithium3 => 75_000,
            ParameterSet::Dilithium5 => 120_000,
        }
    }
    
    pub const fn hash_verification_cost(param_set: ParameterSet) -> u64 {
        match param_set {
            ParameterSet::Dilithium2 => 45_000,
            ParameterSet::Dilithium3 => 70_000,
            ParameterSet::Dilithium5 => 115_000,
        }
    }
    
    pub const BASE_VALIDATION_COST: u64 = 1_000;
    pub const HASH_COST_PER_BYTE: u64 = 10;
}

pub mod memory {
    use super::ParameterSet;
    
    pub const fn stack_usage(param_set: ParameterSet) -> usize {
        match param_set {
            ParameterSet::Dilithium2 => 2048,
            ParameterSet::Dilithium3 => 3072,
            ParameterSet::Dilithium5 => 4096,
        }
    }
    
    pub const fn heap_usage(param_set: ParameterSet) -> usize {
        match param_set {
            ParameterSet::Dilithium2 => 4096,
            ParameterSet::Dilithium3 => 6144,
            ParameterSet::Dilithium5 => 8192,
        }
    }
    
    pub const fn fits_bpf_constraints(param_set: ParameterSet) -> bool {
        stack_usage(param_set) <= common::MAX_STACK_FRAME &&
        heap_usage(param_set) <= common::MAX_HEAP_USAGE
    }
}

#[cfg(feature = "borsh")]
mod borsh_impl {
    use super::ParameterSet;
    use borsh::{BorshDeserialize, BorshSerialize};
    
    impl BorshSerialize for ParameterSet {
        fn serialize<W: borsh::io::Write>(&self, writer: &mut W) -> borsh::io::Result<()> {
            self.to_u8().serialize(writer)
        }
    }
    
    impl BorshDeserialize for ParameterSet {
        fn deserialize_reader<R: borsh::io::Read>(reader: &mut R) -> borsh::io::Result<Self> {
            let value = u8::deserialize_reader(reader)?;
            Self::from_u8(value).ok_or_else(|| {
                borsh::io::Error::new(
                    borsh::io::ErrorKind::InvalidData,
                    "Invalid ParameterSet value"
                )
            })
        }
    }
}