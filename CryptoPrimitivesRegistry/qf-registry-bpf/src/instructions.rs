use crate::{AlgoId, SecurityLevel, RegistryError, RegistryResult};
use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::pubkey::Pubkey;

#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub enum RegistryInstruction {
    Initialize(InitializeRegistry),
    UpdateConfig(UpdateRegistry),
    AddAlgorithm(AddAlgorithm),
    RemoveAlgorithm(RemoveAlgorithm),
    ValidateAlgorithm(ValidateAlgorithm),
    QueryAlgorithm(QueryAlgorithm),
    UpdateUsageStats(UpdateUsageStats),
    EmergencyPause(EmergencyPause),
}

impl RegistryInstruction {
    
    pub fn discriminator(&self) -> u8 {
        match self {
            RegistryInstruction::Initialize(_) => 0,
            RegistryInstruction::UpdateConfig(_) => 1,
            RegistryInstruction::AddAlgorithm(_) => 2,
            RegistryInstruction::RemoveAlgorithm(_) => 3,
            RegistryInstruction::ValidateAlgorithm(_) => 4,
            RegistryInstruction::QueryAlgorithm(_) => 5,
            RegistryInstruction::UpdateUsageStats(_) => 6,
            RegistryInstruction::EmergencyPause(_) => 7,
        }
    }

    
    pub fn try_from_slice(data: &[u8]) -> RegistryResult<Self> {
        if data.is_empty() {
            return Err(RegistryError::InvalidInstructionData);
        }

        let discriminator = data[0];
        let instruction_data = &data[1..];

        match discriminator {
            0 => Ok(RegistryInstruction::Initialize(
                InitializeRegistry::try_from_slice(instruction_data)
                    .map_err(|_| RegistryError::InvalidInstructionData)?,
            )),
            1 => Ok(RegistryInstruction::UpdateConfig(
                UpdateRegistry::try_from_slice(instruction_data)
                    .map_err(|_| RegistryError::InvalidInstructionData)?,
            )),
            2 => Ok(RegistryInstruction::AddAlgorithm(
                AddAlgorithm::try_from_slice(instruction_data)
                    .map_err(|_| RegistryError::InvalidInstructionData)?,
            )),
            3 => Ok(RegistryInstruction::RemoveAlgorithm(
                RemoveAlgorithm::try_from_slice(instruction_data)
                    .map_err(|_| RegistryError::InvalidInstructionData)?,
            )),
            4 => Ok(RegistryInstruction::ValidateAlgorithm(
                ValidateAlgorithm::try_from_slice(instruction_data)
                    .map_err(|_| RegistryError::InvalidInstructionData)?,
            )),
            5 => Ok(RegistryInstruction::QueryAlgorithm(
                QueryAlgorithm::try_from_slice(instruction_data)
                    .map_err(|_| RegistryError::InvalidInstructionData)?,
            )),
            6 => Ok(RegistryInstruction::UpdateUsageStats(
                UpdateUsageStats::try_from_slice(instruction_data)
                    .map_err(|_| RegistryError::InvalidInstructionData)?,
            )),
            7 => Ok(RegistryInstruction::EmergencyPause(
                EmergencyPause::try_from_slice(instruction_data)
                    .map_err(|_| RegistryError::InvalidInstructionData)?,
            )),
            _ => Err(RegistryError::InvalidInstructionData),
        }
    }

    
    pub fn try_to_vec(&self) -> RegistryResult<Vec<u8>> {
        let mut data = vec![self.discriminator()];
        
        match self {
            RegistryInstruction::Initialize(ix) => {
                data.extend_from_slice(&borsh::to_vec(ix).map_err(|_| RegistryError::SerializationError)?);
            }
            RegistryInstruction::UpdateConfig(ix) => {
                data.extend_from_slice(&borsh::to_vec(ix).map_err(|_| RegistryError::SerializationError)?);
            }
            RegistryInstruction::AddAlgorithm(ix) => {
                data.extend_from_slice(&borsh::to_vec(ix).map_err(|_| RegistryError::SerializationError)?);
            }
            RegistryInstruction::RemoveAlgorithm(ix) => {
                data.extend_from_slice(&borsh::to_vec(ix).map_err(|_| RegistryError::SerializationError)?);
            }
            RegistryInstruction::ValidateAlgorithm(ix) => {
                data.extend_from_slice(&borsh::to_vec(ix).map_err(|_| RegistryError::SerializationError)?);
            }
            RegistryInstruction::QueryAlgorithm(ix) => {
                data.extend_from_slice(&borsh::to_vec(ix).map_err(|_| RegistryError::SerializationError)?);
            }
            RegistryInstruction::UpdateUsageStats(ix) => {
                data.extend_from_slice(&borsh::to_vec(ix).map_err(|_| RegistryError::SerializationError)?);
            }
            RegistryInstruction::EmergencyPause(ix) => {
                data.extend_from_slice(&borsh::to_vec(ix).map_err(|_| RegistryError::SerializationError)?);
            }
        }
        
        Ok(data)
    }
}


#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct InitializeRegistry {
    
    pub min_security_level: SecurityLevel,
    
    pub max_algorithms: u8,
    
    pub flags: u32,
}

impl InitializeRegistry {
    
    pub fn new(min_security_level: SecurityLevel, max_algorithms: u8, flags: u32) -> Self {
        Self {
            min_security_level,
            max_algorithms,
            flags,
        }
    }

    
    pub fn validate(&self) -> RegistryResult<()> {
        if self.max_algorithms == 0 || self.max_algorithms > crate::constants::limits::MAX_ALGORITHMS as u8 {
            return Err(RegistryError::Custom(0x3001)); 
        }
        Ok(())
    }
}


#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct UpdateRegistry {
    
    pub new_authority: Option<Pubkey>,
    
    pub new_min_security_level: Option<SecurityLevel>,
    
    pub new_max_algorithms: Option<u8>,
    
    pub flag_updates: Option<FlagUpdate>,
}

impl UpdateRegistry {
    
    pub fn new() -> Self {
        Self {
            new_authority: None,
            new_min_security_level: None,
            new_max_algorithms: None,
            flag_updates: None,
        }
    }

    
    pub fn with_authority(mut self, authority: Pubkey) -> Self {
        self.new_authority = Some(authority);
        self
    }

    
    pub fn with_min_security_level(mut self, level: SecurityLevel) -> Self {
        self.new_min_security_level = Some(level);
        self
    }

    
    pub fn with_max_algorithms(mut self, max: u8) -> Self {
        self.new_max_algorithms = Some(max);
        self
    }

    
    pub fn with_flag_updates(mut self, updates: FlagUpdate) -> Self {
        self.flag_updates = Some(updates);
        self
    }

    
    pub fn has_updates(&self) -> bool {
        self.new_authority.is_some() ||
        self.new_min_security_level.is_some() ||
        self.new_max_algorithms.is_some() ||
        self.flag_updates.is_some()
    }
}

impl Default for UpdateRegistry {
    fn default() -> Self {
        Self::new()
    }
}


#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct FlagUpdate {
    
    pub set_flags: u32,
    
    pub clear_flags: u32,
}

impl FlagUpdate {
    
    pub fn new(set_flags: u32, clear_flags: u32) -> Self {
        Self { set_flags, clear_flags }
    }

    
    pub fn apply(&self, current_flags: u32) -> u32 {
        (current_flags | self.set_flags) & !self.clear_flags
    }
}


#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct AddAlgorithm {
    
    pub algorithm_id: AlgoId,
    
    pub custom_key_sizes: Option<CustomKeySizes>,
    
    pub config: AlgorithmConfig,
}

impl AddAlgorithm {
    
    pub fn new(algorithm_id: AlgoId) -> Self {
        Self {
            algorithm_id,
            custom_key_sizes: None,
            config: AlgorithmConfig::default(),
        }
    }

    
    pub fn with_custom_key_sizes(mut self, sizes: CustomKeySizes) -> Self {
        self.custom_key_sizes = Some(sizes);
        self
    }

    
    pub fn with_config(mut self, config: AlgorithmConfig) -> Self {
        self.config = config;
        self
    }

    
    pub fn validate(&self) -> RegistryResult<()> {
        
        if let Some(sizes) = &self.custom_key_sizes {
            sizes.validate(self.algorithm_id)?;
        }
        
        self.config.validate()?;
        Ok(())
    }
}


#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct RemoveAlgorithm {
    
    pub algorithm_id: AlgoId,
    
    pub force: bool,
}

impl RemoveAlgorithm {
    
    pub fn new(algorithm_id: AlgoId, force: bool) -> Self {
        Self { algorithm_id, force }
    }
}


#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct ValidateAlgorithm {
    
    pub algorithm_id: AlgoId,
    
    pub required_security_level: SecurityLevel,
    
    pub operation_type: OperationType,
    
    pub key_size: Option<u16>,
    
    pub signature_size: Option<u16>,
}

impl ValidateAlgorithm {
    
    pub fn new(
        algorithm_id: AlgoId,
        required_security_level: SecurityLevel,
        operation_type: OperationType,
    ) -> Self {
        Self {
            algorithm_id,
            required_security_level,
            operation_type,
            key_size: None,
            signature_size: None,
        }
    }

    
    pub fn with_key_size(mut self, size: u16) -> Self {
        self.key_size = Some(size);
        self
    }

    
    pub fn with_signature_size(mut self, size: u16) -> Self {
        self.signature_size = Some(size);
        self
    }

    
    pub fn validate(&self) -> RegistryResult<()> {
        match self.operation_type {
            OperationType::KeyGeneration | OperationType::KeyValidation => {
                if self.key_size.is_none() {
                    return Err(RegistryError::InvalidInstructionData);
                }
            }
            OperationType::Signing | OperationType::Verification => {
                if !self.algorithm_id.is_signature() {
                    return Err(RegistryError::AlgorithmTypeMismatch);
                }
                if self.signature_size.is_none() {
                    return Err(RegistryError::InvalidInstructionData);
                }
            }
            OperationType::Encapsulation | OperationType::Decapsulation => {
                if !self.algorithm_id.is_kem() {
                    return Err(RegistryError::AlgorithmTypeMismatch);
                }
            }
            OperationType::General => {
                
            }
        }
        Ok(())
    }
}


#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct QueryAlgorithm {
    
    pub algorithm_id: AlgoId,
    
    pub query_type: QueryType,
}

impl QueryAlgorithm {
    
    pub fn new(algorithm_id: AlgoId, query_type: QueryType) -> Self {
        Self { algorithm_id, query_type }
    }
}


#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct UpdateUsageStats {
    
    pub algorithm_id: AlgoId,
    
    pub compute_units_used: u32,
    
    pub operation_type: OperationType,
}

impl UpdateUsageStats {
    
    pub fn new(algorithm_id: AlgoId, compute_units_used: u32, operation_type: OperationType) -> Self {
        Self {
            algorithm_id,
            compute_units_used,
            operation_type,
        }
    }
}


#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct EmergencyPause {
    
    pub pause: bool,
    
    pub reason: PauseReason,
}

impl EmergencyPause {
    
    pub fn new(pause: bool, reason: PauseReason) -> Self {
        Self { pause, reason }
    }
}


#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct CustomKeySizes {
    
    pub public_key_size: u16,
    
    pub private_key_size: u16,
    
    pub signature_size: u16,
    
    pub ciphertext_size: u16,
    
    pub shared_secret_size: u16,
}

impl CustomKeySizes {
    
    pub fn validate(&self, algorithm_id: AlgoId) -> RegistryResult<()> {
        
        
        if self.public_key_size != algorithm_id.public_key_size() {
            return Err(RegistryError::InvalidKeySize(
                algorithm_id.public_key_size(),
                self.public_key_size,
            ));
        }

        if self.private_key_size != algorithm_id.private_key_size() {
            return Err(RegistryError::InvalidKeySize(
                algorithm_id.private_key_size(),
                self.private_key_size,
            ));
        }

        if algorithm_id.is_signature() && self.signature_size != algorithm_id.signature_size() {
            return Err(RegistryError::InvalidSignatureSize(
                algorithm_id.signature_size(),
                self.signature_size,
            ));
        }

        Ok(())
    }
}


#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct AlgorithmConfig {
    
    pub priority: u8,
    
    pub enable_stats: bool,
    
    pub custom_flags: u32,
    
    pub reserved: [u8; 8],
}

impl AlgorithmConfig {
    
    pub fn new() -> Self {
        Self {
            priority: 100, 
            enable_stats: true,
            custom_flags: 0,
            reserved: [0; 8],
        }
    }

    
    pub fn validate(&self) -> RegistryResult<()> {
        
        Ok(())
    }
}

impl Default for AlgorithmConfig {
    fn default() -> Self {
        Self::new()
    }
}


#[derive(Debug, Clone, Copy, PartialEq, BorshSerialize, BorshDeserialize)]
#[repr(u8)]
pub enum OperationType {
    
    General = 0,
    
    KeyGeneration = 1,
    
    KeyValidation = 2,
    
    Signing = 3,
    
    Verification = 4,
    
    Encapsulation = 5,
    
    Decapsulation = 6,
}

impl OperationType {
    
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(OperationType::General),
            1 => Some(OperationType::KeyGeneration),
            2 => Some(OperationType::KeyValidation),
            3 => Some(OperationType::Signing),
            4 => Some(OperationType::Verification),
            5 => Some(OperationType::Encapsulation),
            6 => Some(OperationType::Decapsulation),
            _ => None,
        }
    }

    
    pub fn to_u8(self) -> u8 {
        self as u8
    }
}


#[derive(Debug, Clone, Copy, PartialEq, BorshSerialize, BorshDeserialize)]
#[repr(u8)]
pub enum QueryType {
    
    BasicInfo = 0,
    
    DetailedInfo = 1,
    
    UsageStats = 2,
    
    PerformanceMetrics = 3,
}

impl QueryType {
    
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(QueryType::BasicInfo),
            1 => Some(QueryType::DetailedInfo),
            2 => Some(QueryType::UsageStats),
            3 => Some(QueryType::PerformanceMetrics),
            _ => None,
        }
    }

    
    pub fn to_u8(self) -> u8 {
        self as u8
    }
}


#[derive(Debug, Clone, Copy, PartialEq, BorshSerialize, BorshDeserialize)]
#[repr(u8)]
pub enum PauseReason {
    
    SecurityVulnerability = 0,
    
    Maintenance = 1,
    
    Performance = 2,
    
    Compliance = 3,
    
    Other = 255,
}

impl PauseReason {
    
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(PauseReason::SecurityVulnerability),
            1 => Some(PauseReason::Maintenance),
            2 => Some(PauseReason::Performance),
            3 => Some(PauseReason::Compliance),
            255 => Some(PauseReason::Other),
            _ => None,
        }
    }

    
    pub fn to_u8(self) -> u8 {
        self as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_instruction_serialization() {
        let init_ix = RegistryInstruction::Initialize(InitializeRegistry::new(
            SecurityLevel::Level1,
            32,
            0,
        ));

        let serialized = init_ix.try_to_vec().unwrap();
        let deserialized = RegistryInstruction::try_from_slice(&serialized).unwrap();

        assert_eq!(init_ix, deserialized);
    }

    #[test]
    fn test_initialize_instruction() {
        let init = InitializeRegistry::new(SecurityLevel::Level2, 64, 0);
        assert_eq!(init.min_security_level, SecurityLevel::Level2);
        assert_eq!(init.max_algorithms, 64);
        assert!(init.validate().is_ok());

        let invalid_init = InitializeRegistry::new(SecurityLevel::Level1, 0, 0);
        assert!(invalid_init.validate().is_err());
    }

    #[test]
    fn test_update_registry_builder() {
        let update = UpdateRegistry::new()
            .with_authority(Pubkey::new_unique())
            .with_min_security_level(SecurityLevel::Level3)
            .with_flag_updates(FlagUpdate::new(1, 2));

        assert!(update.new_authority.is_some());
        assert_eq!(update.new_min_security_level, Some(SecurityLevel::Level3));
        assert!(update.flag_updates.is_some());
        assert!(update.has_updates());
    }

    #[test]
    fn test_flag_update() {
        let update = FlagUpdate::new(0b1010, 0b0100);
        let current_flags = 0b1100;
        let new_flags = update.apply(current_flags);
        
        
        
        assert_eq!(new_flags, 0b1010);
    }

    #[test]
    fn test_validate_algorithm_instruction() {
        let validate = ValidateAlgorithm::new(
            AlgoId::Dilithium2,
            SecurityLevel::Level2,
            OperationType::Signing,
        ).with_signature_size(2420);

        assert!(validate.validate().is_ok());

        
        let invalid_validate = ValidateAlgorithm::new(
            AlgoId::Dilithium2,
            SecurityLevel::Level2,
            OperationType::Encapsulation,
        );

        assert!(invalid_validate.validate().is_err());
    }

    #[test]
    fn test_add_algorithm_instruction() {
        let add = AddAlgorithm::new(AlgoId::Kyber512)
            .with_config(AlgorithmConfig::new());

        assert_eq!(add.algorithm_id, AlgoId::Kyber512);
        assert!(add.validate().is_ok());
    }

    #[test]
    fn test_operation_type_conversion() {
        assert_eq!(OperationType::from_u8(3), Some(OperationType::Signing));
        assert_eq!(OperationType::Signing.to_u8(), 3);
        assert_eq!(OperationType::from_u8(10), None);
    }

    #[test]
    fn test_query_type_conversion() {
        assert_eq!(QueryType::from_u8(2), Some(QueryType::UsageStats));
        assert_eq!(QueryType::UsageStats.to_u8(), 2);
        assert_eq!(QueryType::from_u8(10), None);
    }

    #[test]
    fn test_pause_reason_conversion() {
        assert_eq!(PauseReason::from_u8(0), Some(PauseReason::SecurityVulnerability));
        assert_eq!(PauseReason::SecurityVulnerability.to_u8(), 0);
        assert_eq!(PauseReason::from_u8(100), None);
    }
}
