//! Transaction and instruction builders for quantum-safe operations

use crate::{
    constants::*,
    errors::{TransactionError, TransactionResult},
    types::*,
    utils,
};
use qf_hybrid::{CryptoMode, HybridConfig, HybridKeyPair, HybridSignature};
use solana_sdk::{
    hash::Hash,
    instruction::{AccountMeta, Instruction},
    message::Message,
    pubkey::Pubkey,
    signature::{Keypair, Signature, Signer},
    system_instruction,
    transaction::Transaction,
};
use std::collections::HashMap;
use zeroize::Zeroize;

/// Builder for quantum-safe transactions
#[derive(Debug, Clone)]
pub struct TransactionBuilder {
    /// Hybrid cryptography configuration
    config: HybridConfig,
    /// Instructions to include in the transaction
    instructions: Vec<Instruction>,
    /// Signers for the transaction
    signers: Vec<Box<dyn Signer>>,
    /// Transaction configuration
    transaction_config: TransactionConfig,
    /// Recent blockhash
    recent_blockhash: Option<Hash>,
    /// Fee payer
    fee_payer: Option<Pubkey>,
    /// Custom metadata
    metadata: HashMap<String, String>,
}

/// Builder for quantum-safe instructions
#[derive(Debug, Clone)]
pub struct InstructionBuilder {
    /// Target program ID
    program_id: Pubkey,
    /// Accounts involved in the instruction
    accounts: Vec<AccountMeta>,
    /// Instruction data
    data: Vec<u8>,
    /// Quantum signatures for the instruction
    quantum_signatures: Vec<QuantumSignature>,
}

impl TransactionBuilder {
    /// Create a new transaction builder
    pub fn new(config: &HybridConfig) -> Self {
        Self {
            config: config.clone(),
            instructions: Vec::new(),
            signers: Vec::new(),
            transaction_config: TransactionConfig::default(),
            recent_blockhash: None,
            fee_payer: None,
            metadata: HashMap::new(),
        }
    }

    /// Create a new transaction builder with custom configuration
    pub fn with_config(config: &HybridConfig, transaction_config: TransactionConfig) -> Self {
        Self {
            config: config.clone(),
            instructions: Vec::new(),
            signers: Vec::new(),
            transaction_config,
            recent_blockhash: None,
            fee_payer: None,
            metadata: HashMap::new(),
        }
    }

    /// Set the recent blockhash
    pub fn recent_blockhash(mut self, blockhash: Hash) -> Self {
        self.recent_blockhash = Some(blockhash);
        self
    }

    /// Set the fee payer
    pub fn fee_payer(mut self, payer: Pubkey) -> Self {
        self.fee_payer = Some(payer);
        self
    }

    /// Add an instruction to the transaction
    pub fn add_instruction(mut self, instruction: Instruction) -> Self {
        self.instructions.push(instruction);
        self
    }

    /// Add multiple instructions to the transaction
    pub fn add_instructions(mut self, instructions: Vec<Instruction>) -> Self {
        self.instructions.extend(instructions);
        self
    }

    /// Add a quantum-safe instruction
    pub fn add_quantum_instruction(
        mut self,
        program_id: Pubkey,
        accounts: Vec<AccountMeta>,
        data: Vec<u8>,
    ) -> TransactionResult<Self> {
        // Validate instruction data size
        if data.len() > MAX_INSTRUCTION_DATA_SIZE {
            return Err(TransactionError::build_failed(format!(
                "Instruction data too large: {} bytes, max is {}",
                data.len(),
                MAX_INSTRUCTION_DATA_SIZE
            )));
        }

        let instruction = Instruction {
            program_id,
            accounts,
            data,
        };

        self.instructions.push(instruction);
        Ok(self)
    }

    /// Add a signer to the transaction
    pub fn add_signer(mut self, signer: Box<dyn Signer>) -> Self {
        self.signers.push(signer);
        self
    }

    /// Add a hybrid keypair as signer
    pub fn add_hybrid_signer(mut self, keypair: &HybridKeyPair) -> TransactionResult<Self> {
        // Convert hybrid keypair to Solana signer
        let solana_keypair = utils::hybrid_to_solana_keypair(keypair)?;
        self.signers.push(Box::new(solana_keypair));
        Ok(self)
    }

    /// Set transaction configuration
    pub fn set_config(mut self, config: TransactionConfig) -> Self {
        self.transaction_config = config;
        self
    }

    /// Add custom metadata
    pub fn add_metadata<K: Into<String>, V: Into<String>>(mut self, key: K, value: V) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    /// Get the crypto mode
    pub fn crypto_mode(&self) -> CryptoMode {
        self.config.mode()
    }

    /// Build the transaction without signing
    pub fn build(&self) -> TransactionResult<Transaction> {
        if self.instructions.is_empty() {
            return Err(TransactionError::build_failed(
                "No instructions provided".to_string(),
            ));
        }

        let fee_payer = self.fee_payer.ok_or_else(|| {
            TransactionError::build_failed("No fee payer specified".to_string())
        })?;

        let recent_blockhash = self.recent_blockhash.ok_or_else(|| {
            TransactionError::build_failed("No recent blockhash specified".to_string())
        })?;

        // Create message
        let message = Message::new(&self.instructions, Some(&fee_payer));

        // Validate transaction size
        let estimated_size = self.estimate_transaction_size(&message)?;
        if estimated_size > MAX_TRANSACTION_SIZE {
            return Err(TransactionError::TransactionTooLarge {
                size: estimated_size,
                limit: MAX_TRANSACTION_SIZE,
            });
        }

        // Validate compute units
        let estimated_compute_units = self.estimate_compute_units()?;
        if estimated_compute_units > self.transaction_config.max_compute_units {
            return Err(TransactionError::ComputeUnitLimitExceeded {
                used: estimated_compute_units,
                limit: self.transaction_config.max_compute_units,
            });
        }

        // Create transaction
        let mut transaction = Transaction::new_unsigned(message);
        transaction.message.recent_blockhash = recent_blockhash;

        Ok(transaction)
    }

    /// Build and sign the transaction
    pub async fn build_and_sign(
        &self,
        additional_signers: &[&dyn Signer],
    ) -> TransactionResult<QuantumTransaction> {
        let mut transaction = self.build()?;

        // Collect all signers
        let mut all_signers: Vec<&dyn Signer> = self.signers.iter().map(|s| s.as_ref()).collect();
        all_signers.extend(additional_signers);

        // Sign transaction with classical signatures
        if !all_signers.is_empty() {
            transaction
                .sign(&all_signers, transaction.message.recent_blockhash)
                .map_err(|e| TransactionError::invalid_signature(e.to_string()))?;
        }

        // Create quantum signatures if using quantum-safe mode
        let quantum_signatures = if self.config.mode().is_post_quantum() {
            self.create_quantum_signatures(&transaction).await?
        } else {
            Vec::new()
        };

        // Create metadata
        let metadata = TransactionMetadata {
            crypto_mode: self.config.mode(),
            estimated_compute_units: self.estimate_compute_units()?,
            estimated_fee: self.estimate_fee()?,
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            nonce: if self.transaction_config.enable_replay_protection {
                Some(utils::generate_nonce())
            } else {
                self.transaction_config.custom_nonce
            },
            custom_fields: self.metadata.clone(),
        };

        Ok(QuantumTransaction {
            transaction,
            quantum_signatures,
            metadata,
            version: version_constants::CURRENT_VERSION,
        })
    }

    /// Estimate transaction size in bytes
    fn estimate_transaction_size(&self, message: &Message) -> TransactionResult<usize> {
        let base_size = bincode::serialize(message)
            .map_err(|e| TransactionError::serialization_error(e.to_string()))?
            .len();

        // Add signature sizes based on crypto mode
        let signature_size = match self.config.mode() {
            CryptoMode::Classical => signature_sizes::ED25519,
            CryptoMode::PostQuantum => signature_sizes::DILITHIUM3, // Default to Dilithium3
            CryptoMode::Hybrid => signature_sizes::ED25519 + signature_sizes::DILITHIUM3,
        };

        let total_signature_size = signature_size * self.signers.len().max(1);
        Ok(base_size + total_signature_size)
    }

    /// Estimate compute units needed
    fn estimate_compute_units(&self) -> TransactionResult<u32> {
        let base_cost = compute_costs::BASE_TRANSACTION;
        let instruction_cost =
            self.instructions.len() as u32 * compute_costs::INSTRUCTION_BASE;
        let signature_cost = self.signers.len() as u32 * compute_costs::SIGNATURE_VERIFICATION;

        let quantum_overhead = if self.config.mode().is_post_quantum() {
            compute_costs::QUANTUM_OVERHEAD
        } else {
            0
        };

        Ok(base_cost + instruction_cost + signature_cost + quantum_overhead)
    }

    /// Estimate transaction fee
    fn estimate_fee(&self) -> TransactionResult<u64> {
        let base_fee = fee_constants::BASE_FEE;
        let signature_fee = self.signers.len() as u64 * fee_constants::FEE_PER_SIGNATURE;
        let compute_unit_fee = self.estimate_compute_units()? as u64 * fee_constants::FEE_PER_COMPUTE_UNIT;

        let priority_fee = if self.transaction_config.priority_fee_multiplier > 1.0 {
            ((base_fee + signature_fee + compute_unit_fee) as f64
                * (self.transaction_config.priority_fee_multiplier - 1.0)) as u64
        } else {
            0
        };

        Ok(base_fee + signature_fee + compute_unit_fee + priority_fee)
    }

    /// Create quantum signatures for the transaction
    async fn create_quantum_signatures(
        &self,
        transaction: &Transaction,
    ) -> TransactionResult<Vec<QuantumSignature>> {
        let mut quantum_signatures = Vec::new();

        // Get message hash for signing
        let message_hash = utils::hash_transaction_message(&transaction.message)?;

        // Create quantum signatures for each signer
        for signer in &self.signers {
            let hybrid_keypair = utils::solana_to_hybrid_keypair(signer.as_ref())?;
            let hybrid_signature = hybrid_keypair
                .sign(&message_hash, &self.config)
                .map_err(|e| TransactionError::invalid_signature(e.to_string()))?;

            let quantum_signature = utils::hybrid_to_quantum_signature(&hybrid_signature)?;
            quantum_signatures.push(quantum_signature);
        }

        Ok(quantum_signatures)
    }
}

impl InstructionBuilder {
    /// Create a new instruction builder
    pub fn new(program_id: Pubkey) -> Self {
        Self {
            program_id,
            accounts: Vec::new(),
            data: Vec::new(),
            quantum_signatures: Vec::new(),
        }
    }

    /// Get the program ID
    pub fn program_id(&self) -> Pubkey {
        self.program_id
    }

    /// Add an account to the instruction
    pub fn add_account(mut self, account: AccountMeta) -> Self {
        self.accounts.push(account);
        self
    }

    /// Add multiple accounts to the instruction
    pub fn add_accounts(mut self, accounts: Vec<AccountMeta>) -> Self {
        self.accounts.extend(accounts);
        self
    }

    /// Add a signer account
    pub fn add_signer(mut self, pubkey: Pubkey, is_writable: bool) -> Self {
        self.accounts.push(AccountMeta::new(pubkey, true));
        if !is_writable {
            if let Some(last) = self.accounts.last_mut() {
                *last = AccountMeta::new_readonly(pubkey, true);
            }
        }
        self
    }

    /// Add a read-only account
    pub fn add_readonly(mut self, pubkey: Pubkey) -> Self {
        self.accounts.push(AccountMeta::new_readonly(pubkey, false));
        self
    }

    /// Add a writable account
    pub fn add_writable(mut self, pubkey: Pubkey) -> Self {
        self.accounts.push(AccountMeta::new(pubkey, false));
        self
    }

    /// Set instruction data
    pub fn data(mut self, data: Vec<u8>) -> TransactionResult<Self> {
        if data.len() > MAX_INSTRUCTION_DATA_SIZE {
            return Err(TransactionError::build_failed(format!(
                "Instruction data too large: {} bytes, max is {}",
                data.len(),
                MAX_INSTRUCTION_DATA_SIZE
            )));
        }
        self.data = data;
        Ok(self)
    }

    /// Add quantum signature to the instruction
    pub fn add_quantum_signature(mut self, signature: QuantumSignature) -> Self {
        self.quantum_signatures.push(signature);
        self
    }

    /// Create a quantum-signed instruction
    pub fn new_quantum_signed(
        program_id: Pubkey,
        accounts: Vec<AccountMeta>,
        data: Vec<u8>,
        signature: HybridSignature,
    ) -> TransactionResult<Instruction> {
        if data.len() > MAX_INSTRUCTION_DATA_SIZE {
            return Err(TransactionError::build_failed(format!(
                "Instruction data too large: {} bytes",
                data.len()
            )));
        }

        // Embed quantum signature in instruction data
        let quantum_sig = utils::hybrid_to_quantum_signature(&signature)?;
        let mut instruction_data = data;
        instruction_data.extend(
            borsh::to_vec(&quantum_sig)
                .map_err(|e| TransactionError::serialization_error(e.to_string()))?,
        );

        Ok(Instruction {
            program_id,
            accounts,
            data: instruction_data,
        })
    }

    /// Create a key exchange instruction
    pub fn new_key_exchange(
        program_id: Pubkey,
        accounts: Vec<AccountMeta>,
        key_exchange_data: KeyExchangeData,
    ) -> TransactionResult<Instruction> {
        let data = borsh::to_vec(&key_exchange_data)
            .map_err(|e| TransactionError::serialization_error(e.to_string()))?;

        if data.len() > MAX_INSTRUCTION_DATA_SIZE {
            return Err(TransactionError::build_failed(format!(
                "Key exchange data too large: {} bytes",
                data.len()
            )));
        }

        Ok(Instruction {
            program_id,
            accounts,
            data,
        })
    }

    /// Build the instruction
    pub fn build(self) -> TransactionResult<Instruction> {
        if self.accounts.len() > MAX_ACCOUNTS_PER_TRANSACTION {
            return Err(TransactionError::build_failed(format!(
                "Too many accounts: {}, max is {}",
                self.accounts.len(),
                MAX_ACCOUNTS_PER_TRANSACTION
            )));
        }

        Ok(Instruction {
            program_id: self.program_id,
            accounts: self.accounts,
            data: self.data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_hybrid::CryptoMode;
    use solana_sdk::system_program;

    #[test]
    fn test_transaction_builder_creation() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let builder = TransactionBuilder::new(&config);
        assert_eq!(builder.crypto_mode(), CryptoMode::Classical);
        assert!(builder.instructions.is_empty());
    }

    #[test]
    fn test_instruction_builder_creation() {
        let program_id = Pubkey::new_unique();
        let builder = InstructionBuilder::new(program_id);
        assert_eq!(builder.program_id(), program_id);
        assert!(builder.accounts.is_empty());
    }

    #[test]
    fn test_instruction_builder_accounts() {
        let program_id = Pubkey::new_unique();
        let account_pubkey = Pubkey::new_unique();
        
        let builder = InstructionBuilder::new(program_id)
            .add_signer(account_pubkey, true)
            .add_readonly(Pubkey::new_unique());
        
        assert_eq!(builder.accounts.len(), 2);
        assert!(builder.accounts[0].is_signer);
        assert!(builder.accounts[0].is_writable);
        assert!(!builder.accounts[1].is_signer);
        assert!(!builder.accounts[1].is_writable);
    }

    #[test]
    fn test_instruction_data_size_limit() {
        let program_id = Pubkey::new_unique();
        let large_data = vec![0u8; MAX_INSTRUCTION_DATA_SIZE + 1];
        
        let result = InstructionBuilder::new(program_id).data(large_data);
        assert!(result.is_err());
    }

    #[test]
    fn test_transaction_builder_metadata() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let builder = TransactionBuilder::new(&config)
            .add_metadata("key1", "value1")
            .add_metadata("key2", "value2");
        
        assert_eq!(builder.metadata.len(), 2);
        assert_eq!(builder.metadata.get("key1"), Some(&"value1".to_string()));
    }

    #[tokio::test]
    async fn test_transaction_build_without_instructions() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let builder = TransactionBuilder::new(&config)
            .fee_payer(Pubkey::new_unique())
            .recent_blockhash(Hash::default());
        
        let result = builder.build();
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), TransactionError::BuildFailed { .. }));
    }

    #[test]
    fn test_compute_unit_estimation() {
        let config = HybridConfig::new(CryptoMode::PostQuantum);
        let builder = TransactionBuilder::new(&config);
        
        let estimated = builder.estimate_compute_units().unwrap();
        assert!(estimated >= compute_costs::BASE_TRANSACTION);
        assert!(estimated >= compute_costs::BASE_TRANSACTION + compute_costs::QUANTUM_OVERHEAD);
    }
}
