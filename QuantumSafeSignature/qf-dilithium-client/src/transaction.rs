use crate::{ClientError, ClientResult, DilithiumInstruction, serialize::BatchDilithiumInstruction};
use qf_dilithium::{ParameterSet, DilithiumPublicKey, DilithiumSignature};
use solana_client::rpc_client::RpcClient;
use solana_sdk::{
    instruction::{Instruction, AccountMeta},
    pubkey::Pubkey,
    signature::Keypair,
    transaction::Transaction,
    commitment_config::CommitmentConfig,
    compute_budget::ComputeBudgetInstruction,
};

pub struct DilithiumTransactionBuilder {
    program_id: Pubkey,
    instructions: Vec<Instruction>,
    compute_unit_limit: Option<u32>,
    compute_unit_price: Option<u64>,
}

impl DilithiumTransactionBuilder {
    pub fn new(program_id: Pubkey) -> Self {
        Self {
            program_id,
            instructions: Vec::new(),
            compute_unit_limit: None,
            compute_unit_price: None,
        }
    }
    
    pub fn add_dilithium_verification(
        mut self,
        dilithium_pk: &DilithiumPublicKey,
        message_hash: &[u8; 32],
        dilithium_sig: &DilithiumSignature,
        accounts: Vec<AccountMeta>,
    ) -> ClientResult<Self> {
        let instruction_data = DilithiumInstruction {
            parameter_set: dilithium_pk.parameter_set,
            public_key: dilithium_pk.key_bytes.clone(),
            message_hash: *message_hash,
            signature: dilithium_sig.signature_bytes.clone(),
        };
        
        let data = borsh::to_vec(&instruction_data)?;
        
        let instruction = Instruction {
            program_id: self.program_id,
            accounts,
            data,
        };
        
        self.instructions.push(instruction);
        Ok(self)
    }
    
    pub fn add_batch_verification(
        mut self,
        verifications: Vec<DilithiumInstruction>,
        max_compute_units: u64,
        accounts: Vec<AccountMeta>,
    ) -> ClientResult<Self> {
        let batch_instruction = BatchDilithiumInstruction::new(verifications, max_compute_units);
        batch_instruction.validate().map_err(|e| ClientError::invalid_instruction(e))?;
        
        let data = borsh::to_vec(&batch_instruction)?;
        
        let instruction = Instruction {
            program_id: self.program_id,
            accounts,
            data,
        };
        
        self.instructions.push(instruction);
        Ok(self)
    }
    
    pub fn set_compute_unit_limit(mut self, limit: u32) -> Self {
        self.compute_unit_limit = Some(limit);
        self
    }
    
    pub fn set_compute_unit_price(mut self, price: u64) -> Self {
        self.compute_unit_price = Some(price);
        self
    }
    
    pub fn build(
        self,
        payer: &Keypair,
        recent_blockhash: solana_sdk::hash::Hash,
    ) -> ClientResult<Transaction> {
        let mut final_instructions = Vec::new();
        
        if let Some(limit) = self.compute_unit_limit {
            final_instructions.push(ComputeBudgetInstruction::set_compute_unit_limit(limit));
        }
        
        if let Some(price) = self.compute_unit_price {
            final_instructions.push(ComputeBudgetInstruction::set_compute_unit_price(price));
        }
        
        final_instructions.extend(self.instructions);
        
        let transaction = Transaction::new_signed_with_payer(
            &final_instructions,
            Some(&payer.pubkey()),
            &[payer],
            recent_blockhash,
        );
        
        Ok(transaction)
    }
    
    pub fn estimate_compute_units(&self) -> u64 {
        self.instructions.iter().map(|instruction| {
            if let Ok(dilithium_instruction) = DilithiumInstruction::from_bytes(&instruction.data) {
                match dilithium_instruction.parameter_set {
                    ParameterSet::Dilithium2 => 45_000,
                    ParameterSet::Dilithium3 => 70_000,
                    ParameterSet::Dilithium5 => 115_000,
                }
            } else if let Ok(batch_instruction) = BatchDilithiumInstruction::try_from_slice(&instruction.data) {
                batch_instruction.estimated_compute_units()
            } else {
                5_000
            }
        }).sum::<u64>() + 10_000
    }
}

pub async fn submit_dilithium_transaction(
    rpc_client: &RpcClient,
    transaction: Transaction,
    commitment: Option<CommitmentConfig>,
) -> ClientResult<solana_sdk::signature::Signature> {
    let commitment = commitment.unwrap_or(CommitmentConfig::confirmed());
    
    let signature = rpc_client
        .send_and_confirm_transaction_with_spinner_and_commitment(
            &transaction,
            commitment,
        )
        .await?;
    
    Ok(signature)
}

pub async fn simulate_dilithium_transaction(
    rpc_client: &RpcClient,
    transaction: &Transaction,
) -> ClientResult<solana_client::rpc_response::RpcSimulateTransactionResult> {
    let result = rpc_client
        .simulate_transaction(transaction)
        .await?;
    
    Ok(result.value)
}

pub struct TransactionRetryConfig {
    pub max_retries: u32,
    pub initial_delay_ms: u64,
    pub max_delay_ms: u64,
    pub backoff_multiplier: f64,
}

impl Default for TransactionRetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 3,
            initial_delay_ms: 1000,
            max_delay_ms: 10000,
            backoff_multiplier: 2.0,
        }
    }
}

pub async fn submit_with_retry(
    rpc_client: &RpcClient,
    transaction: Transaction,
    config: TransactionRetryConfig,
) -> ClientResult<solana_sdk::signature::Signature> {
    let mut delay = config.initial_delay_ms;
    
    for attempt in 0..=config.max_retries {
        match submit_dilithium_transaction(rpc_client, transaction.clone(), None).await {
            Ok(signature) => return Ok(signature),
            Err(e) if attempt == config.max_retries => return Err(e),
            Err(e) if e.is_retryable() => {
                tokio::time::sleep(tokio::time::Duration::from_millis(delay)).await;
                delay = (delay as f64 * config.backoff_multiplier).min(config.max_delay_ms as f64) as u64;
            }
            Err(e) => return Err(e),
        }
    }
    
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_dilithium::{generate_keypair_random, sign_hash};
    use solana_sdk::signature::Keypair;
    
    #[test]
    fn test_transaction_builder() {
        let program_id = Pubkey::new_unique();
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message_hash = [1u8; 32];
        let signature = sign_hash(&keypair.secret_key, &message_hash).unwrap();
        
        let builder = DilithiumTransactionBuilder::new(program_id)
            .add_dilithium_verification(
                &keypair.public_key,
                &message_hash,
                &signature,
                vec![],
            )
            .unwrap()
            .set_compute_unit_limit(100_000)
            .set_compute_unit_price(1000);
        
        let estimated_cu = builder.estimate_compute_units();
        assert!(estimated_cu > 45_000);
        
        let payer = Keypair::new();
        let recent_blockhash = solana_sdk::hash::Hash::default();
        let transaction = builder.build(&payer, recent_blockhash).unwrap();
        
        assert!(!transaction.message.instructions.is_empty());
    }
    
    #[test]
    fn test_batch_transaction() {
        let program_id = Pubkey::new_unique();
        let param_set = ParameterSet::Dilithium3;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message_hash = [2u8; 32];
        let signature = sign_hash(&keypair.secret_key, &message_hash).unwrap();
        
        let instruction = DilithiumInstruction {
            parameter_set: param_set,
            public_key: keypair.public_key.key_bytes,
            message_hash,
            signature: signature.signature_bytes,
        };
        
        let builder = DilithiumTransactionBuilder::new(program_id)
            .add_batch_verification(
                vec![instruction],
                100_000,
                vec![],
            )
            .unwrap();
        
        let estimated_cu = builder.estimate_compute_units();
        assert!(estimated_cu > 70_000);
    }
    
    #[test]
    fn test_retry_config() {
        let config = TransactionRetryConfig::default();
        assert_eq!(config.max_retries, 3);
        assert_eq!(config.initial_delay_ms, 1000);
        assert_eq!(config.backoff_multiplier, 2.0);
    }
}
