use crate::{ClientError, ClientResult};
use qf_transaction::{
    fee::FeeEstimator,
    types::*,
    verify::TransactionVerifier,
};
use qf_hybrid::HybridConfig;
use solana_client::rpc_client::RpcClient;
use solana_sdk::{
    commitment_config::CommitmentConfig,
    pubkey::Pubkey,
    signature::Signature,
};
use std::sync::Arc;
use tokio::sync::RwLock;

pub struct QuantumRpcClient {
    rpc_client: Arc<RpcClient>,
    fee_estimator: Arc<RwLock<FeeEstimator>>,
    verifier: Arc<RwLock<TransactionVerifier>>,
    config: HybridConfig,
}

impl QuantumRpcClient {
    pub fn new(rpc_url: &str, config: HybridConfig) -> ClientResult<Self> {
        let rpc_client = Arc::new(RpcClient::new(rpc_url.to_string()));
        let fee_estimator = Arc::new(RwLock::new(
            FeeEstimator::with_rpc_client(rpc_url)
                .map_err(|e| ClientError::InvalidResponse(e.to_string()))?
        ));
        let verifier = Arc::new(RwLock::new(TransactionVerifier::new(&config)));

        Ok(Self {
            rpc_client,
            fee_estimator,
            verifier,
            config,
        })
    }

    pub async fn build_and_submit_transaction(
        &self,
        instructions: Vec<solana_sdk::instruction::Instruction>,
        signers: &[&dyn solana_sdk::signature::Signer],
        fee_payer: &Pubkey,
    ) -> ClientResult<Signature> {
        let recent_blockhash = self.rpc_client
            .get_latest_blockhash()
            .map_err(ClientError::Rpc)?;

        let message = solana_sdk::message::Message::new(&instructions, Some(fee_payer));
        let mut transaction = solana_sdk::transaction::Transaction::new_unsigned(message);
        transaction.message.recent_blockhash = recent_blockhash;

        transaction.sign(signers, recent_blockhash)
            .map_err(|e| ClientError::InvalidResponse(e.to_string()))?;

        let quantum_transaction = QuantumTransaction::new(transaction, self.config.mode());

        let signature = self.rpc_client
            .send_and_confirm_transaction(&quantum_transaction.transaction)
            .map_err(ClientError::Rpc)?;

        Ok(signature)
    }

    pub async fn estimate_transaction_fee(
        &self,
        transaction: &QuantumTransaction,
    ) -> ClientResult<FeeEstimate> {
        let fee_estimator = self.fee_estimator.read().await;
        fee_estimator
            .estimate_transaction_fee(transaction)
            .map_err(ClientError::Transaction)
    }

    pub async fn verify_transaction_offline(
        &self,
        transaction: &QuantumTransaction,
    ) -> ClientResult<VerificationResult> {
        let mut verifier = self.verifier.write().await;
        verifier
            .verify_transaction(transaction)
            .await
            .map_err(ClientError::Transaction)
    }

    pub async fn get_account_quantum_data(
        &self,
        account: &Pubkey,
    ) -> ClientResult<Option<Vec<u8>>> {
        let account_data = self.rpc_client
            .get_account_data(account)
            .map_err(ClientError::Rpc)?;

        Ok(Some(account_data))
    }

    pub async fn submit_multisig_transaction(
        &self,
        transaction: &QuantumTransaction,
        multisig_config: &MultiSigConfig,
    ) -> ClientResult<Signature> {
        let mut verifier = self.verifier.write().await;
        
        let message_hash = qf_transaction::utils::hash_transaction_message(&transaction.transaction.message)
            .map_err(ClientError::Transaction)?;

        let verification_result = verifier
            .verify_multisig(&transaction.quantum_signatures, &message_hash, multisig_config)
            .await
            .map_err(ClientError::Transaction)?;

        if !verification_result.is_valid {
            return Err(ClientError::SimulationFailed {
                reason: "Multisig verification failed".to_string(),
            });
        }

        let signature = self.rpc_client
            .send_and_confirm_transaction(&transaction.transaction)
            .map_err(ClientError::Rpc)?;

        Ok(signature)
    }

    pub fn rpc_client(&self) -> &RpcClient {
        &self.rpc_client
    }

    pub fn config(&self) -> &HybridConfig {
        &self.config
    }
}

pub struct TransactionMonitor {
    rpc_client: Arc<RpcClient>,
    commitment: CommitmentConfig,
}

impl TransactionMonitor {
    pub fn new(rpc_client: Arc<RpcClient>) -> Self {
        Self {
            rpc_client,
            commitment: CommitmentConfig::confirmed(),
        }
    }

    pub fn with_commitment(rpc_client: Arc<RpcClient>, commitment: CommitmentConfig) -> Self {
        Self {
            rpc_client,
            commitment,
        }
    }

    pub async fn monitor_transaction(
        &self,
        signature: &Signature,
    ) -> ClientResult<TransactionStatus> {
        let status = self.rpc_client
            .get_signature_status_with_commitment(signature, self.commitment)
            .map_err(ClientError::Rpc)?;

        match status {
            Some(Ok(())) => Ok(TransactionStatus::Confirmed),
            Some(Err(e)) => Ok(TransactionStatus::Failed(format!("{:?}", e))),
            None => Ok(TransactionStatus::Pending),
        }
    }

    pub async fn get_transaction_details(
        &self,
        signature: &Signature,
    ) -> ClientResult<Option<solana_transaction_status::EncodedConfirmedTransactionWithStatusMeta>> {
        let transaction = self.rpc_client
            .get_transaction_with_config(
                signature,
                solana_client::rpc_config::RpcTransactionConfig {
                    encoding: Some(solana_transaction_status::UiTransactionEncoding::Json),
                    commitment: Some(self.commitment),
                    max_supported_transaction_version: Some(0),
                },
            )
            .map_err(ClientError::Rpc)?;

        Ok(Some(transaction))
    }

    pub async fn wait_for_confirmation(
        &self,
        signature: &Signature,
        timeout: std::time::Duration,
    ) -> ClientResult<bool> {
        let start = std::time::Instant::now();

        while start.elapsed() < timeout {
            match self.monitor_transaction(signature).await? {
                TransactionStatus::Confirmed => return Ok(true),
                TransactionStatus::Failed(_) => return Ok(false),
                TransactionStatus::Pending => {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
            }
        }

        Ok(false)
    }
}

#[derive(Debug, Clone)]
pub enum TransactionStatus {
    Pending,
    Confirmed,
    Failed(String),
}

pub async fn create_quantum_transfer_transaction(
    from: &Pubkey,
    to: &Pubkey,
    lamports: u64,
    config: &HybridConfig,
) -> ClientResult<QuantumTransaction> {
    let instruction = qf_transaction::utils::create_quantum_transfer_instruction(
        from,
        to,
        lamports,
        config.mode(),
    ).map_err(ClientError::Transaction)?;

    let message = solana_sdk::message::Message::new(&[instruction], Some(from));
    let transaction = solana_sdk::transaction::Transaction::new_unsigned(message);
    
    Ok(QuantumTransaction::new(transaction, config.mode()))
}

pub async fn create_quantum_program_instruction(
    program_id: &Pubkey,
    accounts: Vec<solana_sdk::instruction::AccountMeta>,
    data: Vec<u8>,
    config: &HybridConfig,
) -> ClientResult<solana_sdk::instruction::Instruction> {
    if config.mode().is_post_quantum() {
        let quantum_data = [data, vec![qf_transaction::constants::transaction_types::POST_QUANTUM]].concat();
        Ok(solana_sdk::instruction::Instruction {
            program_id: *program_id,
            accounts,
            data: quantum_data,
        })
    } else {
        Ok(solana_sdk::instruction::Instruction {
            program_id: *program_id,
            accounts,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_hybrid::CryptoMode;

    #[tokio::test]
    async fn test_quantum_rpc_client_creation() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let client = QuantumRpcClient::new("https://api.devnet.solana.com", config);
        assert!(client.is_ok());
    }

    #[test]
    fn test_transaction_status() {
        let status = TransactionStatus::Pending;
        match status {
            TransactionStatus::Pending => (),
            _ => panic!("Expected Pending status"),
        }

        let failed_status = TransactionStatus::Failed("Test error".to_string());
        match failed_status {
            TransactionStatus::Failed(msg) => assert_eq!(msg, "Test error"),
            _ => panic!("Expected Failed status"),
        }
    }

    #[tokio::test]
    async fn test_create_quantum_transfer_transaction() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let from = Pubkey::new_unique();
        let to = Pubkey::new_unique();
        
        let transaction = create_quantum_transfer_transaction(&from, &to, 1000000, &config).await;
        assert!(transaction.is_ok());
        
        let tx = transaction.unwrap();
        assert_eq!(tx.metadata.crypto_mode, CryptoMode::Classical);
    }

    #[tokio::test]
    async fn test_create_quantum_program_instruction() {
        let config = HybridConfig::new(CryptoMode::PostQuantum);
        let program_id = Pubkey::new_unique();
        let accounts = vec![];
        let data = vec![1, 2, 3, 4];
        
        let instruction = create_quantum_program_instruction(&program_id, accounts, data.clone(), &config).await;
        assert!(instruction.is_ok());
        
        let instr = instruction.unwrap();
        assert!(instr.data.len() > data.len());
        assert_eq!(instr.program_id, program_id);
    }
}
