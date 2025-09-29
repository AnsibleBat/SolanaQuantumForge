pub mod batch;
pub mod client;
pub mod performance;
pub mod submit;
pub mod wallet;

pub use batch::*;
pub use client::*;
pub use submit::*;
pub use wallet::*;

use qf_transaction::{errors::TransactionError, types::*};
use solana_client::{
    client_error::ClientError,
    rpc_client::RpcClient,
    rpc_config::{RpcSendTransactionConfig, RpcSimulateTransactionConfig},
};
use solana_sdk::{
    commitment_config::CommitmentConfig,
    signature::Signature,
    transaction::Transaction,
};
use std::time::Duration;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ClientError {
    #[error("Transaction error: {0}")]
    Transaction(#[from] TransactionError),
    
    #[error("RPC error: {0}")]
    Rpc(#[from] ClientError),
    
    #[error("Network timeout after {seconds} seconds")]
    Timeout { seconds: u64 },
    
    #[error("Simulation failed: {reason}")]
    SimulationFailed { reason: String },
    
    #[error("Confirmation timeout")]
    ConfirmationTimeout,
    
    #[error("Invalid response: {0}")]
    InvalidResponse(String),
}

pub type ClientResult<T> = Result<T, ClientError>;

pub struct QuantumTransactionClient {
    rpc_client: RpcClient,
    default_commitment: CommitmentConfig,
    timeout: Duration,
}

impl QuantumTransactionClient {
    pub fn new(rpc_url: &str) -> Self {
        Self {
            rpc_client: RpcClient::new(rpc_url.to_string()),
            default_commitment: CommitmentConfig::confirmed(),
            timeout: Duration::from_secs(30),
        }
    }

    pub fn with_commitment(rpc_url: &str, commitment: CommitmentConfig) -> Self {
        Self {
            rpc_client: RpcClient::new_with_commitment(rpc_url, commitment),
            default_commitment: commitment,
            timeout: Duration::from_secs(30),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub async fn submit_quantum_transaction(
        &self,
        transaction: &QuantumTransaction,
    ) -> ClientResult<Signature> {
        let signature = self.rpc_client
            .send_transaction_with_config(
                &transaction.transaction,
                RpcSendTransactionConfig {
                    skip_preflight: false,
                    preflight_commitment: Some(self.default_commitment.commitment),
                    encoding: None,
                    max_retries: Some(3),
                    min_context_slot: None,
                },
            )
            .map_err(ClientError::Rpc)?;

        Ok(signature)
    }

    pub async fn simulate_quantum_transaction(
        &self,
        transaction: &QuantumTransaction,
    ) -> ClientResult<solana_client::rpc_response::RpcSimulateTransactionResult> {
        let result = self.rpc_client
            .simulate_transaction_with_config(
                &transaction.transaction,
                RpcSimulateTransactionConfig {
                    sig_verify: true,
                    replace_recent_blockhash: true,
                    commitment: Some(self.default_commitment),
                    encoding: None,
                    accounts: None,
                    min_context_slot: None,
                    inner_instructions: false,
                },
            )
            .map_err(ClientError::Rpc)?;

        if let Some(err) = &result.value.err {
            return Err(ClientError::SimulationFailed {
                reason: format!("{:?}", err),
            });
        }

        Ok(result.value)
    }

    pub async fn confirm_transaction(
        &self,
        signature: &Signature,
        timeout: Option<Duration>,
    ) -> ClientResult<bool> {
        let timeout = timeout.unwrap_or(self.timeout);
        
        match tokio::time::timeout(timeout, async {
            self.rpc_client
                .confirm_transaction_with_spinner(signature, &self.default_commitment)
        }).await {
            Ok(result) => result.map_err(ClientError::Rpc),
            Err(_) => Err(ClientError::ConfirmationTimeout),
        }
    }

    pub async fn get_transaction_status(
        &self,
        signature: &Signature,
    ) -> ClientResult<Option<solana_transaction_status::UiTransactionStatus>> {
        let status = self.rpc_client
            .get_signature_status_with_commitment(signature, self.default_commitment)
            .map_err(ClientError::Rpc)?;

        Ok(status)
    }

    pub async fn estimate_transaction_fee(
        &self,
        transaction: &QuantumTransaction,
    ) -> ClientResult<u64> {
        let fee = self.rpc_client
            .get_fee_for_message(&transaction.transaction.message)
            .map_err(ClientError::Rpc)?;

        Ok(fee)
    }

    pub async fn get_recent_blockhash(&self) -> ClientResult<solana_sdk::hash::Hash> {
        let blockhash = self.rpc_client
            .get_latest_blockhash_with_commitment(self.default_commitment)
            .map_err(ClientError::Rpc)?;

        Ok(blockhash.0)
    }

    pub async fn get_balance(&self, pubkey: &solana_sdk::pubkey::Pubkey) -> ClientResult<u64> {
        let balance = self.rpc_client
            .get_balance_with_commitment(pubkey, self.default_commitment)
            .map_err(ClientError::Rpc)?;

        Ok(balance.value)
    }

    pub fn rpc_client(&self) -> &RpcClient {
        &self.rpc_client
    }
}

pub async fn submit_and_confirm_quantum_transaction(
    client: &QuantumTransactionClient,
    transaction: &QuantumTransaction,
    confirmation_timeout: Option<Duration>,
) -> ClientResult<Signature> {
    let signature = client.submit_quantum_transaction(transaction).await?;
    
    let confirmed = client.confirm_transaction(&signature, confirmation_timeout).await?;
    
    if !confirmed {
        return Err(ClientError::ConfirmationTimeout);
    }

    Ok(signature)
}

pub async fn simulate_and_submit_quantum_transaction(
    client: &QuantumTransactionClient,
    transaction: &QuantumTransaction,
) -> ClientResult<(solana_client::rpc_response::RpcSimulateTransactionResult, Signature)> {
    let simulation_result = client.simulate_quantum_transaction(transaction).await?;
    
    let signature = client.submit_quantum_transaction(transaction).await?;
    
    Ok((simulation_result, signature))
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_hybrid::CryptoMode;
    use solana_sdk::transaction::Transaction;

    #[tokio::test]
    async fn test_client_creation() {
        let client = QuantumTransactionClient::new("https://api.devnet.solana.com");
        assert_eq!(client.default_commitment, CommitmentConfig::confirmed());
    }

    #[tokio::test]
    async fn test_client_with_commitment() {
        let commitment = CommitmentConfig::finalized();
        let client = QuantumTransactionClient::with_commitment(
            "https://api.devnet.solana.com",
            commitment,
        );
        assert_eq!(client.default_commitment, commitment);
    }

    #[tokio::test]
    async fn test_client_with_timeout() {
        let timeout = Duration::from_secs(60);
        let client = QuantumTransactionClient::new("https://api.devnet.solana.com")
            .with_timeout(timeout);
        assert_eq!(client.timeout, timeout);
    }

    #[test]
    fn test_error_conversion() {
        let tx_error = TransactionError::invalid_signature("test".to_string());
        let client_error = ClientError::Transaction(tx_error);
        
        match client_error {
            ClientError::Transaction(_) => (),
            _ => panic!("Expected Transaction error"),
        }
    }
}
