use crate::{ClientError, ClientResult, QuantumTransactionClient};
use qf_transaction::types::*;
use solana_client::rpc_config::{RpcSendTransactionConfig, RpcSimulateTransactionConfig};
use solana_sdk::{
    commitment_config::CommitmentConfig,
    signature::Signature,
};
use std::time::{Duration, Instant};
use tokio::time::sleep;

pub struct TransactionSubmitter {
    client: QuantumTransactionClient,
    retry_config: RetryConfig,
    simulation_config: SimulationConfig,
}

#[derive(Debug, Clone)]
pub struct RetryConfig {
    pub max_retries: usize,
    pub initial_delay: Duration,
    pub max_delay: Duration,
    pub backoff_multiplier: f64,
}

#[derive(Debug, Clone)]
pub struct SimulationConfig {
    pub enable_simulation: bool,
    pub sig_verify: bool,
    pub replace_recent_blockhash: bool,
    pub include_accounts: bool,
}

#[derive(Debug, Clone)]
pub struct SubmissionResult {
    pub signature: Signature,
    pub simulation_result: Option<solana_client::rpc_response::RpcSimulateTransactionResult>,
    pub submission_time: Duration,
    pub confirmation_time: Option<Duration>,
    pub retry_count: usize,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 3,
            initial_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(10),
            backoff_multiplier: 2.0,
        }
    }
}

impl Default for SimulationConfig {
    fn default() -> Self {
        Self {
            enable_simulation: true,
            sig_verify: true,
            replace_recent_blockhash: true,
            include_accounts: false,
        }
    }
}

impl TransactionSubmitter {
    pub fn new(client: QuantumTransactionClient) -> Self {
        Self {
            client,
            retry_config: RetryConfig::default(),
            simulation_config: SimulationConfig::default(),
        }
    }

    pub fn with_retry_config(mut self, config: RetryConfig) -> Self {
        self.retry_config = config;
        self
    }

    pub fn with_simulation_config(mut self, config: SimulationConfig) -> Self {
        self.simulation_config = config;
        self
    }

    pub async fn submit_with_retry(
        &self,
        transaction: &QuantumTransaction,
    ) -> ClientResult<SubmissionResult> {
        let start_time = Instant::now();
        let mut simulation_result = None;

        if self.simulation_config.enable_simulation {
            simulation_result = Some(self.simulate_transaction(transaction).await?);
        }

        let mut last_error = None;
        let mut delay = self.retry_config.initial_delay;

        for attempt in 0..=self.retry_config.max_retries {
            if attempt > 0 {
                sleep(delay).await;
                delay = Duration::from_millis(
                    (delay.as_millis() as f64 * self.retry_config.backoff_multiplier) as u64
                ).min(self.retry_config.max_delay);
            }

            match self.client.submit_quantum_transaction(transaction).await {
                Ok(signature) => {
                    return Ok(SubmissionResult {
                        signature,
                        simulation_result,
                        submission_time: start_time.elapsed(),
                        confirmation_time: None,
                        retry_count: attempt,
                    });
                }
                Err(error) => {
                    last_error = Some(error);
                    if !self.is_retryable_error(&last_error.as_ref().unwrap()) {
                        break;
                    }
                }
            }
        }

        Err(last_error.unwrap())
    }

    pub async fn submit_and_confirm_with_retry(
        &self,
        transaction: &QuantumTransaction,
        confirmation_timeout: Duration,
    ) -> ClientResult<SubmissionResult> {
        let mut submission_result = self.submit_with_retry(transaction).await?;
        
        let confirmation_start = Instant::now();
        let confirmed = self.client
            .confirm_transaction(&submission_result.signature, Some(confirmation_timeout))
            .await?;

        if !confirmed {
            return Err(ClientError::ConfirmationTimeout);
        }

        submission_result.confirmation_time = Some(confirmation_start.elapsed());
        Ok(submission_result)
    }

    pub async fn submit_batch_with_retry(
        &self,
        transactions: &[QuantumTransaction],
        max_parallel: usize,
    ) -> ClientResult<Vec<ClientResult<SubmissionResult>>> {
        use futures::{stream, StreamExt};

        let submission_futures = transactions.iter().map(|tx| {
            self.submit_with_retry(tx)
        });

        let results = stream::iter(submission_futures)
            .buffer_unordered(max_parallel)
            .collect()
            .await;

        Ok(results)
    }

    async fn simulate_transaction(
        &self,
        transaction: &QuantumTransaction,
    ) -> ClientResult<solana_client::rpc_response::RpcSimulateTransactionResult> {
        self.client.simulate_quantum_transaction(transaction).await
    }

    fn is_retryable_error(&self, error: &ClientError) -> bool {
        match error {
            ClientError::Rpc(rpc_error) => {
                matches!(
                    rpc_error.kind,
                    solana_client::client_error::ClientErrorKind::RpcError(_) |
                    solana_client::client_error::ClientErrorKind::Reqwest(_)
                )
            }
            ClientError::Timeout { .. } => true,
            ClientError::SimulationFailed { .. } => false,
            ClientError::Transaction(_) => false,
            ClientError::ConfirmationTimeout => true,
            ClientError::InvalidResponse(_) => false,
        }
    }
}

pub async fn submit_priority_transaction(
    client: &QuantumTransactionClient,
    transaction: &QuantumTransaction,
    priority_fee: u64,
) -> ClientResult<Signature> {
    let mut modified_transaction = transaction.clone();
    
    let compute_budget_ix = solana_sdk::compute_budget::ComputeBudgetInstruction::set_compute_unit_price(priority_fee);
    modified_transaction.transaction.message.instructions.insert(0, compute_budget_ix);

    client.submit_quantum_transaction(&modified_transaction).await
}

pub async fn submit_with_custom_config(
    client: &QuantumTransactionClient,
    transaction: &QuantumTransaction,
    config: RpcSendTransactionConfig,
) -> ClientResult<Signature> {
    let signature = client.rpc_client()
        .send_transaction_with_config(&transaction.transaction, config)
        .map_err(ClientError::Rpc)?;

    Ok(signature)
}

pub async fn dry_run_transaction(
    client: &QuantumTransactionClient,
    transaction: &QuantumTransaction,
) -> ClientResult<DryRunResult> {
    let simulation_result = client.simulate_quantum_transaction(transaction).await?;
    
    let fee_estimate = client.estimate_transaction_fee(transaction).await?;
    
    let compute_units_used = simulation_result.units_consumed.unwrap_or(0);
    let logs = simulation_result.logs.unwrap_or_default();
    
    Ok(DryRunResult {
        would_succeed: simulation_result.err.is_none(),
        error: simulation_result.err.map(|e| format!("{:?}", e)),
        compute_units_used,
        estimated_fee: fee_estimate.total_fee,
        logs,
        accounts_accessed: simulation_result.accounts.map(|accounts| accounts.len()).unwrap_or(0),
    })
}

#[derive(Debug, Clone)]
pub struct DryRunResult {
    pub would_succeed: bool,
    pub error: Option<String>,
    pub compute_units_used: u64,
    pub estimated_fee: u64,
    pub logs: Vec<String>,
    pub accounts_accessed: usize,
}

pub struct TransactionQueue {
    pending_transactions: Vec<QuantumTransaction>,
    max_queue_size: usize,
    submission_interval: Duration,
}

impl TransactionQueue {
    pub fn new(max_queue_size: usize, submission_interval: Duration) -> Self {
        Self {
            pending_transactions: Vec::new(),
            max_queue_size,
            submission_interval,
        }
    }

    pub fn add_transaction(&mut self, transaction: QuantumTransaction) -> Result<(), String> {
        if self.pending_transactions.len() >= self.max_queue_size {
            return Err("Queue is full".to_string());
        }

        self.pending_transactions.push(transaction);
        Ok(())
    }

    pub async fn process_queue(
        &mut self,
        client: &QuantumTransactionClient,
    ) -> Vec<ClientResult<Signature>> {
        let mut results = Vec::new();

        while let Some(transaction) = self.pending_transactions.pop() {
            let result = client.submit_quantum_transaction(&transaction).await;
            results.push(result);

            if !self.pending_transactions.is_empty() {
                sleep(self.submission_interval).await;
            }
        }

        results
    }

    pub fn queue_size(&self) -> usize {
        self.pending_transactions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending_transactions.is_empty()
    }

    pub fn clear(&mut self) {
        self.pending_transactions.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_hybrid::CryptoMode;
    use solana_sdk::transaction::Transaction;

    #[test]
    fn test_retry_config_default() {
        let config = RetryConfig::default();
        assert_eq!(config.max_retries, 3);
        assert_eq!(config.initial_delay, Duration::from_millis(500));
        assert_eq!(config.backoff_multiplier, 2.0);
    }

    #[test]
    fn test_simulation_config_default() {
        let config = SimulationConfig::default();
        assert!(config.enable_simulation);
        assert!(config.sig_verify);
        assert!(config.replace_recent_blockhash);
        assert!(!config.include_accounts);
    }

    #[test]
    fn test_transaction_queue() {
        let mut queue = TransactionQueue::new(2, Duration::from_millis(100));
        
        let transaction = QuantumTransaction::new(
            Transaction::default(),
            CryptoMode::Classical,
        );

        assert!(queue.add_transaction(transaction.clone()).is_ok());
        assert_eq!(queue.queue_size(), 1);
        assert!(!queue.is_empty());

        assert!(queue.add_transaction(transaction.clone()).is_ok());
        assert_eq!(queue.queue_size(), 2);

        assert!(queue.add_transaction(transaction).is_err());

        queue.clear();
        assert!(queue.is_empty());
        assert_eq!(queue.queue_size(), 0);
    }

    #[test]
    fn test_dry_run_result() {
        let result = DryRunResult {
            would_succeed: true,
            error: None,
            compute_units_used: 1000,
            estimated_fee: 5000,
            logs: vec!["Program log: Success".to_string()],
            accounts_accessed: 3,
        };

        assert!(result.would_succeed);
        assert!(result.error.is_none());
        assert_eq!(result.compute_units_used, 1000);
        assert_eq!(result.logs.len(), 1);
    }
}
