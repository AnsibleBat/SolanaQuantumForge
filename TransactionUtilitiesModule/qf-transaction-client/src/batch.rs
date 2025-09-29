use crate::{ClientError, ClientResult, QuantumTransactionClient};
use futures::{stream, StreamExt};
use qf_transaction::types::*;
use solana_sdk::signature::Signature;
use std::time::{Duration, Instant};
use tokio::time::sleep;

pub struct BatchProcessor {
    client: QuantumTransactionClient,
    batch_size: usize,
    delay_between_batches: Duration,
    max_retries: usize,
    retry_delay: Duration,
}

#[derive(Debug, Clone)]
pub struct BatchResult {
    pub total_transactions: usize,
    pub successful_transactions: usize,
    pub failed_transactions: usize,
    pub signatures: Vec<Option<Signature>>,
    pub errors: Vec<Option<ClientError>>,
    pub processing_time: Duration,
    pub throughput_tps: f64,
}

#[derive(Debug, Clone)]
pub struct BatchConfig {
    pub batch_size: usize,
    pub delay_between_batches: Duration,
    pub max_retries: usize,
    pub retry_delay: Duration,
    pub parallel_submissions: usize,
    pub confirmation_timeout: Duration,
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self {
            batch_size: 100,
            delay_between_batches: Duration::from_millis(100),
            max_retries: 3,
            retry_delay: Duration::from_millis(500),
            parallel_submissions: 10,
            confirmation_timeout: Duration::from_secs(30),
        }
    }
}

impl BatchProcessor {
    pub fn new(client: QuantumTransactionClient) -> Self {
        Self {
            client,
            batch_size: 100,
            delay_between_batches: Duration::from_millis(100),
            max_retries: 3,
            retry_delay: Duration::from_millis(500),
        }
    }

    pub fn with_config(client: QuantumTransactionClient, config: &BatchConfig) -> Self {
        Self {
            client,
            batch_size: config.batch_size,
            delay_between_batches: config.delay_between_batches,
            max_retries: config.max_retries,
            retry_delay: config.retry_delay,
        }
    }

    pub async fn process_batch(
        &self,
        transactions: &[QuantumTransaction],
    ) -> ClientResult<BatchResult> {
        let start_time = Instant::now();
        let total_count = transactions.len();
        
        let mut signatures = vec![None; total_count];
        let mut errors = vec![None; total_count];
        let mut successful_count = 0;

        for (batch_index, batch) in transactions.chunks(self.batch_size).enumerate() {
            if batch_index > 0 {
                sleep(self.delay_between_batches).await;
            }

            let batch_results = self.process_single_batch(batch).await;
            
            for (i, result) in batch_results.into_iter().enumerate() {
                let global_index = batch_index * self.batch_size + i;
                match result {
                    Ok(signature) => {
                        signatures[global_index] = Some(signature);
                        successful_count += 1;
                    }
                    Err(error) => {
                        errors[global_index] = Some(error);
                    }
                }
            }
        }

        let processing_time = start_time.elapsed();
        let throughput_tps = if processing_time.as_secs_f64() > 0.0 {
            successful_count as f64 / processing_time.as_secs_f64()
        } else {
            0.0
        };

        Ok(BatchResult {
            total_transactions: total_count,
            successful_transactions: successful_count,
            failed_transactions: total_count - successful_count,
            signatures,
            errors,
            processing_time,
            throughput_tps,
        })
    }

    pub async fn process_with_confirmation(
        &self,
        transactions: &[QuantumTransaction],
        confirmation_timeout: Duration,
    ) -> ClientResult<BatchResult> {
        let submission_result = self.process_batch(transactions).await?;
        
        let mut confirmed_signatures = vec![None; submission_result.signatures.len()];
        let mut confirmation_errors = vec![None; submission_result.signatures.len()];
        let mut confirmed_count = 0;

        let signatures_to_confirm: Vec<_> = submission_result.signatures
            .iter()
            .enumerate()
            .filter_map(|(i, sig)| sig.as_ref().map(|s| (i, *s)))
            .collect();

        let confirmation_futures = signatures_to_confirm.into_iter().map(|(index, signature)| {
            let client = &self.client;
            async move {
                match client.confirm_transaction(&signature, Some(confirmation_timeout)).await {
                    Ok(true) => (index, Ok(signature)),
                    Ok(false) => (index, Err(ClientError::ConfirmationTimeout)),
                    Err(e) => (index, Err(e)),
                }
            }
        });

        let confirmation_results: Vec<_> = stream::iter(confirmation_futures)
            .buffer_unordered(10)
            .collect()
            .await;

        for (index, result) in confirmation_results {
            match result {
                Ok(signature) => {
                    confirmed_signatures[index] = Some(signature);
                    confirmed_count += 1;
                }
                Err(error) => {
                    confirmation_errors[index] = Some(error);
                }
            }
        }

        Ok(BatchResult {
            total_transactions: submission_result.total_transactions,
            successful_transactions: confirmed_count,
            failed_transactions: submission_result.total_transactions - confirmed_count,
            signatures: confirmed_signatures,
            errors: confirmation_errors,
            processing_time: submission_result.processing_time,
            throughput_tps: if submission_result.processing_time.as_secs_f64() > 0.0 {
                confirmed_count as f64 / submission_result.processing_time.as_secs_f64()
            } else {
                0.0
            },
        })
    }

    async fn process_single_batch(
        &self,
        batch: &[QuantumTransaction],
    ) -> Vec<ClientResult<Signature>> {
        let submission_futures = batch.iter().map(|tx| {
            let client = &self.client;
            async move {
                self.submit_with_retry(client, tx).await
            }
        });

        stream::iter(submission_futures)
            .buffer_unordered(10)
            .collect()
            .await
    }

    async fn submit_with_retry(
        &self,
        client: &QuantumTransactionClient,
        transaction: &QuantumTransaction,
    ) -> ClientResult<Signature> {
        let mut last_error = None;

        for attempt in 0..=self.max_retries {
            if attempt > 0 {
                sleep(self.retry_delay).await;
            }

            match client.submit_quantum_transaction(transaction).await {
                Ok(signature) => return Ok(signature),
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

    fn is_retryable_error(&self, error: &ClientError) -> bool {
        match error {
            ClientError::Rpc(_) => true,
            ClientError::Timeout { .. } => true,
            ClientError::ConfirmationTimeout => true,
            _ => false,
        }
    }
}

pub async fn benchmark_transaction_throughput(
    client: &QuantumTransactionClient,
    transactions: &[QuantumTransaction],
    target_tps: u32,
) -> ClientResult<BatchResult> {
    let batch_size = (target_tps as usize).min(100);
    let delay_between_transactions = Duration::from_millis(1000 / target_tps as u64);
    
    let start_time = Instant::now();
    let mut signatures = vec![None; transactions.len()];
    let mut errors = vec![None; transactions.len()];
    let mut successful_count = 0;

    for (i, transaction) in transactions.iter().enumerate() {
        if i > 0 {
            sleep(delay_between_transactions).await;
        }

        match client.submit_quantum_transaction(transaction).await {
            Ok(signature) => {
                signatures[i] = Some(signature);
                successful_count += 1;
            }
            Err(error) => {
                errors[i] = Some(error);
            }
        }
    }

    let processing_time = start_time.elapsed();
    let actual_tps = if processing_time.as_secs_f64() > 0.0 {
        successful_count as f64 / processing_time.as_secs_f64()
    } else {
        0.0
    };

    Ok(BatchResult {
        total_transactions: transactions.len(),
        successful_transactions: successful_count,
        failed_transactions: transactions.len() - successful_count,
        signatures,
        errors,
        processing_time,
        throughput_tps: actual_tps,
    })
}

pub async fn simulate_batch_transactions(
    client: &QuantumTransactionClient,
    transactions: &[QuantumTransaction],
) -> ClientResult<Vec<ClientResult<solana_client::rpc_response::RpcSimulateTransactionResult>>> {
    let simulation_futures = transactions.iter().map(|tx| {
        client.simulate_quantum_transaction(tx)
    });

    let results = stream::iter(simulation_futures)
        .buffer_unordered(10)
        .collect()
        .await;

    Ok(results)
}

pub fn calculate_batch_statistics(results: &[BatchResult]) -> BatchStatistics {
    if results.is_empty() {
        return BatchStatistics::default();
    }

    let total_transactions: usize = results.iter().map(|r| r.total_transactions).sum();
    let total_successful: usize = results.iter().map(|r| r.successful_transactions).sum();
    let total_failed: usize = results.iter().map(|r| r.failed_transactions).sum();
    
    let total_processing_time: Duration = results.iter().map(|r| r.processing_time).sum();
    let average_processing_time = total_processing_time / results.len() as u32;
    
    let throughputs: Vec<f64> = results.iter().map(|r| r.throughput_tps).collect();
    let average_tps = throughputs.iter().sum::<f64>() / throughputs.len() as f64;
    let max_tps = throughputs.iter().fold(0.0, |a, &b| a.max(b));
    let min_tps = throughputs.iter().fold(f64::INFINITY, |a, &b| a.min(b));

    BatchStatistics {
        total_batches: results.len(),
        total_transactions,
        total_successful,
        total_failed,
        success_rate: if total_transactions > 0 {
            total_successful as f64 / total_transactions as f64
        } else {
            0.0
        },
        average_processing_time,
        total_processing_time,
        average_tps,
        max_tps,
        min_tps,
    }
}

#[derive(Debug, Clone)]
pub struct BatchStatistics {
    pub total_batches: usize,
    pub total_transactions: usize,
    pub total_successful: usize,
    pub total_failed: usize,
    pub success_rate: f64,
    pub average_processing_time: Duration,
    pub total_processing_time: Duration,
    pub average_tps: f64,
    pub max_tps: f64,
    pub min_tps: f64,
}

impl Default for BatchStatistics {
    fn default() -> Self {
        Self {
            total_batches: 0,
            total_transactions: 0,
            total_successful: 0,
            total_failed: 0,
            success_rate: 0.0,
            average_processing_time: Duration::ZERO,
            total_processing_time: Duration::ZERO,
            average_tps: 0.0,
            max_tps: 0.0,
            min_tps: 0.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_hybrid::CryptoMode;
    use solana_sdk::transaction::Transaction;

    #[test]
    fn test_batch_config_default() {
        let config = BatchConfig::default();
        assert_eq!(config.batch_size, 100);
        assert_eq!(config.max_retries, 3);
        assert_eq!(config.parallel_submissions, 10);
    }

    #[test]
    fn test_batch_statistics_default() {
        let stats = BatchStatistics::default();
        assert_eq!(stats.total_batches, 0);
        assert_eq!(stats.success_rate, 0.0);
        assert_eq!(stats.average_tps, 0.0);
    }

    #[test]
    fn test_calculate_batch_statistics() {
        let results = vec![
            BatchResult {
                total_transactions: 100,
                successful_transactions: 95,
                failed_transactions: 5,
                signatures: vec![],
                errors: vec![],
                processing_time: Duration::from_secs(10),
                throughput_tps: 9.5,
            },
            BatchResult {
                total_transactions: 100,
                successful_transactions: 98,
                failed_transactions: 2,
                signatures: vec![],
                errors: vec![],
                processing_time: Duration::from_secs(8),
                throughput_tps: 12.25,
            },
        ];

        let stats = calculate_batch_statistics(&results);
        assert_eq!(stats.total_batches, 2);
        assert_eq!(stats.total_transactions, 200);
        assert_eq!(stats.total_successful, 193);
        assert_eq!(stats.total_failed, 7);
        assert!((stats.success_rate - 0.965).abs() < 0.001);
    }
}
