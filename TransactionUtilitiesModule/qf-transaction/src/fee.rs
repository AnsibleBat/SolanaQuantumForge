use crate::{
    constants::*,
    errors::{TransactionError, TransactionResult},
    types::*,
    utils,
};
use qf_hybrid::CryptoMode;
use solana_client::{
    rpc_client::RpcClient,
    rpc_config::RpcSendTransactionConfig,
};
use solana_sdk::{
    commitment_config::CommitmentConfig,
    compute_budget::ComputeBudgetInstruction,
    instruction::Instruction,
    message::Message,
    transaction::Transaction,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone)]
pub struct FeeEstimator {
    rpc_client: Option<Arc<RpcClient>>,
    fee_cache: Arc<Mutex<HashMap<String, CachedFeeEstimate>>>,
    cache_duration: Duration,
    network_congestion_factor: f64,
}

#[derive(Debug, Clone)]
struct CachedFeeEstimate {
    estimate: FeeEstimate,
    cached_at: SystemTime,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NetworkFeeInfo {
    pub base_fee_per_signature: u64,
    pub recent_prioritization_fees: Vec<u64>,
    pub congestion_multiplier: f64,
    pub recommended_compute_unit_price: u64,
}

#[derive(Debug, Clone)]
pub struct FeeCalculationParams {
    pub crypto_mode: CryptoMode,
    pub signature_count: usize,
    pub instruction_count: usize,
    pub compute_units: u32,
    pub priority_level: BatchPriority,
    pub account_count: usize,
    pub data_size: usize,
}

impl FeeEstimator {
    pub fn new() -> Self {
        Self {
            rpc_client: None,
            fee_cache: Arc::new(Mutex::new(HashMap::new())),
            cache_duration: Duration::from_secs(30),
            network_congestion_factor: 1.0,
        }
    }

    pub fn with_rpc_client(rpc_url: &str) -> TransactionResult<Self> {
        let client = RpcClient::new_with_commitment(rpc_url, CommitmentConfig::confirmed());
        Ok(Self {
            rpc_client: Some(Arc::new(client)),
            fee_cache: Arc::new(Mutex::new(HashMap::new())),
            cache_duration: Duration::from_secs(30),
            network_congestion_factor: 1.0,
        })
    }

    pub fn with_cache_duration(mut self, duration: Duration) -> Self {
        self.cache_duration = duration;
        self
    }

    pub fn estimate_transaction_fee(
        &self,
        transaction: &QuantumTransaction,
    ) -> TransactionResult<FeeEstimate> {
        let params = self.extract_fee_params(transaction)?;
        self.estimate_fee_with_params(&params)
    }

    pub fn estimate_fee_with_params(
        &self,
        params: &FeeCalculationParams,
    ) -> TransactionResult<FeeEstimate> {
        let cache_key = self.generate_cache_key(params);
        
        if let Some(cached) = self.get_cached_estimate(&cache_key) {
            return Ok(cached);
        }

        let network_info = self.fetch_network_fee_info()?;
        let estimate = self.calculate_fee(params, &network_info)?;
        
        self.cache_estimate(cache_key, &estimate);
        Ok(estimate)
    }

    pub fn estimate_multisig_fee(
        &self,
        multisig_config: &MultiSigConfig,
        instruction_count: usize,
        compute_units: u32,
    ) -> TransactionResult<FeeEstimate> {
        let params = FeeCalculationParams {
            crypto_mode: CryptoMode::Hybrid,
            signature_count: multisig_config.threshold as usize,
            instruction_count,
            compute_units,
            priority_level: BatchPriority::Normal,
            account_count: multisig_config.signer_pubkeys.len(),
            data_size: self.estimate_multisig_data_size(multisig_config),
        };

        self.estimate_fee_with_params(&params)
    }

    pub fn estimate_batch_fee(
        &self,
        batch: &BatchTransaction,
    ) -> TransactionResult<FeeEstimate> {
        let mut total_fee = 0u64;
        let mut total_compute_units = 0u32;
        let mut confidence_sum = 0u32;

        for transaction in &batch.transactions {
            let individual_estimate = self.estimate_transaction_fee(transaction)?;
            total_fee += individual_estimate.total_fee;
            total_compute_units += individual_estimate.compute_unit_fee as u32;
            confidence_sum += individual_estimate.confidence as u32;
        }

        let batch_discount = self.calculate_batch_discount(batch.transactions.len());
        total_fee = ((total_fee as f64) * (1.0 - batch_discount)) as u64;

        Ok(FeeEstimate {
            base_fee: fee_constants::BASE_FEE,
            signature_fee: 0,
            compute_unit_fee: total_compute_units as u64,
            priority_fee: self.calculate_batch_priority_fee(total_fee, &batch.batch_metadata.priority),
            total_fee,
            confidence: (confidence_sum / batch.transactions.len() as u32) as u8,
            estimated_at: utils::generate_timestamp(),
        })
    }

    pub fn recommend_priority_fee(
        &self,
        target_confirmation_time: Duration,
        network_congestion: f64,
    ) -> TransactionResult<u64> {
        let base_priority = fee_constants::BASE_FEE;
        let congestion_multiplier = 1.0 + network_congestion;
        
        let time_multiplier = match target_confirmation_time.as_secs() {
            0..=10 => 5.0,
            11..=30 => 2.0,
            31..=60 => 1.5,
            _ => 1.0,
        };

        let priority_fee = (base_priority as f64 * congestion_multiplier * time_multiplier) as u64;
        Ok(priority_fee.min(fee_constants::MAX_PRIORITY_FEE))
    }

    pub fn create_compute_budget_instructions(
        &self,
        compute_units: u32,
        compute_unit_price: Option<u64>,
    ) -> Vec<Instruction> {
        let mut instructions = Vec::new();

        instructions.push(ComputeBudgetInstruction::set_compute_unit_limit(compute_units));

        if let Some(price) = compute_unit_price {
            instructions.push(ComputeBudgetInstruction::set_compute_unit_price(price));
        }

        instructions
    }

    pub fn estimate_confirmation_time(
        &self,
        fee: u64,
        priority_level: BatchPriority,
    ) -> Duration {
        let base_time = Duration::from_secs(30);
        let congestion_factor = self.network_congestion_factor;
        
        let priority_multiplier = match priority_level {
            BatchPriority::Low => 2.0,
            BatchPriority::Normal => 1.0,
            BatchPriority::High => 0.5,
            BatchPriority::Critical => 0.2,
        };

        let fee_factor = if fee > fee_constants::BASE_FEE * 2 { 0.8 } else { 1.2 };
        
        let total_multiplier = congestion_factor * priority_multiplier * fee_factor;
        Duration::from_secs((base_time.as_secs() as f64 * total_multiplier) as u64)
    }

    fn extract_fee_params(&self, transaction: &QuantumTransaction) -> TransactionResult<FeeCalculationParams> {
        Ok(FeeCalculationParams {
            crypto_mode: transaction.metadata.crypto_mode,
            signature_count: transaction.quantum_signatures.len().max(1),
            instruction_count: transaction.transaction.message.instructions.len(),
            compute_units: transaction.metadata.estimated_compute_units,
            priority_level: BatchPriority::Normal,
            account_count: transaction.transaction.message.account_keys.len(),
            data_size: self.calculate_transaction_data_size(transaction)?,
        })
    }

    fn calculate_transaction_data_size(&self, transaction: &QuantumTransaction) -> TransactionResult<usize> {
        let serialized = borsh::to_vec(transaction)
            .map_err(|e| TransactionError::serialization_error(e.to_string()))?;
        Ok(serialized.len())
    }

    fn fetch_network_fee_info(&self) -> TransactionResult<NetworkFeeInfo> {
        if let Some(client) = &self.rpc_client {
            let recent_fees = client
                .get_recent_prioritization_fees(&[])
                .map_err(|e| TransactionError::network_error(e.to_string()))?;

            let prioritization_fees: Vec<u64> = recent_fees
                .into_iter()
                .map(|fee_info| fee_info.prioritization_fee)
                .collect();

            let avg_priority_fee = if prioritization_fees.is_empty() {
                0
            } else {
                prioritization_fees.iter().sum::<u64>() / prioritization_fees.len() as u64
            };

            let congestion_multiplier = self.calculate_congestion_multiplier(&prioritization_fees);

            Ok(NetworkFeeInfo {
                base_fee_per_signature: fee_constants::FEE_PER_SIGNATURE,
                recent_prioritization_fees: prioritization_fees,
                congestion_multiplier,
                recommended_compute_unit_price: avg_priority_fee,
            })
        } else {
            Ok(NetworkFeeInfo {
                base_fee_per_signature: fee_constants::FEE_PER_SIGNATURE,
                recent_prioritization_fees: vec![],
                congestion_multiplier: 1.0,
                recommended_compute_unit_price: 0,
            })
        }
    }

    fn calculate_fee(
        &self,
        params: &FeeCalculationParams,
        network_info: &NetworkFeeInfo,
    ) -> TransactionResult<FeeEstimate> {
        let base_fee = fee_constants::BASE_FEE;
        
        let signature_fee = self.calculate_signature_fee(params, network_info);
        let compute_unit_fee = self.calculate_compute_unit_fee(params, network_info);
        let priority_fee = self.calculate_priority_fee(params, network_info);
        
        let total_fee = base_fee + signature_fee + compute_unit_fee + priority_fee;

        let confidence = self.calculate_confidence(network_info);

        Ok(FeeEstimate {
            base_fee,
            signature_fee,
            compute_unit_fee,
            priority_fee,
            total_fee,
            confidence,
            estimated_at: utils::generate_timestamp(),
        })
    }

    fn calculate_signature_fee(&self, params: &FeeCalculationParams, network_info: &NetworkFeeInfo) -> u64 {
        let base_signature_fee = network_info.base_fee_per_signature * params.signature_count as u64;
        
        let crypto_multiplier = match params.crypto_mode {
            CryptoMode::Classical => 1.0,
            CryptoMode::PostQuantum => 1.2,
            CryptoMode::Hybrid => 1.5,
        };

        (base_signature_fee as f64 * crypto_multiplier * network_info.congestion_multiplier) as u64
    }

    fn calculate_compute_unit_fee(&self, params: &FeeCalculationParams, network_info: &NetworkFeeInfo) -> u64 {
        let base_cu_fee = params.compute_units as u64 * fee_constants::FEE_PER_COMPUTE_UNIT;
        let priority_cu_fee = params.compute_units as u64 * network_info.recommended_compute_unit_price;
        
        base_cu_fee + priority_cu_fee
    }

    fn calculate_priority_fee(&self, params: &FeeCalculationParams, network_info: &NetworkFeeInfo) -> u64 {
        let base_priority = match params.priority_level {
            BatchPriority::Low => 0,
            BatchPriority::Normal => fee_constants::BASE_FEE / 4,
            BatchPriority::High => fee_constants::BASE_FEE / 2,
            BatchPriority::Critical => fee_constants::BASE_FEE,
        };

        (base_priority as f64 * network_info.congestion_multiplier) as u64
    }

    fn calculate_congestion_multiplier(&self, priority_fees: &[u64]) -> f64 {
        if priority_fees.is_empty() {
            return 1.0;
        }

        let avg_fee = priority_fees.iter().sum::<u64>() as f64 / priority_fees.len() as f64;
        let baseline_fee = fee_constants::BASE_FEE as f64;
        
        1.0 + (avg_fee / baseline_fee).min(3.0)
    }

    fn calculate_confidence(&self, network_info: &NetworkFeeInfo) -> u8 {
        let base_confidence = if self.rpc_client.is_some() { 85 } else { 60 };
        
        let fee_data_quality = if network_info.recent_prioritization_fees.len() >= 10 {
            10
        } else {
            network_info.recent_prioritization_fees.len() as u8
        };

        (base_confidence + fee_data_quality).min(100)
    }

    fn estimate_multisig_data_size(&self, config: &MultiSigConfig) -> usize {
        let base_size = std::mem::size_of::<MultiSigConfig>();
        let pubkey_size: usize = config.signer_pubkeys.iter()
            .map(|pk| pk.key_data.len())
            .sum();
        
        base_size + pubkey_size + (config.threshold as usize * signature_sizes::DILITHIUM3)
    }

    fn calculate_batch_discount(&self, batch_size: usize) -> f64 {
        match batch_size {
            1..=5 => 0.0,
            6..=20 => 0.05,
            21..=50 => 0.10,
            51..=100 => 0.15,
            _ => 0.20,
        }
    }

    fn calculate_batch_priority_fee(&self, total_fee: u64, priority: &BatchPriority) -> u64 {
        let multiplier = match priority {
            BatchPriority::Low => 0.5,
            BatchPriority::Normal => 1.0,
            BatchPriority::High => 2.0,
            BatchPriority::Critical => 5.0,
        };

        ((total_fee as f64) * 0.1 * multiplier) as u64
    }

    fn generate_cache_key(&self, params: &FeeCalculationParams) -> String {
        format!(
            "{:?}_{}_{}_{}_{}",
            params.crypto_mode,
            params.signature_count,
            params.instruction_count,
            params.compute_units,
            params.priority_level as u8
        )
    }

    fn get_cached_estimate(&self, cache_key: &str) -> Option<FeeEstimate> {
        let cache = self.fee_cache.lock().ok()?;
        let cached = cache.get(cache_key)?;
        
        if cached.cached_at.elapsed().ok()? < self.cache_duration {
            Some(cached.estimate.clone())
        } else {
            None
        }
    }

    fn cache_estimate(&self, cache_key: String, estimate: &FeeEstimate) {
        if let Ok(mut cache) = self.fee_cache.lock() {
            cache.insert(cache_key, CachedFeeEstimate {
                estimate: estimate.clone(),
                cached_at: SystemTime::now(),
            });

            if cache.len() > 1000 {
                let cutoff = SystemTime::now() - self.cache_duration * 2;
                cache.retain(|_, cached| cached.cached_at > cutoff);
            }
        }
    }
}

impl Default for FeeEstimator {
    fn default() -> Self {
        Self::new()
    }
}

pub fn estimate_quantum_signature_overhead(algorithm: SignatureAlgorithm) -> u64 {
    let classical_fee = fee_constants::FEE_PER_SIGNATURE;
    let size_ratio = algorithm.signature_size() as f64 / signature_sizes::ED25519 as f64;
    
    (classical_fee as f64 * size_ratio * 1.1) as u64
}

pub fn calculate_optimal_compute_unit_limit(
    base_compute_units: u32,
    crypto_mode: CryptoMode,
    safety_margin: f64,
) -> u32 {
    let mode_multiplier = match crypto_mode {
        CryptoMode::Classical => 1.0,
        CryptoMode::PostQuantum => 1.3,
        CryptoMode::Hybrid => 1.5,
    };

    let optimal_limit = (base_compute_units as f64 * mode_multiplier * (1.0 + safety_margin)) as u32;
    optimal_limit.min(MAX_COMPUTE_UNITS)
}

pub fn estimate_network_congestion(recent_fees: &[u64]) -> f64 {
    if recent_fees.is_empty() {
        return 0.0;
    }

    let avg_fee = recent_fees.iter().sum::<u64>() as f64 / recent_fees.len() as f64;
    let baseline = fee_constants::BASE_FEE as f64;
    
    ((avg_fee - baseline) / baseline).max(0.0).min(2.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fee_estimator_creation() {
        let estimator = FeeEstimator::new();
        assert!(estimator.rpc_client.is_none());
    }

    #[test]
    fn test_fee_calculation_params() {
        let params = FeeCalculationParams {
            crypto_mode: CryptoMode::Classical,
            signature_count: 1,
            instruction_count: 2,
            compute_units: 5000,
            priority_level: BatchPriority::Normal,
            account_count: 3,
            data_size: 100,
        };

        let estimator = FeeEstimator::new();
        let network_info = NetworkFeeInfo {
            base_fee_per_signature: 5000,
            recent_prioritization_fees: vec![],
            congestion_multiplier: 1.0,
            recommended_compute_unit_price: 0,
        };

        let estimate = estimator.calculate_fee(&params, &network_info).unwrap();
        assert!(estimate.total_fee > 0);
    }

    #[test]
    fn test_quantum_signature_overhead() {
        let ed25519_overhead = estimate_quantum_signature_overhead(SignatureAlgorithm::Ed25519);
        let dilithium3_overhead = estimate_quantum_signature_overhead(SignatureAlgorithm::Dilithium3);
        
        assert!(dilithium3_overhead > ed25519_overhead);
    }

    #[test]
    fn test_compute_unit_limit_calculation() {
        let base_cu = 5000;
        let classical_limit = calculate_optimal_compute_unit_limit(base_cu, CryptoMode::Classical, 0.1);
        let pq_limit = calculate_optimal_compute_unit_limit(base_cu, CryptoMode::PostQuantum, 0.1);
        
        assert!(pq_limit > classical_limit);
        assert!(pq_limit <= MAX_COMPUTE_UNITS);
    }

    #[test]
    fn test_network_congestion_estimation() {
        let low_fees = vec![5000, 5100, 4900];
        let high_fees = vec![15000, 20000, 18000];
        
        let low_congestion = estimate_network_congestion(&low_fees);
        let high_congestion = estimate_network_congestion(&high_fees);
        
        assert!(high_congestion > low_congestion);
        assert!(low_congestion >= 0.0);
        assert!(high_congestion <= 2.0);
    }

    #[test]
    fn test_batch_discount_calculation() {
        let estimator = FeeEstimator::new();
        
        let small_discount = estimator.calculate_batch_discount(3);
        let large_discount = estimator.calculate_batch_discount(150);
        
        assert_eq!(small_discount, 0.0);
        assert!(large_discount > 0.0);
        assert!(large_discount <= 0.20);
    }

    #[test]
    fn test_cache_functionality() {
        let estimator = FeeEstimator::new();
        let cache_key = "test_key".to_string();
        let estimate = FeeEstimate {
            base_fee: 5000,
            signature_fee: 5000,
            compute_unit_fee: 1000,
            priority_fee: 0,
            total_fee: 11000,
            confidence: 85,
            estimated_at: utils::generate_timestamp(),
        };

        estimator.cache_estimate(cache_key.clone(), &estimate);
        let cached = estimator.get_cached_estimate(&cache_key);
        
        assert!(cached.is_some());
        assert_eq!(cached.unwrap().total_fee, estimate.total_fee);
    }

    #[test]
    fn test_priority_fee_recommendation() {
        let estimator = FeeEstimator::new();
        
        let urgent_fee = estimator.recommend_priority_fee(
            Duration::from_secs(5),
            0.5
        ).unwrap();
        
        let normal_fee = estimator.recommend_priority_fee(
            Duration::from_secs(60),
            0.5
        ).unwrap();
        
        assert!(urgent_fee > normal_fee);
        assert!(urgent_fee <= fee_constants::MAX_PRIORITY_FEE);
    }
}
