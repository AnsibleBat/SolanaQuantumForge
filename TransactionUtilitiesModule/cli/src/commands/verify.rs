use anyhow::Result;
use clap::Args;
use colored::*;
use qf_transaction::{
    serialize::QuantumSerializable,
    types::*,
    verify::{TransactionVerifier, verify_transaction_offline},
};
use std::path::PathBuf;

use crate::{config::CliConfig, utils::*};

#[derive(Args)]
pub struct VerifyCommand {
    #[arg(short, long)]
    transaction: PathBuf,

    #[arg(long)]
    offline: bool,

    #[arg(long)]
    check_replay: bool,

    #[arg(long, default_value = "3600")]
    max_age: u64,

    #[arg(long)]
    expected_hash: Option<String>,

    #[arg(long)]
    verbose: bool,
}

impl VerifyCommand {
    pub async fn execute(&self, config: &CliConfig) -> Result<()> {
        validate_file_exists(&self.transaction)?;

        println!("Loading transaction from: {}", self.transaction.display().cyan());

        let transaction_data = std::fs::read(&self.transaction)?;
        let quantum_transaction = QuantumTransaction::deserialize_quantum(
            &transaction_data,
            qf_transaction::serialize::SerializationFormat::Json,
        )?;

        if self.verbose {
            print_transaction_summary(&quantum_transaction);
            println!();
        }

        println!("{}", "Verifying transaction...".bold());

        let verification_result = if self.offline {
            self.verify_offline(config, &quantum_transaction).await?
        } else {
            self.verify_online(config, &quantum_transaction).await?
        };

        print_verification_result(&verification_result);

        if let Some(expected_hash_str) = &self.expected_hash {
            println!("\n{}", "Checking transaction hash...".bold());
            let expected_hash = hex::decode(expected_hash_str)?;
            if expected_hash.len() != 32 {
                return Err(anyhow::anyhow!("Invalid hash length: expected 32 bytes"));
            }

            let mut hash_array = [0u8; 32];
            hash_array.copy_from_slice(&expected_hash);

            let calculated_hash = qf_transaction::utils::calculate_transaction_hash(&quantum_transaction)?;
            
            if calculated_hash == hash_array {
                println!("{} Transaction hash matches expected value", "✓".green());
                println!("  Hash: {}", hex::encode(calculated_hash).green());
            } else {
                println!("{} Transaction hash does not match expected value", "✗".red());
                println!("  Expected: {}", hex::encode(hash_array).yellow());
                println!("  Calculated: {}", hex::encode(calculated_hash).red());
            }
        }

        if verification_result.is_valid {
            println!("\n{} Transaction verification passed", "✓".green().bold());
        } else {
            println!("\n{} Transaction verification failed", "✗".red().bold());
            std::process::exit(1);
        }

        Ok(())
    }

    async fn verify_offline(
        &self,
        config: &CliConfig,
        transaction: &QuantumTransaction,
    ) -> Result<VerificationResult> {
        println!("  Mode: {}", "Offline".yellow());

        let is_valid = verify_transaction_offline(transaction, &config.hybrid_config)?;

        Ok(VerificationResult {
            is_valid,
            details: VerificationDetails {
                signatures_verified: if is_valid { transaction.quantum_signatures.len() } else { 0 },
                signatures_failed: if is_valid { 0 } else { transaction.quantum_signatures.len() },
                compute_units_used: 0,
                errors: if is_valid { Vec::new() } else { vec!["Offline verification failed".to_string()] },
                metadata: std::collections::HashMap::new(),
            },
            verified_at: qf_transaction::utils::generate_timestamp(),
        })
    }

    async fn verify_online(
        &self,
        config: &CliConfig,
        transaction: &QuantumTransaction,
    ) -> Result<VerificationResult> {
        println!("  Mode: {}", "Online".cyan());

        let mut verifier = TransactionVerifier::new(&config.hybrid_config)
            .with_replay_protection(self.check_replay)
            .with_max_age(self.max_age);

        verifier.verify_transaction(transaction).await
            .map_err(|e| anyhow::anyhow!("Verification failed: {}", e))
    }
}
