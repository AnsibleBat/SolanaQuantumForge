use anyhow::Result;
use clap::Args;
use colored::*;
use qf_transaction::{
    serialize::QuantumSerializable,
    types::*,
};
use qf_transaction_client::{
    submit::{TransactionSubmitter, RetryConfig, SimulationConfig},
    QuantumTransactionClient,
};
use std::path::PathBuf;
use std::time::Duration;

use crate::{config::CliConfig, utils::*};

#[derive(Args)]
pub struct SubmitCommand {
    #[arg(short, long)]
    transaction: PathBuf,

    #[arg(long)]
    simulate_first: bool,

    #[arg(long)]
    skip_confirmation: bool,

    #[arg(long, default_value = "30")]
    timeout: u64,

    #[arg(long, default_value = "3")]
    max_retries: usize,

    #[arg(long)]
    priority_fee: Option<u64>,

    #[arg(long)]
    compute_unit_limit: Option<u32>,

    #[arg(long)]
    dry_run: bool,
}

impl SubmitCommand {
    pub async fn execute(&self, config: &CliConfig) -> Result<()> {
        validate_file_exists(&self.transaction)?;

        println!("Loading transaction from: {}", self.transaction.display().cyan());

        let transaction_data = std::fs::read(&self.transaction)?;
        let quantum_transaction = QuantumTransaction::deserialize_quantum(
            &transaction_data,
            qf_transaction::serialize::SerializationFormat::Json,
        )?;

        print_transaction_summary(&quantum_transaction);

        let client = QuantumTransactionClient::new(&config.rpc_url)
            .with_commitment(config.get_commitment())
            .with_timeout(Duration::from_secs(self.timeout));

        if self.dry_run {
            return self.perform_dry_run(&client, &quantum_transaction).await;
        }

        let retry_config = RetryConfig {
            max_retries: self.max_retries,
            initial_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(10),
            backoff_multiplier: 2.0,
        };

        let simulation_config = SimulationConfig {
            enable_simulation: self.simulate_first,
            sig_verify: true,
            replace_recent_blockhash: true,
            include_accounts: false,
        };

        let submitter = TransactionSubmitter::new(client)
            .with_retry_config(retry_config)
            .with_simulation_config(simulation_config);

        println!("\n{}", "Submitting transaction...".bold());

        let start_time = std::time::Instant::now();

        let result = if self.skip_confirmation {
            submitter.submit_with_retry(&quantum_transaction).await?
        } else {
            submitter.submit_and_confirm_with_retry(
                &quantum_transaction,
                Duration::from_secs(self.timeout),
            ).await?
        };

        let total_time = start_time.elapsed();

        println!("{} Transaction submitted successfully!", "✓".green().bold());
        println!("  Signature: {}", result.signature.to_string().green());
        println!("  Submission Time: {}", format_duration(result.submission_time).blue());
        
        if let Some(confirmation_time) = result.confirmation_time {
            println!("  Confirmation Time: {}", format_duration(confirmation_time).blue());
        }
        
        println!("  Total Time: {}", format_duration(total_time).blue());
        println!("  Retry Count: {}", result.retry_count.to_string().yellow());

        if let Some(sim_result) = result.simulation_result {
            println!("\n{}", "Simulation Results:".bold());
            if let Some(units) = sim_result.units_consumed {
                println!("  Compute Units Used: {}", format_compute_units(units as u32).green());
            }
            if let Some(logs) = sim_result.logs {
                if !logs.is_empty() {
                    println!("  Logs:");
                    for log in logs.iter().take(5) {
                        println!("    {}", log.dimmed());
                    }
                    if logs.len() > 5 {
                        println!("    ... and {} more logs", logs.len() - 5);
                    }
                }
            }
        }

        println!("\n{} View transaction: https://explorer.solana.com/tx/{}?cluster=devnet", 
            "🔗".blue(), result.signature);

        Ok(())
    }

    async fn perform_dry_run(
        &self,
        client: &QuantumTransactionClient,
        transaction: &QuantumTransaction,
    ) -> Result<()> {
        println!("\n{}", "Performing dry run...".bold().yellow());

        let dry_run_result = qf_transaction_client::submit::dry_run_transaction(
            client,
            transaction,
        ).await?;

        let status = if dry_run_result.would_succeed {
            "WOULD SUCCEED".green().bold()
        } else {
            "WOULD FAIL".red().bold()
        };

        println!("  Status: {}", status);
        println!("  Estimated Fee: {}", format_lamports(dry_run_result.estimated_fee).green());
        println!("  Compute Units: {}", format_compute_units(dry_run_result.compute_units_used as u32).blue());
        println!("  Accounts Accessed: {}", dry_run_result.accounts_accessed.to_string().yellow());

        if let Some(error) = dry_run_result.error {
            println!("  Error: {}", error.red());
        }

        if !dry_run_result.logs.is_empty() {
            println!("  Logs:");
            for log in dry_run_result.logs.iter().take(10) {
                println!("    {}", log.dimmed());
            }
            if dry_run_result.logs.len() > 10 {
                println!("    ... and {} more logs", dry_run_result.logs.len() - 10);
            }
        }

        if dry_run_result.would_succeed {
            println!("\n{} Transaction would succeed if submitted", "✓".green());
        } else {
            println!("\n{} Transaction would fail if submitted", "✗".red());
        }

        Ok(())
    }
}
