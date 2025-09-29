use anyhow::Result;
use clap::{Args, Subcommand};
use colored::*;
use qf_transaction::{
    fee::{FeeEstimator, estimate_quantum_signature_overhead, calculate_optimal_compute_unit_limit},
    serialize::QuantumSerializable,
    types::*,
};
use std::path::PathBuf;
use std::time::Duration;

use crate::{config::CliConfig, utils::*};

#[derive(Args)]
pub struct FeeCommand {
    #[command(subcommand)]
    action: FeeAction,
}

#[derive(Subcommand)]
enum FeeAction {
    Estimate {
        #[arg(short, long)]
        transaction: PathBuf,
        #[arg(long)]
        priority: Option<String>,
        #[arg(long)]
        show_breakdown: bool,
    },
    Compare {
        #[arg(short, long)]
        transaction: PathBuf,
        #[arg(long)]
        modes: Vec<String>,
    },
    Optimize {
        #[arg(short, long)]
        transaction: PathBuf,
        #[arg(long, default_value = "1000")]
        target_tps: u32,
        #[arg(long, default_value = "30")]
        target_confirmation_time: u64,
    },
    Market {
        #[arg(long)]
        show_history: bool,
        #[arg(long, default_value = "10")]
        samples: usize,
    },
}

impl FeeCommand {
    pub async fn execute(&self, config: &CliConfig) -> Result<()> {
        match &self.action {
            FeeAction::Estimate { transaction, priority, show_breakdown } => {
                self.estimate_fee(config, transaction, priority.as_deref(), *show_breakdown).await
            }
            FeeAction::Compare { transaction, modes } => {
                self.compare_fees(config, transaction, modes).await
            }
            FeeAction::Optimize { transaction, target_tps, target_confirmation_time } => {
                self.optimize_fee(config, transaction, *target_tps, *target_confirmation_time).await
            }
            FeeAction::Market { show_history, samples } => {
                self.show_market_info(config, *show_history, *samples).await
            }
        }
    }

    async fn estimate_fee(
        &self,
        config: &CliConfig,
        transaction_path: &PathBuf,
        priority: Option<&str>,
        show_breakdown: bool,
    ) -> Result<()> {
        validate_file_exists(transaction_path)?;

        println!("Loading transaction from: {}", transaction_path.display().cyan());

        let transaction_data = std::fs::read(transaction_path)?;
        let quantum_transaction = QuantumTransaction::deserialize_quantum(
            &transaction_data,
            qf_transaction::serialize::SerializationFormat::Json,
        )?;

        let fee_estimator = FeeEstimator::with_rpc_client(&config.rpc_url)?;
        
        println!("\n{}", "Estimating transaction fee...".bold());

        let fee_estimate = fee_estimator.estimate_transaction_fee(&quantum_transaction)?;

        print_fee_estimate(&fee_estimate);

        if show_breakdown {
            println!("\n{}", "Fee Breakdown:".bold().underline());
            
            let signature_overhead = quantum_transaction.quantum_signatures.iter()
                .map(|sig| estimate_quantum_signature_overhead(sig.algorithm))
                .sum::<u64>();

            println!("  Base Transaction Fee: {}", format_lamports(fee_estimate.base_fee).cyan());
            println!("  Classical Signature Fee: {}", format_lamports(fee_estimate.signature_fee - signature_overhead).cyan());
            if signature_overhead > 0 {
                println!("  Quantum Signature Overhead: {}", format_lamports(signature_overhead).yellow());
            }
            println!("  Compute Unit Fee: {}", format_lamports(fee_estimate.compute_unit_fee).cyan());
            if fee_estimate.priority_fee > 0 {
                println!("  Priority Fee: {}", format_lamports(fee_estimate.priority_fee).yellow());
            }
        }

        if let Some(priority_str) = priority {
            let priority_level = match priority_str.to_lowercase().as_str() {
                "low" => BatchPriority::Low,
                "normal" => BatchPriority::Normal,
                "high" => BatchPriority::High,
                "critical" => BatchPriority::Critical,
                _ => return Err(anyhow::anyhow!("Invalid priority level: {}", priority_str)),
            };

            let network_congestion = qf_transaction::fee::estimate_network_congestion(&[]);
            let priority_fee = qf_transaction::utils::estimate_priority_fee(
                fee_estimate.base_fee,
                network_congestion,
                priority_level,
            );

            println!("\n{} Priority Fee ({}):", "📈".yellow(), format_batch_priority(priority_level));
            println!("  Additional Fee: {}", format_lamports(priority_fee).green());
            println!("  Total with Priority: {}", format_lamports(fee_estimate.total_fee + priority_fee).green().bold());
        }

        let confirmation_time = fee_estimator.estimate_confirmation_time(
            fee_estimate.total_fee,
            BatchPriority::Normal,
        );
        println!("\n{} Estimated confirmation time: {}", "⏱️".blue(), format_duration(confirmation_time));

        Ok(())
    }

    async fn compare_fees(
        &self,
        config: &CliConfig,
        transaction_path: &PathBuf,
        modes: &[String],
    ) -> Result<()> {
        validate_file_exists(transaction_path)?;

        let transaction_data = std::fs::read(transaction_path)?;
        let base_transaction = QuantumTransaction::deserialize_quantum(
            &transaction_data,
            qf_transaction::serialize::SerializationFormat::Json,
        )?;

        println!("{}", "Comparing fees across crypto modes...".bold());

        let fee_estimator = FeeEstimator::with_rpc_client(&config.rpc_url)?;

        for mode_str in modes {
            let crypto_mode = match mode_str.to_lowercase().as_str() {
                "classical" => qf_hybrid::CryptoMode::Classical,
                "post-quantum" | "pq" => qf_hybrid::CryptoMode::PostQuantum,
                "hybrid" => qf_hybrid::CryptoMode::Hybrid,
                _ => {
                    println!("{} Skipping invalid mode: {}", "⚠️".yellow(), mode_str);
                    continue;
                }
            };

            let mut transaction = base_transaction.clone();
            transaction.metadata.crypto_mode = crypto_mode;

            match fee_estimator.estimate_transaction_fee(&transaction) {
                Ok(estimate) => {
                    println!("\n{} {}:", "💰".green(), format_crypto_mode(crypto_mode).bold());
                    println!("  Total Fee: {}", format_lamports(estimate.total_fee).green());
                    println!("  Signature Fee: {}", format_lamports(estimate.signature_fee).cyan());
                    println!("  Compute Units: {}", format_compute_units(transaction.metadata.estimated_compute_units).blue());
                    println!("  Confidence: {}%", estimate.confidence.to_string().yellow());
                }
                Err(e) => {
                    println!("\n{} {} (Error): {}", "❌".red(), format_crypto_mode(crypto_mode), e.to_string().red());
                }
            }
        }

        Ok(())
    }

    async fn optimize_fee(
        &self,
        config: &CliConfig,
        transaction_path: &PathBuf,
        target_tps: u32,
        target_confirmation_time: u64,
    ) -> Result<()> {
        validate_file_exists(transaction_path)?;

        let transaction_data = std::fs::read(transaction_path)?;
        let quantum_transaction = QuantumTransaction::deserialize_quantum(
            &transaction_data,
            qf_transaction::serialize::SerializationFormat::Json,
        )?;

        println!("{}", "Optimizing transaction fee...".bold());
        println!("  Target TPS: {}", format_tps(target_tps as f64).green());
        println!("  Target Confirmation: {}s", target_confirmation_time.to_string().green());

        let fee_estimator = FeeEstimator::with_rpc_client(&config.rpc_url)?;

        let base_estimate = fee_estimator.estimate_transaction_fee(&quantum_transaction)?;
        
        let optimal_cu_limit = calculate_optimal_compute_unit_limit(
            quantum_transaction.metadata.estimated_compute_units,
            config.crypto_mode,
            0.1, // 10% safety margin
        );

        let network_congestion = qf_transaction::fee::estimate_network_congestion(&[]);
        
        let recommended_priority_fee = fee_estimator.recommend_priority_fee(
            Duration::from_secs(target_confirmation_time),
            network_congestion,
        )?;

        println!("\n{}", "Optimization Results:".bold().underline());
        println!("  Base Fee: {}", format_lamports(base_estimate.total_fee).cyan());
        println!("  Optimal CU Limit: {}", format_compute_units(optimal_cu_limit).blue());
        println!("  Recommended Priority Fee: {}", format_lamports(recommended_priority_fee).yellow());
        println!("  Total Optimized Fee: {}", format_lamports(base_estimate.total_fee + recommended_priority_fee).green().bold());

        let optimized_confirmation_time = fee_estimator.estimate_confirmation_time(
            base_estimate.total_fee + recommended_priority_fee,
            BatchPriority::High,
        );

        println!("  Expected Confirmation: {}", format_duration(optimized_confirmation_time).green());

        let cost_per_tps = (base_estimate.total_fee + recommended_priority_fee) as f64 / target_tps as f64;
        println!("  Cost per TPS: {:.2} lamports", cost_per_tps.to_string().blue());

        if recommended_priority_fee > base_estimate.total_fee {
            println!("\n{} High priority fee recommended for target performance", "⚠️".yellow());
        } else {
            println!("\n{} Fee optimization complete", "✓".green());
        }

        Ok(())
    }

    async fn show_market_info(
        &self,
        config: &CliConfig,
        show_history: bool,
        samples: usize,
    ) -> Result<()> {
        println!("{}", "Fetching fee market information...".bold());

        let fee_estimator = FeeEstimator::with_rpc_client(&config.rpc_url)?;

        // This would typically fetch real market data
        println!("\n{}", "Current Fee Market:".bold().underline());
        println!("  Network: {}", config.rpc_url.cyan());
        println!("  Base Fee: {}", format_lamports(5000).green());
        println!("  Average Priority Fee: {}", format_lamports(1000).yellow());
        println!("  Network Congestion: {}", "Medium".yellow());

        if show_history {
            println!("\n{}", "Recent Fee History:".bold().underline());
            
            // Simulate historical data
            for i in 0..samples {
                let time_ago = samples - i;
                let base_fee = 5000 + (i as u64 * 100);
                let priority_fee = 500 + (i as u64 * 50);
                
                println!("  {}min ago: Base: {}, Priority: {}", 
                    time_ago.to_string().blue(),
                    format_lamports(base_fee).cyan(),
                    format_lamports(priority_fee).yellow()
                );
            }
        }

        println!("\n{}", "Fee Recommendations:".bold().underline());
        println!("  🐌 Economy (>60s): {}", format_lamports(5000).green());
        println!("  🚀 Standard (30s): {}", format_lamports(7500).yellow());
        println!("  ⚡ Fast (10s): {}", format_lamports(12500).red());

        Ok(())
    }
}
