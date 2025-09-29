use anyhow::Result;
use clap::{Args, Subcommand};
use colored::*;
use qf_transaction::{
    serialize::QuantumSerializable,
    types::*,
};
use qf_transaction_client::{
    batch::{BatchProcessor, BatchConfig, benchmark_transaction_throughput, calculate_batch_statistics},
    QuantumTransactionClient,
};
use std::path::PathBuf;
use std::time::Duration;

use crate::{config::CliConfig, utils::*};

#[derive(Args)]
pub struct BatchCommand {
    #[command(subcommand)]
    action: BatchAction,
}

#[derive(Subcommand)]
enum BatchAction {
    Process {
        #[arg(short, long)]
        transactions: PathBuf,
        #[arg(long, default_value = "100")]
        batch_size: usize,
        #[arg(long, default_value = "10")]
        parallel: usize,
        #[arg(long)]
        confirm: bool,
        #[arg(long, default_value = "30")]
        timeout: u64,
    },
    Benchmark {
        #[arg(short, long)]
        transactions: PathBuf,
        #[arg(long, default_value = "1000")]
        target_tps: u32,
        #[arg(long, default_value = "60")]
        duration: u64,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    Generate {
        #[arg(long, default_value = "100")]
        count: usize,
        #[arg(long)]
        template: Option<PathBuf>,
        #[arg(short, long)]
        output: PathBuf,
    },
    Analyze {
        #[arg(short, long)]
        results: PathBuf,
        #[arg(long)]
        show_details: bool,
    },
}

impl BatchCommand {
    pub async fn execute(&self, config: &CliConfig) -> Result<()> {
        match &self.action {
            BatchAction::Process { transactions, batch_size, parallel, confirm, timeout } => {
                self.process_batch(config, transactions, *batch_size, *parallel, *confirm, *timeout).await
            }
            BatchAction::Benchmark { transactions, target_tps, duration, output } => {
                self.benchmark(config, transactions, *target_tps, *duration, output.as_ref()).await
            }
            BatchAction::Generate { count, template, output } => {
                self.generate_transactions(config, *count, template.as_ref(), output).await
            }
            BatchAction::Analyze { results, show_details } => {
                self.analyze_results(config, results, *show_details).await
            }
        }
    }

    async fn process_batch(
        &self,
        config: &CliConfig,
        transactions_path: &PathBuf,
        batch_size: usize,
        parallel: usize,
        confirm: bool,
        timeout: u64,
    ) -> Result<()> {
        validate_file_exists(transactions_path)?;

        println!("Loading transactions from: {}", transactions_path.display().cyan());

        let transactions_data = std::fs::read_to_string(transactions_path)?;
        let transactions_json: serde_json::Value = serde_json::from_str(&transactions_data)?;
        
        let transactions: Vec<QuantumTransaction> = serde_json::from_value(
            transactions_json.get("transactions")
                .ok_or_else(|| anyhow::anyhow!("Missing 'transactions' field"))?
                .clone()
        )?;

        println!("Loaded {} transactions", transactions.len().to_string().yellow());

        let client = QuantumTransactionClient::new(&config.rpc_url)
            .with_commitment(config.get_commitment())
            .with_timeout(Duration::from_secs(timeout));

        let batch_config = BatchConfig {
            batch_size,
            delay_between_batches: Duration::from_millis(100),
            max_retries: config.max_retries,
            retry_delay: Duration::from_millis(500),
            parallel_submissions: parallel,
            confirmation_timeout: Duration::from_secs(timeout),
        };

        let processor = BatchProcessor::with_config(client, &batch_config);

        println!("\n{}", "Processing batch...".bold());
        println!("  Batch Size: {}", batch_size.to_string().cyan());
        println!("  Parallel Submissions: {}", parallel.to_string().cyan());
        println!("  Confirmation: {}", if confirm { "Yes".green() } else { "No".yellow() });

        let pb = create_progress_bar(transactions.len() as u64, "Processing transactions");

        let result = if confirm {
            processor.process_with_confirmation(&transactions, Duration::from_secs(timeout)).await?
        } else {
            processor.process_batch(&transactions).await?
        };

        pb.finish_with_message("Processing complete");

        self.print_batch_results(&result);

        Ok(())
    }

    async fn benchmark(
        &self,
        config: &CliConfig,
        transactions_path: &PathBuf,
        target_tps: u32,
        duration: u64,
        output: Option<&PathBuf>,
    ) -> Result<()> {
        validate_file_exists(transactions_path)?;

        println!("Loading transactions for benchmark...");

        let transactions_data = std::fs::read_to_string(transactions_path)?;
        let transactions_json: serde_json::Value = serde_json::from_str(&transactions_data)?;
        
        let transactions: Vec<QuantumTransaction> = serde_json::from_value(
            transactions_json.get("transactions")
                .ok_or_else(|| anyhow::anyhow!("Missing 'transactions' field"))?
                .clone()
        )?;

        let client = QuantumTransactionClient::new(&config.rpc_url)
            .with_commitment(config.get_commitment());

        println!("\n{}", "Starting benchmark...".bold());
        println!("  Target TPS: {}", format_tps(target_tps as f64).green());
        println!("  Duration: {}s", duration.to_string().cyan());
        println!("  Transactions: {}", transactions.len().to_string().yellow());

        let pb = create_progress_bar(duration, "Benchmarking");

        let benchmark_result = benchmark_transaction_throughput(
            &client,
            &transactions,
            target_tps,
        ).await?;

        pb.finish_with_message("Benchmark complete");

        println!("\n{}", "Benchmark Results:".bold().underline());
        println!("  Actual TPS: {}", format_tps(benchmark_result.throughput_tps).green().bold());
        println!("  Success Rate: {:.1}%", 
            (benchmark_result.successful_transactions as f64 / benchmark_result.total_transactions as f64 * 100.0)
                .to_string().green()
        );
        println!("  Total Time: {}", format_duration(benchmark_result.processing_time).blue());
        println!("  Successful: {}", benchmark_result.successful_transactions.to_string().green());
        println!("  Failed: {}", benchmark_result.failed_transactions.to_string().red());

        if let Some(output_path) = output {
            let benchmark_data = serde_json::json!({
                "target_tps": target_tps,
                "actual_tps": benchmark_result.throughput_tps,
                "duration": duration,
                "results": benchmark_result,
                "timestamp": qf_transaction::utils::generate_timestamp(),
            });

            write_json_file(output_path, &benchmark_data)?;
            println!("  Results saved to: {}", output_path.display());
        }

        Ok(())
    }

    async fn generate_transactions(
        &self,
        config: &CliConfig,
        count: usize,
        template: Option<&PathBuf>,
        output: &PathBuf,
    ) -> Result<()> {
        println!("Generating {} transactions...", count.to_string().yellow());

        let mut transactions = Vec::new();

        let client = qf_transaction_client::QuantumTransactionClient::new(&config.rpc_url);
        let recent_blockhash = client.get_recent_blockhash().await?;

        if let Some(template_path) = template {
            validate_file_exists(template_path)?;
            
            let template_data = std::fs::read(template_path)?;
            let template_transaction = QuantumTransaction::deserialize_quantum(
                &template_data,
                qf_transaction::serialize::SerializationFormat::Json,
            )?;

            println!("Using template: {}", template_path.display().cyan());

            for i in 0..count {
                let mut transaction = template_transaction.clone();
                transaction.transaction.message.recent_blockhash = recent_blockhash;
                
                // Add some variation to avoid duplicate transactions
                if let Some(nonce) = &mut transaction.metadata.nonce {
                    nonce[0] = (i % 256) as u8;
                    nonce[1] = ((i / 256) % 256) as u8;
                }

                transactions.push(transaction);
            }
        } else {
            // Generate simple transfer transactions
            let from = solana_sdk::pubkey::Pubkey::new_unique();
            let to = solana_sdk::pubkey::Pubkey::new_unique();

            for i in 0..count {
                let instruction = solana_sdk::system_instruction::transfer(&from, &to, 1000 + i as u64);
                
                let mut builder = qf_transaction::builder::TransactionBuilder::new(&config.hybrid_config)
                    .fee_payer(from)
                    .recent_blockhash(recent_blockhash)
                    .add_instruction(instruction);

                let transaction = builder.build()?;
                let quantum_transaction = QuantumTransaction::new(transaction, config.crypto_mode);
                
                transactions.push(quantum_transaction);
            }
        }

        let transactions_data = serde_json::json!({
            "transactions": transactions,
            "count": count,
            "generated_at": qf_transaction::utils::generate_timestamp(),
            "crypto_mode": format_crypto_mode(config.crypto_mode),
        });

        write_json_file(output, &transactions_data)?;

        println!("{} Generated {} transactions", "✓".green(), count.to_string().yellow());
        println!("  Saved to: {}", output.display());

        Ok(())
    }

    async fn analyze_results(
        &self,
        _config: &CliConfig,
        results_path: &PathBuf,
        show_details: bool,
    ) -> Result<()> {
        validate_file_exists(results_path)?;

        println!("Analyzing batch results from: {}", results_path.display().cyan());

        let results_data = parse_json_file(results_path)?;
        
        // Parse multiple batch results if available
        let batch_results: Vec<qf_transaction_client::batch::BatchResult> = if results_data.is_array() {
            serde_json::from_value(results_data)?
        } else {
            vec![serde_json::from_value(results_data)?]
        };

        let statistics = calculate_batch_statistics(&batch_results);

        println!("\n{}", "Batch Analysis Results:".bold().underline());
        println!("  Total Batches: {}", statistics.total_batches.to_string().cyan());
        println!("  Total Transactions: {}", statistics.total_transactions.to_string().yellow());
        println!("  Success Rate: {:.1}%", (statistics.success_rate * 100.0).to_string().green());
        println!("  Average TPS: {}", format_tps(statistics.average_tps).green().bold());
        println!("  Max TPS: {}", format_tps(statistics.max_tps).blue());
        println!("  Min TPS: {}", format_tps(statistics.min_tps).blue());
        println!("  Total Processing Time: {}", format_duration(statistics.total_processing_time).blue());
        println!("  Average Batch Time: {}", format_duration(statistics.average_processing_time).blue());

        if show_details {
            println!("\n{}", "Detailed Results:".bold());
            
            for (i, result) in batch_results.iter().enumerate() {
                println!("  Batch {}:", (i + 1).to_string().cyan());
                println!("    Transactions: {}", result.total_transactions.to_string().yellow());
                println!("    Successful: {}", result.successful_transactions.to_string().green());
                println!("    Failed: {}", result.failed_transactions.to_string().red());
                println!("    TPS: {}", format_tps(result.throughput_tps).blue());
                println!("    Time: {}", format_duration(result.processing_time).dimmed());
            }
        }

        // Performance recommendations
        println!("\n{}", "Performance Recommendations:".bold().underline());
        
        if statistics.success_rate < 0.95 {
            println!("  {} Consider reducing batch size or increasing retry limits", "⚠️".yellow());
        }
        
        if statistics.average_tps < 100.0 {
            println!("  {} Consider increasing parallel submissions", "💡".blue());
        } else if statistics.average_tps > 1000.0 {
            println!("  {} Excellent throughput achieved!", "🚀".green());
        }

        if statistics.max_tps > statistics.average_tps * 1.5 {
            println!("  {} Performance varies significantly - check network conditions", "📊".yellow());
        }

        Ok(())
    }

    fn print_batch_results(&self, result: &qf_transaction_client::batch::BatchResult) {
        println!("\n{}", "Batch Processing Results:".bold().underline());
        println!("  Total Transactions: {}", result.total_transactions.to_string().cyan());
        println!("  Successful: {}", result.successful_transactions.to_string().green());
        println!("  Failed: {}", result.failed_transactions.to_string().red());
        println!("  Success Rate: {:.1}%", 
            (result.successful_transactions as f64 / result.total_transactions as f64 * 100.0)
                .to_string().green()
        );
        println!("  Processing Time: {}", format_duration(result.processing_time).blue());
        println!("  Throughput: {}", format_tps(result.throughput_tps).green().bold());

        if result.failed_transactions > 0 {
            println!("\n{}", "Failed Transactions:".bold().red());
            let mut error_counts = std::collections::HashMap::new();
            
            for (i, error_opt) in result.errors.iter().enumerate() {
                if let Some(error) = error_opt {
                    let error_str = error.to_string();
                    *error_counts.entry(error_str).or_insert(0) += 1;
                    
                    if i < 5 { // Show first 5 errors
                        println!("    {}: {}", (i + 1).to_string().red(), error.to_string().dimmed());
                    }
                }
            }

            if result.failed_transactions > 5 {
                println!("    ... and {} more failures", (result.failed_transactions - 5).to_string().red());
            }

            println!("\n{}", "Error Summary:".bold());
            for (error, count) in error_counts {
                println!("    {}: {} occurrences", error.yellow(), count.to_string().red());
            }
        }
    }
}
