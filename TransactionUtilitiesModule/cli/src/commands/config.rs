use anyhow::Result;
use clap::{Args, Subcommand};
use colored::*;
use std::path::PathBuf;

use crate::{config::CliConfig, utils::*};

#[derive(Args)]
pub struct ConfigCommand {
    #[command(subcommand)]
    action: ConfigAction,
}

#[derive(Subcommand)]
enum ConfigAction {
    Show {
        #[arg(long)]
        path: Option<PathBuf>,
    },
    Set {
        #[arg(long)]
        key: String,
        #[arg(long)]
        value: String,
        #[arg(long)]
        path: Option<PathBuf>,
    },
    Reset {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        confirm: bool,
    },
    Validate {
        #[arg(long)]
        path: Option<PathBuf>,
    },
}

impl ConfigCommand {
    pub async fn execute(&self, config: &CliConfig) -> Result<()> {
        match &self.action {
            ConfigAction::Show { path } => {
                self.show_config(config, path.as_ref()).await
            }
            ConfigAction::Set { key, value, path } => {
                self.set_config(config, key, value, path.as_ref()).await
            }
            ConfigAction::Reset { path, confirm } => {
                self.reset_config(config, path.as_ref(), *confirm).await
            }
            ConfigAction::Validate { path } => {
                self.validate_config(config, path.as_ref()).await
            }
        }
    }

    async fn show_config(&self, config: &CliConfig, path: Option<&PathBuf>) -> Result<()> {
        println!("{}", "Current Configuration:".bold().underline());

        if let Some(config_path) = path {
            println!("  Config File: {}", config_path.display().cyan());
        } else {
            let default_path = dirs::config_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join("qf-transaction")
                .join("config.json");
            println!("  Config File: {} {}", default_path.display().cyan(), "(default)".dimmed());
        }

        println!("\n{}", "Network Settings:".bold());
        println!("  RPC URL: {}", config.rpc_url.green());
        println!("  Commitment: {}", config.commitment.yellow());
        println!("  Timeout: {}s", config.timeout_seconds.to_string().blue());
        println!("  Max Retries: {}", config.max_retries.to_string().blue());

        println!("\n{}", "Cryptography Settings:".bold());
        println!("  Crypto Mode: {}", format_crypto_mode(config.crypto_mode).cyan());
        
        println!("\n{}", "Wallet Settings:".bold());
        if let Some(wallet_path) = &config.wallet_path {
            println!("  Wallet Path: {}", wallet_path.display().green());
        } else {
            println!("  Wallet Path: {} {}", config.get_wallet_path().display().green(), "(default)".dimmed());
        }
        
        if let Some(default_keypair) = &config.default_keypair {
            println!("  Default Keypair: {}", default_keypair.yellow());
        } else {
            println!("  Default Keypair: {}", "None".dimmed());
        }
        
        if let Some(fee_payer) = &config.fee_payer {
            println!("  Fee Payer: {}", fee_payer.yellow());
        } else {
            println!("  Fee Payer: {}", "Auto".dimmed());
        }

        // Test connection
        println!("\n{}", "Connection Test:".bold());
        match self.test_connection(config).await {
            Ok(()) => println!("  Status: {}", "Connected".green()),
            Err(e) => println!("  Status: {} - {}", "Failed".red(), e.to_string().dimmed()),
        }

        Ok(())
    }

    async fn set_config(
        &self,
        config: &CliConfig,
        key: &str,
        value: &str,
        path: Option<&PathBuf>,
    ) -> Result<()> {
        let mut updated_config = config.clone();

        match key {
            "rpc_url" => {
                updated_config.rpc_url = value.to_string();
                println!("{} RPC URL updated to: {}", "✓".green(), value.cyan());
            }
            "commitment" => {
                match value {
                    "processed" | "confirmed" | "finalized" => {
                        updated_config.commitment = value.to_string();
                        println!("{} Commitment updated to: {}", "✓".green(), value.yellow());
                    }
                    _ => return Err(anyhow::anyhow!("Invalid commitment level: {}", value)),
                }
            }
            "crypto_mode" => {
                let crypto_mode = match value.to_lowercase().as_str() {
                    "classical" => qf_hybrid::CryptoMode::Classical,
                    "post-quantum" | "pq" => qf_hybrid::CryptoMode::PostQuantum,
                    "hybrid" => qf_hybrid::CryptoMode::Hybrid,
                    _ => return Err(anyhow::anyhow!("Invalid crypto mode: {}", value)),
                };
                updated_config.crypto_mode = crypto_mode;
                updated_config.hybrid_config = qf_hybrid::HybridConfig::new(crypto_mode);
                println!("{} Crypto mode updated to: {}", "✓".green(), format_crypto_mode(crypto_mode).cyan());
            }
            "timeout_seconds" => {
                let timeout: u64 = value.parse()
                    .map_err(|_| anyhow::anyhow!("Invalid timeout value: {}", value))?;
                updated_config.timeout_seconds = timeout;
                println!("{} Timeout updated to: {}s", "✓".green(), timeout.to_string().blue());
            }
            "max_retries" => {
                let retries: usize = value.parse()
                    .map_err(|_| anyhow::anyhow!("Invalid max_retries value: {}", value))?;
                updated_config.max_retries = retries;
                println!("{} Max retries updated to: {}", "✓".green(), retries.to_string().blue());
            }
            "wallet_path" => {
                let wallet_path = PathBuf::from(value);
                updated_config.wallet_path = Some(wallet_path.clone());
                println!("{} Wallet path updated to: {}", "✓".green(), wallet_path.display());
            }
            "default_keypair" => {
                parse_pubkey(value)?; // Validate the pubkey format
                updated_config.default_keypair = Some(value.to_string());
                println!("{} Default keypair updated to: {}", "✓".green(), value.yellow());
            }
            "fee_payer" => {
                parse_pubkey(value)?; // Validate the pubkey format
                updated_config.fee_payer = Some(value.to_string());
                println!("{} Fee payer updated to: {}", "✓".green(), value.yellow());
            }
            _ => {
                return Err(anyhow::anyhow!("Unknown configuration key: {}", key));
            }
        }

        updated_config.save(path)?;
        println!("{} Configuration saved", "✓".green());

        Ok(())
    }

    async fn reset_config(
        &self,
        _config: &CliConfig,
        path: Option<&PathBuf>,
        confirm: bool,
    ) -> Result<()> {
        if !confirm && !confirm_action("Reset configuration to defaults?")? {
            println!("Configuration reset cancelled");
            return Ok(());
        }

        let default_config = CliConfig::default();
        default_config.save(path)?;

        println!("{} Configuration reset to defaults", "✓".green());
        println!("  RPC URL: {}", default_config.rpc_url.cyan());
        println!("  Crypto Mode: {}", format_crypto_mode(default_config.crypto_mode).yellow());
        println!("  Commitment: {}", default_config.commitment.blue());

        Ok(())
    }

    async fn validate_config(&self, config: &CliConfig, path: Option<&PathBuf>) -> Result<()> {
        println!("{}", "Validating configuration...".bold());

        let config_to_validate = if let Some(config_path) = path {
            validate_file_exists(config_path)?;
            CliConfig::load(Some(config_path), &config.rpc_url, "classical")?
        } else {
            config.clone()
        };

        let mut issues = Vec::new();

        // Validate RPC URL
        if !config_to_validate.rpc_url.starts_with("http") {
            issues.push("RPC URL should start with http:// or https://".to_string());
        }

        // Test connection
        match self.test_connection(&config_to_validate).await {
            Ok(()) => println!("  {} RPC connection", "✓".green()),
            Err(e) => {
                issues.push(format!("RPC connection failed: {}", e));
                println!("  {} RPC connection: {}", "✗".red(), e.to_string().dimmed());
            }
        }

        // Validate wallet path
        if let Some(wallet_path) = &config_to_validate.wallet_path {
            if let Some(parent) = wallet_path.parent() {
                if !parent.exists() {
                    issues.push(format!("Wallet directory does not exist: {}", parent.display()));
                }
            }
        }

        // Validate keypairs
        if let Some(keypair_str) = &config_to_validate.default_keypair {
            match parse_pubkey(keypair_str) {
                Ok(_) => println!("  {} Default keypair format", "✓".green()),
                Err(e) => {
                    issues.push(format!("Invalid default keypair: {}", e));
                    println!("  {} Default keypair format: {}", "✗".red(), e.to_string().dimmed());
                }
            }
        }

        if let Some(fee_payer_str) = &config_to_validate.fee_payer {
            match parse_pubkey(fee_payer_str) {
                Ok(_) => println!("  {} Fee payer format", "✓".green()),
                Err(e) => {
                    issues.push(format!("Invalid fee payer: {}", e));
                    println!("  {} Fee payer format: {}", "✗".red(), e.to_string().dimmed());
                }
            }
        }

        // Validate timeout and retry settings
        if config_to_validate.timeout_seconds == 0 {
            issues.push("Timeout should be greater than 0".to_string());
        } else {
            println!("  {} Timeout setting", "✓".green());
        }

        if config_to_validate.max_retries > 10 {
            issues.push("Max retries seems excessive (>10)".to_string());
        } else {
            println!("  {} Retry setting", "✓".green());
        }

        println!("\n{}", "Validation Results:".bold().underline());
        
        if issues.is_empty() {
            println!("{} Configuration is valid", "✓".green().bold());
        } else {
            println!("{} Configuration has issues:", "⚠️".yellow().bold());
            for issue in issues {
                println!("  - {}", issue.red());
            }
        }

        Ok(())
    }

    async fn test_connection(&self, config: &CliConfig) -> Result<()> {
        let client = qf_transaction_client::QuantumTransactionClient::new(&config.rpc_url)
            .with_commitment(config.get_commitment())
            .with_timeout(std::time::Duration::from_secs(5));

        // Try to get recent blockhash as a simple connectivity test
        client.get_recent_blockhash().await?;
        
        Ok(())
    }
}
