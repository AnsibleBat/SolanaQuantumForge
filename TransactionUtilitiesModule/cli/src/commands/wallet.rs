use anyhow::Result;
use clap::{Args, Subcommand};
use colored::*;
use qf_transaction_client::wallet::{QuantumWallet, create_quantum_keypair, derive_quantum_keypair_from_seed};
use solana_sdk::pubkey::Pubkey;
use std::path::PathBuf;

use crate::{config::CliConfig, utils::*};

#[derive(Args)]
pub struct WalletCommand {
    #[command(subcommand)]
    action: WalletAction,
}

#[derive(Subcommand)]
enum WalletAction {
    Create {
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long)]
        seed_phrase: bool,
        #[arg(long)]
        password: bool,
    },
    Import {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long)]
        from_seed: Option<String>,
    },
    Export {
        #[arg(short, long)]
        wallet: PathBuf,
        #[arg(long)]
        pubkey: String,
        #[arg(short, long)]
        output: PathBuf,
    },
    List {
        #[arg(short, long)]
        wallet: PathBuf,
        #[arg(long)]
        show_details: bool,
    },
    Balance {
        #[arg(short, long)]
        wallet: Option<PathBuf>,
        #[arg(long)]
        pubkey: Option<String>,
        #[arg(long)]
        all: bool,
    },
    Transfer {
        #[arg(short, long)]
        wallet: PathBuf,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: String,
        #[arg(long)]
        submit: bool,
    },
    SetDefault {
        #[arg(short, long)]
        wallet: PathBuf,
        #[arg(long)]
        pubkey: String,
    },
}

impl WalletCommand {
    pub async fn execute(&self, config: &CliConfig) -> Result<()> {
        match &self.action {
            WalletAction::Create { output, seed_phrase, password } => {
                self.create_wallet(config, output.as_ref(), *seed_phrase, *password).await
            }
            WalletAction::Import { input, output, from_seed } => {
                self.import_wallet(config, input, output.as_ref(), from_seed.as_deref()).await
            }
            WalletAction::Export { wallet, pubkey, output } => {
                self.export_keypair(config, wallet, pubkey, output).await
            }
            WalletAction::List { wallet, show_details } => {
                self.list_keypairs(config, wallet, *show_details).await
            }
            WalletAction::Balance { wallet, pubkey, all } => {
                self.show_balance(config, wallet.as_ref(), pubkey.as_deref(), *all).await
            }
            WalletAction::Transfer { wallet, from, to, amount, submit } => {
                self.transfer(config, wallet, from.as_deref(), to, amount, *submit).await
            }
            WalletAction::SetDefault { wallet, pubkey } => {
                self.set_default(config, wallet, pubkey).await
            }
        }
    }

    async fn create_wallet(
        &self,
        config: &CliConfig,
        output: Option<&PathBuf>,
        seed_phrase: bool,
        password: bool,
    ) -> Result<()> {
        println!("Creating new quantum wallet...");
        println!("  Crypto Mode: {}", format_crypto_mode(config.crypto_mode).cyan());

        let mut wallet = QuantumWallet::new(config.hybrid_config.clone());

        let keypair = if seed_phrase {
            println!("\n{}", "Generating seed phrase...".bold());
            // In a real implementation, you'd use a proper BIP39 library
            let seed = qf_hybrid::utils::generate_secure_random(32);
            let mnemonic = bip39::Mnemonic::from_entropy(&seed)?;
            
            println!("  Seed Phrase: {}", mnemonic.to_string().yellow().bold());
            println!("  {}", "⚠️  Write down this seed phrase and store it securely!".red().bold());
            
            if !confirm_action("Have you written down the seed phrase?")? {
                return Err(anyhow::anyhow!("Wallet creation cancelled"));
            }

            derive_quantum_keypair_from_seed(&seed, &config.hybrid_config)?
        } else {
            create_quantum_keypair(&config.hybrid_config)?
        };

        let pubkey = wallet.add_keypair(keypair)?;
        
        println!("{} Wallet created successfully!", "✓".green().bold());
        println!("  Public Key: {}", pubkey.to_string().green());
        println!("  Short Form: {}", format_pubkey(&pubkey).cyan());

        let wallet_path = output.cloned().unwrap_or_else(|| config.get_wallet_path());
        
        if let Some(parent) = wallet_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let wallet_data = if password {
            let password = read_password("Enter wallet password")?;
            let confirm_password = read_password("Confirm wallet password")?;
            
            if password != confirm_password {
                return Err(anyhow::anyhow!("Passwords do not match"));
            }

            // Serialize and encrypt wallet data
            let wallet_json = serde_json::to_string(&wallet)?;
            qf_hybrid::utils::encrypt_data(wallet_json.as_bytes(), &password)?
        } else {
            serde_json::to_vec(&wallet)?
        };

        std::fs::write(&wallet_path, wallet_data)?;
        println!("  Saved to: {}", wallet_path.display());

        Ok(())
    }

    async fn import_wallet(
        &self,
        config: &CliConfig,
        input: &PathBuf,
        output: Option<&PathBuf>,
        from_seed: Option<&str>,
    ) -> Result<()> {
        println!("Importing wallet...");

        let mut wallet = QuantumWallet::new(config.hybrid_config.clone());

        if let Some(seed_str) = from_seed {
            let mnemonic = bip39::Mnemonic::parse(seed_str)?;
            let seed = mnemonic.to_seed("");
            let keypair = derive_quantum_keypair_from_seed(&seed[..32], &config.hybrid_config)?;
            let pubkey = wallet.add_keypair(keypair)?;
            
            println!("{} Imported from seed phrase", "✓".green());
            println!("  Public Key: {}", format_pubkey(&pubkey).cyan());
        } else {
            validate_file_exists(input)?;
            
            let wallet_data = std::fs::read(input)?;
            
            // Try to determine if the wallet is encrypted
            if let Ok(json_wallet) = serde_json::from_slice::<QuantumWallet>(&wallet_data) {
                wallet = json_wallet;
                println!("{} Imported unencrypted wallet", "✓".green());
            } else {
                let password = read_password("Enter wallet password")?;
                let decrypted_data = qf_hybrid::utils::decrypt_data(&wallet_data, &password)?;
                wallet = serde_json::from_slice(&decrypted_data)?;
                println!("{} Imported encrypted wallet", "✓".green());
            }
        }

        let pubkeys = wallet.list_pubkeys();
        println!("  Keypairs imported: {}", pubkeys.len().to_string().yellow());
        
        for (i, pubkey) in pubkeys.iter().enumerate() {
            println!("    {}: {}", (i + 1).to_string().cyan(), format_pubkey(pubkey).yellow());
        }

        let wallet_path = output.cloned().unwrap_or_else(|| config.get_wallet_path());
        let wallet_json = serde_json::to_vec(&wallet)?;
        std::fs::write(&wallet_path, wallet_json)?;
        
        println!("  Saved to: {}", wallet_path.display());

        Ok(())
    }

    async fn export_keypair(
        &self,
        _config: &CliConfig,
        wallet_path: &PathBuf,
        pubkey_str: &str,
        output: &PathBuf,
    ) -> Result<()> {
        validate_file_exists(wallet_path)?;
        
        let pubkey = parse_pubkey(pubkey_str)?;
        
        println!("Exporting keypair: {}", format_pubkey(&pubkey).cyan());

        let wallet_data = std::fs::read(wallet_path)?;
        let wallet: QuantumWallet = serde_json::from_slice(&wallet_data)?;

        let keypair = wallet.get_keypair(&pubkey)
            .ok_or_else(|| anyhow::anyhow!("Keypair not found in wallet"))?;

        let password = read_password("Enter export password")?;
        let encrypted_data = wallet.export_keypair(&pubkey, &password)?;

        let export_data = serde_json::json!({
            "pubkey": pubkey.to_string(),
            "encrypted_data": encrypted_data,
            "created_at": qf_transaction::utils::generate_timestamp(),
        });

        write_json_file(output, &export_data)?;
        
        println!("{} Keypair exported to: {}", "✓".green(), output.display());

        Ok(())
    }

    async fn list_keypairs(
        &self,
        _config: &CliConfig,
        wallet_path: &PathBuf,
        show_details: bool,
    ) -> Result<()> {
        validate_file_exists(wallet_path)?;

        let wallet_data = std::fs::read(wallet_path)?;
        let wallet: QuantumWallet = serde_json::from_slice(&wallet_data)?;

        let pubkeys = wallet.list_pubkeys();
        let default_keypair = wallet.get_default_keypair();

        println!("{}", "Wallet Keypairs:".bold().underline());
        println!("  Total: {}", pubkeys.len().to_string().yellow());

        for (i, pubkey) in pubkeys.iter().enumerate() {
            let is_default = default_keypair
                .map(|kp| kp.public_key().unwrap_or_default() == pubkey.to_bytes().to_vec())
                .unwrap_or(false);

            let marker = if is_default { "★".yellow() } else { " ".normal() };
            
            println!("  {}{}: {}", 
                marker,
                (i + 1).to_string().cyan(),
                pubkey.to_string().green()
            );

            if show_details {
                if let Some(keypair) = wallet.get_keypair(pubkey) {
                    // Show keypair details (without exposing private key)
                    println!("      Algorithm: {}", "Hybrid".blue());
                    println!("      Size: {} bytes", keypair.public_key().unwrap_or_default().len().to_string().dimmed());
                }
            }
        }

        if let Some(_default_kp) = default_keypair {
            println!("\n  {} Default keypair marked with ★", "ℹ".blue());
        }

        Ok(())
    }

    async fn show_balance(
        &self,
        config: &CliConfig,
        wallet_path: Option<&PathBuf>,
        pubkey_str: Option<&str>,
        all: bool,
    ) -> Result<()> {
        let client = qf_transaction_client::QuantumTransactionClient::new(&config.rpc_url);

        if let Some(pubkey_str) = pubkey_str {
            let pubkey = parse_pubkey(pubkey_str)?;
            let balance = client.get_balance(&pubkey).await?;
            
            println!("{}", "Account Balance:".bold());
            println!("  Address: {}", pubkey.to_string().cyan());
            println!("  Balance: {}", format_lamports(balance).green().bold());
        } else if let Some(wallet_path) = wallet_path {
            validate_file_exists(wallet_path)?;
            
            let wallet_data = std::fs::read(wallet_path)?;
            let wallet: QuantumWallet = serde_json::from_slice(&wallet_data)?;
            let pubkeys = wallet.list_pubkeys();

            println!("{}", "Wallet Balances:".bold().underline());
            
            let mut total_balance = 0u64;

            for (i, pubkey) in pubkeys.iter().enumerate() {
                if all || i == 0 {
                    match client.get_balance(pubkey).await {
                        Ok(balance) => {
                            total_balance += balance;
                            println!("  {}: {} - {}", 
                                format_pubkey(pubkey).cyan(),
                                format_lamports(balance).green(),
                                if i == 0 { "(default)".dimmed() } else { "".normal() }
                            );
                        }
                        Err(e) => {
                            println!("  {}: {} - {}", 
                                format_pubkey(pubkey).cyan(),
                                "Error".red(),
                                e.to_string().dimmed()
                            );
                        }
                    }
                }
            }

            if all && pubkeys.len() > 1 {
                println!("  {}: {}", "Total".bold(), format_lamports(total_balance).green().bold());
            }
        } else {
            return Err(anyhow::anyhow!("Must specify either --wallet or --pubkey"));
        }

        Ok(())
    }

    async fn transfer(
        &self,
        config: &CliConfig,
        wallet_path: &PathBuf,
        from: Option<&str>,
        to: &str,
        amount: &str,
        submit: bool,
    ) -> Result<()> {
        validate_file_exists(wallet_path)?;

        let wallet_data = std::fs::read(wallet_path)?;
        let wallet: QuantumWallet = serde_json::from_slice(&wallet_data)?;

        let from_pubkey = if let Some(from_str) = from {
            parse_pubkey(from_str)?
        } else {
            wallet.get_default_keypair()
                .ok_or_else(|| anyhow::anyhow!("No default keypair found"))?
                .public_key()
                .map_err(|e| anyhow::anyhow!("Failed to get public key: {}", e))?
                .try_into()
                .map(Pubkey::new)
                .map_err(|_| anyhow::anyhow!("Invalid public key format"))?
        };

        let to_pubkey = parse_pubkey(to)?;
        let lamports = parse_lamports(amount)?;

        println!("Preparing transfer...");
        println!("  From: {}", format_pubkey(&from_pubkey).cyan());
        println!("  To: {}", format_pubkey(&to_pubkey).cyan());
        println!("  Amount: {}", format_lamports(lamports).green());

        let client = qf_transaction_client::QuantumTransactionClient::new(&config.rpc_url);
        let recent_blockhash = client.get_recent_blockhash().await?;

        let wallet_transaction = wallet.create_transfer_transaction(
            Some(from_pubkey),
            to_pubkey,
            lamports,
            recent_blockhash,
        ).await?;

        print_transaction_summary(&wallet_transaction.transaction);

        if submit {
            if !confirm_action("Submit transfer transaction?")? {
                println!("Transfer cancelled");
                return Ok(());
            }

            println!("Submitting transfer...");
            let signature = client.submit_quantum_transaction(&wallet_transaction.transaction).await?;

            println!("{} Transfer submitted!", "✓".green().bold());
            println!("  Signature: {}", signature.to_string().green());
            println!("  View: https://explorer.solana.com/tx/{}?cluster=devnet", signature);
        } else {
            println!("{} Transfer prepared (use --submit to send)", "✓".green());
        }

        Ok(())
    }

    async fn set_default(
        &self,
        _config: &CliConfig,
        wallet_path: &PathBuf,
        pubkey_str: &str,
    ) -> Result<()> {
        validate_file_exists(wallet_path)?;

        let pubkey = parse_pubkey(pubkey_str)?;

        let wallet_data = std::fs::read(wallet_path)?;
        let mut wallet: QuantumWallet = serde_json::from_slice(&wallet_data)?;

        wallet.set_default_keypair(pubkey)?;

        let updated_data = serde_json::to_vec(&wallet)?;
        std::fs::write(wallet_path, updated_data)?;

        println!("{} Default keypair set to: {}", "✓".green(), format_pubkey(&pubkey).cyan());

        Ok(())
    }
}
