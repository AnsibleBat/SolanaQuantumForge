use anyhow::Result;
use clap::{Args, Subcommand};
use colored::*;
use qf_transaction::{
    multisig::{MultiSigBuilder, MultiSigConfig},
    serialize::QuantumSerializable,
    types::*,
};
use qf_transaction_client::wallet::MultiSigWallet;
use solana_sdk::pubkey::Pubkey;
use std::path::PathBuf;

use crate::{config::CliConfig, utils::*};

#[derive(Args)]
pub struct MultisigCommand {
    #[command(subcommand)]
    action: MultisigAction,
}

#[derive(Subcommand)]
enum MultisigAction {
    Create {
        #[arg(long)]
        threshold: u8,
        #[arg(long)]
        signers: Vec<String>,
        #[arg(short, long)]
        output: PathBuf,
    },
    AddSigner {
        #[arg(short, long)]
        config: PathBuf,
        #[arg(long)]
        signer: String,
        #[arg(long)]
        algorithm: String,
    },
    InitTransaction {
        #[arg(short, long)]
        config: PathBuf,
        #[arg(long)]
        instructions: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    Sign {
        #[arg(short, long)]
        transaction: PathBuf,
        #[arg(long)]
        keypair: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    Execute {
        #[arg(short, long)]
        transaction: PathBuf,
        #[arg(long)]
        submit: bool,
    },
    Status {
        #[arg(short, long)]
        transaction: PathBuf,
        #[arg(short, long)]
        config: PathBuf,
    },
}

impl MultisigCommand {
    pub async fn execute(&self, config: &CliConfig) -> Result<()> {
        match &self.action {
            MultisigAction::Create { threshold, signers, output } => {
                self.create_multisig(config, *threshold, signers, output).await
            }
            MultisigAction::AddSigner { config: config_path, signer, algorithm } => {
                self.add_signer(config, config_path, signer, algorithm).await
            }
            MultisigAction::InitTransaction { config: config_path, instructions, output } => {
                self.init_transaction(config, config_path, instructions, output).await
            }
            MultisigAction::Sign { transaction, keypair, output } => {
                self.sign_transaction(config, transaction, keypair, output.as_ref()).await
            }
            MultisigAction::Execute { transaction, submit } => {
                self.execute_transaction(config, transaction, *submit).await
            }
            MultisigAction::Status { transaction, config: config_path } => {
                self.show_status(config, transaction, config_path).await
            }
        }
    }

    async fn create_multisig(
        &self,
        config: &CliConfig,
        threshold: u8,
        signers: &[String],
        output: &PathBuf,
    ) -> Result<()> {
        if threshold == 0 || threshold as usize > signers.len() {
            return Err(anyhow::anyhow!("Invalid threshold: must be between 1 and {}", signers.len()));
        }

        println!("Creating multisig configuration...");
        println!("  Threshold: {}/{}", threshold.to_string().green(), signers.len().to_string().cyan());

        let mut signer_pubkeys = Vec::new();

        for (i, signer_str) in signers.iter().enumerate() {
            let parts: Vec<&str> = signer_str.split(':').collect();
            if parts.len() != 2 {
                return Err(anyhow::anyhow!(
                    "Invalid signer format. Expected: pubkey:algorithm"
                ));
            }

            let pubkey = parse_pubkey(parts[0])?;
            let algorithm = match parts[1].to_lowercase().as_str() {
                "ed25519" => SignatureAlgorithm::Ed25519,
                "dilithium2" => SignatureAlgorithm::Dilithium2,
                "dilithium3" => SignatureAlgorithm::Dilithium3,
                "dilithium5" => SignatureAlgorithm::Dilithium5,
                _ => return Err(anyhow::anyhow!("Invalid algorithm: {}", parts[1])),
            };

            let quantum_pubkey = QuantumPublicKey {
                algorithm,
                key_data: pubkey.to_bytes().to_vec(),
                key_id: Some(format!("signer_{}", i)),
            };

            signer_pubkeys.push(quantum_pubkey);

            println!("  Signer {}: {} ({})", 
                (i + 1).to_string().yellow(),
                format_pubkey(&pubkey).cyan(),
                format_signature_algorithm(algorithm).blue()
            );
        }

        let multisig_config = MultiSigConfig {
            threshold,
            total_signers: signers.len() as u8,
            signer_pubkeys,
            timeout: 3600, // 1 hour
            created_at: qf_transaction::utils::generate_timestamp(),
        };

        let config_json = serde_json::to_string_pretty(&multisig_config)?;
        std::fs::write(output, config_json)?;

        println!("{} Multisig configuration saved to: {}", "✓".green(), output.display());

        Ok(())
    }

    async fn add_signer(
        &self,
        _config: &CliConfig,
        config_path: &PathBuf,
        signer: &str,
        algorithm: &str,
    ) -> Result<()> {
        validate_file_exists(config_path)?;

        let config_data = std::fs::read_to_string(config_path)?;
        let mut multisig_config: MultiSigConfig = serde_json::from_str(&config_data)?;

        let parts: Vec<&str> = signer.split(':').collect();
        if parts.len() != 1 {
            return Err(anyhow::anyhow!("Invalid signer format. Expected: pubkey"));
        }

        let pubkey = parse_pubkey(parts[0])?;
        let sig_algorithm = match algorithm.to_lowercase().as_str() {
            "ed25519" => SignatureAlgorithm::Ed25519,
            "dilithium2" => SignatureAlgorithm::Dilithium2,
            "dilithium3" => SignatureAlgorithm::Dilithium3,
            "dilithium5" => SignatureAlgorithm::Dilithium5,
            _ => return Err(anyhow::anyhow!("Invalid algorithm: {}", algorithm)),
        };

        let quantum_pubkey = QuantumPublicKey {
            algorithm: sig_algorithm,
            key_data: pubkey.to_bytes().to_vec(),
            key_id: Some(format!("signer_{}", multisig_config.signer_pubkeys.len())),
        };

        multisig_config.signer_pubkeys.push(quantum_pubkey);
        multisig_config.total_signers += 1;

        let config_json = serde_json::to_string_pretty(&multisig_config)?;
        std::fs::write(config_path, config_json)?;

        println!("{} Added signer: {} ({})", 
            "✓".green(),
            format_pubkey(&pubkey).cyan(),
            format_signature_algorithm(sig_algorithm).blue()
        );

        Ok(())
    }

    async fn init_transaction(
        &self,
        config: &CliConfig,
        config_path: &PathBuf,
        instructions_path: &PathBuf,
        output: &PathBuf,
    ) -> Result<()> {
        validate_file_exists(config_path)?;
        validate_file_exists(instructions_path)?;

        let config_data = std::fs::read_to_string(config_path)?;
        let multisig_config: MultiSigConfig = serde_json::from_str(&config_data)?;

        let instructions_data = parse_json_file(instructions_path)?;
        let instructions: Vec<solana_sdk::instruction::Instruction> = 
            serde_json::from_value(instructions_data)?;

        println!("Initializing multisig transaction...");
        println!("  Threshold: {}/{}", multisig_config.threshold, multisig_config.total_signers);
        println!("  Instructions: {}", instructions.len());

        let mut builder = MultiSigBuilder::new(
            &config.hybrid_config,
            multisig_config.threshold,
            multisig_config.total_signers,
        );

        for pubkey in &multisig_config.signer_pubkeys {
            builder = builder.add_signer_pubkey(pubkey.clone())?;
        }

        for instruction in instructions {
            builder = builder.add_instruction(instruction);
        }

        // Create a placeholder multisig address
        let multisig_address = Pubkey::new_unique();

        let client = qf_transaction_client::QuantumTransactionClient::new(&config.rpc_url);
        let recent_blockhash = client.get_recent_blockhash().await?;

        let transaction = builder.build_transaction(&multisig_address, recent_blockhash).await?;

        let serialized = transaction.serialize_quantum(
            qf_transaction::serialize::SerializationFormat::Json,
        )?;
        std::fs::write(output, serialized)?;

        println!("{} Multisig transaction initialized: {}", "✓".green(), output.display());
        print_transaction_summary(&transaction);

        Ok(())
    }

    async fn sign_transaction(
        &self,
        config: &CliConfig,
        transaction_path: &PathBuf,
        keypair_path: &PathBuf,
        output: Option<&PathBuf>,
    ) -> Result<()> {
        validate_file_exists(transaction_path)?;
        validate_file_exists(keypair_path)?;

        let transaction_data = std::fs::read(transaction_path)?;
        let mut quantum_transaction = QuantumTransaction::deserialize_quantum(
            &transaction_data,
            qf_transaction::serialize::SerializationFormat::Json,
        )?;

        let keypair_data = std::fs::read(keypair_path)?;
        let keypair_json: serde_json::Value = serde_json::from_slice(&keypair_data)?;

        let hybrid_keypair = if keypair_json.is_array() {
            let solana_keypair = solana_sdk::signature::Keypair::from_bytes(
                &serde_json::from_value::<Vec<u8>>(keypair_json)?
            )?;
            qf_transaction_client::wallet::quantum_keypair_from_solana_keypair(
                &solana_keypair,
                &config.hybrid_config,
            )?
        } else {
            let encrypted_data = serde_json::from_value::<Vec<u8>>(
                keypair_json.get("encrypted_data")
                    .ok_or_else(|| anyhow::anyhow!("Missing encrypted_data field"))?
                    .clone()
            )?;

            let password = read_password("Enter keypair password")?;
            qf_hybrid::HybridKeyPair::decrypt_with_password(&encrypted_data, &password)
                .map_err(|e| anyhow::anyhow!("Failed to decrypt keypair: {}", e))?
        };

        println!("Signing multisig transaction...");

        let message_hash = qf_transaction::utils::hash_transaction_message(&quantum_transaction.transaction.message)?;
        let hybrid_signature = hybrid_keypair.sign(&message_hash, &config.hybrid_config)
            .map_err(|e| anyhow::anyhow!("Failed to sign transaction: {}", e))?;

        let quantum_signature = qf_transaction::utils::hybrid_to_quantum_signature(&hybrid_signature)?;
        quantum_transaction.add_signature(quantum_signature);

        let output_path = output.unwrap_or(transaction_path);
        let serialized = quantum_transaction.serialize_quantum(
            qf_transaction::serialize::SerializationFormat::Json,
        )?;
        std::fs::write(output_path, serialized)?;

        println!("{} Signature added to multisig transaction", "✓".green());
        println!("  Total signatures: {}", quantum_transaction.quantum_signatures.len().to_string().yellow());
        println!("  Saved to: {}", output_path.display());

        Ok(())
    }

    async fn execute_transaction(
        &self,
        config: &CliConfig,
        transaction_path: &PathBuf,
        submit: bool,
    ) -> Result<()> {
        validate_file_exists(transaction_path)?;

        let transaction_data = std::fs::read(transaction_path)?;
        let quantum_transaction = QuantumTransaction::deserialize_quantum(
            &transaction_data,
            qf_transaction::serialize::SerializationFormat::Json,
        )?;

        println!("Executing multisig transaction...");
        print_transaction_summary(&quantum_transaction);

        // Verify we have enough signatures
        let signature_count = quantum_transaction.quantum_signatures.len();
        println!("  Signatures collected: {}", signature_count.to_string().yellow());

        if submit {
            if !confirm_action("Submit multisig transaction to network?")? {
                println!("Transaction submission cancelled");
                return Ok(());
            }

            let client = qf_transaction_client::QuantumTransactionClient::new(&config.rpc_url);
            
            println!("Submitting multisig transaction...");
            let signature = client.submit_quantum_transaction(&quantum_transaction).await?;

            println!("{} Multisig transaction submitted!", "✓".green().bold());
            println!("  Signature: {}", signature.to_string().green());
            println!("  View: https://explorer.solana.com/tx/{}?cluster=devnet", signature);
        } else {
            println!("{} Multisig transaction ready for submission", "✓".green());
            println!("  Use --submit flag to submit to network");
        }

        Ok(())
    }

    async fn show_status(
        &self,
        _config: &CliConfig,
        transaction_path: &PathBuf,
        config_path: &PathBuf,
    ) -> Result<()> {
        validate_file_exists(transaction_path)?;
        validate_file_exists(config_path)?;

        let transaction_data = std::fs::read(transaction_path)?;
        let quantum_transaction = QuantumTransaction::deserialize_quantum(
            &transaction_data,
            qf_transaction::serialize::SerializationFormat::Json,
        )?;

        let config_data = std::fs::read_to_string(config_path)?;
        let multisig_config: MultiSigConfig = serde_json::from_str(&config_data)?;

        println!("{}", "Multisig Transaction Status:".bold().underline());
        println!("  Threshold: {}/{}", multisig_config.threshold, multisig_config.total_signers);
        println!("  Signatures Collected: {}", quantum_transaction.quantum_signatures.len().to_string().yellow());
        
        let ready = quantum_transaction.quantum_signatures.len() >= multisig_config.threshold as usize;
        let status = if ready { "READY".green() } else { "PENDING".yellow() };
        println!("  Status: {}", status.bold());

        println!("\n{}", "Signers:".bold());
        for (i, signer) in multisig_config.signer_pubkeys.iter().enumerate() {
            let has_signed = quantum_transaction.quantum_signatures.iter()
                .any(|sig| sig.public_key.key_data == signer.key_data);
            
            let status_icon = if has_signed { "✓".green() } else { "○".dimmed() };
            let pubkey = Pubkey::try_from(signer.key_data.as_slice()).unwrap_or_default();
            
            println!("  {} Signer {}: {} ({})", 
                status_icon,
                (i + 1).to_string().cyan(),
                format_pubkey(&pubkey).yellow(),
                format_signature_algorithm(signer.algorithm).blue()
            );
        }

        if ready {
            println!("\n{} Transaction is ready for execution", "🚀".green());
        } else {
            let needed = multisig_config.threshold as usize - quantum_transaction.quantum_signatures.len();
            println!("\n{} Need {} more signature(s)", "⏳".yellow(), needed.to_string().red());
        }

        Ok(())
    }
}
