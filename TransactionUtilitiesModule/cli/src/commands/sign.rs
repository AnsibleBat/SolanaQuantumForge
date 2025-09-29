use anyhow::Result;
use clap::Args;
use colored::*;
use qf_transaction::{
    serialize::QuantumSerializable,
    types::*,
};
use qf_transaction_client::wallet::{QuantumWallet, create_quantum_keypair};
use std::path::PathBuf;

use crate::{config::CliConfig, utils::*};

#[derive(Args)]
pub struct SignCommand {
    #[arg(short, long)]
    transaction: PathBuf,

    #[arg(short, long)]
    keypair: Option<PathBuf>,

    #[arg(long)]
    wallet: Option<PathBuf>,

    #[arg(long)]
    signers: Vec<String>,

    #[arg(short, long)]
    output: Option<PathBuf>,

    #[arg(long)]
    verify_after_signing: bool,

    #[arg(long)]
    show_signature_details: bool,
}

impl SignCommand {
    pub async fn execute(&self, config: &CliConfig) -> Result<()> {
        validate_file_exists(&self.transaction)?;

        println!("Loading transaction from: {}", self.transaction.display().cyan());

        let transaction_data = std::fs::read(&self.transaction)?;
        let mut quantum_transaction = QuantumTransaction::deserialize_quantum(
            &transaction_data,
            qf_transaction::serialize::SerializationFormat::Json,
        )?;

        print_transaction_summary(&quantum_transaction);

        if let Some(keypair_path) = &self.keypair {
            self.sign_with_keypair(config, &mut quantum_transaction, keypair_path).await?;
        } else if let Some(wallet_path) = &self.wallet {
            self.sign_with_wallet(config, &mut quantum_transaction, wallet_path).await?;
        } else if !self.signers.is_empty() {
            self.sign_with_signers(config, &mut quantum_transaction, &self.signers).await?;
        } else {
            return Err(anyhow::anyhow!("No signing method specified. Use --keypair, --wallet, or --signers"));
        }

        if self.verify_after_signing {
            println!("\n{}", "Verifying signatures...".bold());
            let is_valid = qf_transaction::verify::verify_transaction_offline(
                &quantum_transaction,
                &config.hybrid_config,
            )?;

            if is_valid {
                println!("{} All signatures verified successfully", "✓".green());
            } else {
                println!("{} Signature verification failed", "✗".red());
                return Err(anyhow::anyhow!("Signature verification failed"));
            }
        }

        if self.show_signature_details {
            self.print_signature_details(&quantum_transaction);
        }

        let output_path = self.output.as_ref().unwrap_or(&self.transaction);
        let serialized = quantum_transaction.serialize_quantum(
            qf_transaction::serialize::SerializationFormat::Json,
        )?;
        std::fs::write(output_path, serialized)?;

        println!("{} Signed transaction saved to: {}", "✓".green(), output_path.display());

        Ok(())
    }

    async fn sign_with_keypair(
        &self,
        config: &CliConfig,
        transaction: &mut QuantumTransaction,
        keypair_path: &PathBuf,
    ) -> Result<()> {
        validate_file_exists(keypair_path)?;

        println!("Loading keypair from: {}", keypair_path.display().cyan());

        let keypair_data = std::fs::read(keypair_path)?;
        let keypair_json: serde_json::Value = serde_json::from_slice(&keypair_data)?;

        // Handle both Solana keypair format and quantum keypair format
        let hybrid_keypair = if keypair_json.is_array() {
            // Solana keypair format
            let solana_keypair = solana_sdk::signature::Keypair::from_bytes(
                &serde_json::from_value::<Vec<u8>>(keypair_json)?
            )?;
            qf_transaction_client::wallet::quantum_keypair_from_solana_keypair(
                &solana_keypair,
                &config.hybrid_config,
            )?
        } else {
            // Quantum keypair format
            let encrypted_data = serde_json::from_value::<Vec<u8>>(
                keypair_json.get("encrypted_data")
                    .ok_or_else(|| anyhow::anyhow!("Missing encrypted_data field"))?
                    .clone()
            )?;

            let password = read_password("Enter keypair password")?;
            qf_hybrid::HybridKeyPair::decrypt_with_password(&encrypted_data, &password)
                .map_err(|e| anyhow::anyhow!("Failed to decrypt keypair: {}", e))?
        };

        let message_hash = qf_transaction::utils::hash_transaction_message(&transaction.transaction.message)?;
        let hybrid_signature = hybrid_keypair.sign(&message_hash, &config.hybrid_config)
            .map_err(|e| anyhow::anyhow!("Failed to sign transaction: {}", e))?;

        let quantum_signature = qf_transaction::utils::hybrid_to_quantum_signature(&hybrid_signature)?;
        transaction.add_signature(quantum_signature);

        println!("{} Transaction signed with keypair", "✓".green());

        Ok(())
    }

    async fn sign_with_wallet(
        &self,
        config: &CliConfig,
        transaction: &mut QuantumTransaction,
        wallet_path: &PathBuf,
    ) -> Result<()> {
        validate_file_exists(wallet_path)?;

        println!("Loading wallet from: {}", wallet_path.display().cyan());

        let wallet_data = std::fs::read(wallet_path)?;
        let wallet_json: serde_json::Value = serde_json::from_slice(&wallet_data)?;

        let password = read_password("Enter wallet password")?;

        // Load wallet (simplified - in practice would have proper wallet format)
        let mut wallet = QuantumWallet::new(config.hybrid_config.clone());

        // Extract required signers from transaction
        let required_signers = qf_transaction::utils::extract_required_signers(&transaction.transaction)?;

        println!("Required signers: {}", required_signers.len());
        for signer in &required_signers {
            println!("  {}", format_pubkey(signer).yellow());
        }

        // Sign with available keypairs in wallet
        wallet.sign_transaction(transaction, &required_signers).await?;

        println!("{} Transaction signed with wallet", "✓".green());

        Ok(())
    }

    async fn sign_with_signers(
        &self,
        config: &CliConfig,
        transaction: &mut QuantumTransaction,
        signers: &[String],
    ) -> Result<()> {
        println!("Signing with {} signer(s)...", signers.len());

        for signer_str in signers {
            let parts: Vec<&str> = signer_str.split(':').collect();
            if parts.len() != 2 {
                return Err(anyhow::anyhow!(
                    "Invalid signer format. Expected: pubkey:keypair_path"
                ));
            }

            let pubkey = parse_pubkey(parts[0])?;
            let keypair_path = PathBuf::from(parts[1]);

            validate_file_exists(&keypair_path)?;

            println!("  Signing with: {}", format_pubkey(&pubkey).cyan());

            let keypair_data = std::fs::read(&keypair_path)?;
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

                let password = read_password(&format!("Enter password for {}", format_pubkey(&pubkey)))?;
                qf_hybrid::HybridKeyPair::decrypt_with_password(&encrypted_data, &password)
                    .map_err(|e| anyhow::anyhow!("Failed to decrypt keypair: {}", e))?
            };

            let message_hash = qf_transaction::utils::hash_transaction_message(&transaction.transaction.message)?;
            let hybrid_signature = hybrid_keypair.sign(&message_hash, &config.hybrid_config)
                .map_err(|e| anyhow::anyhow!("Failed to sign transaction: {}", e))?;

            let quantum_signature = qf_transaction::utils::hybrid_to_quantum_signature(&hybrid_signature)?;
            transaction.add_signature(quantum_signature);

            println!("    {} Signed", "✓".green());
        }

        Ok(())
    }

    fn print_signature_details(&self, transaction: &QuantumTransaction) {
        println!("\n{}", "Signature Details:".bold().underline());
        
        for (i, signature) in transaction.quantum_signatures.iter().enumerate() {
            println!("  Signature {}:", (i + 1).to_string().cyan());
            println!("    Algorithm: {}", format_signature_algorithm(signature.algorithm).yellow());
            println!("    Size: {} bytes", signature.signature_data.len().to_string().blue());
            
            if let Some(key_id) = &signature.public_key.key_id {
                println!("    Key ID: {}", key_id.green());
            }
            
            let signature_preview = if signature.signature_data.len() > 16 {
                format!("{}...{}", 
                    hex::encode(&signature.signature_data[..8]),
                    hex::encode(&signature.signature_data[signature.signature_data.len()-8..])
                )
            } else {
                hex::encode(&signature.signature_data)
            };
            println!("    Data: {}", signature_preview.dimmed());
        }

        let total_signature_size: usize = transaction.quantum_signatures.iter()
            .map(|sig| sig.signature_data.len())
            .sum();
        
        println!("  Total Signature Size: {} bytes", total_signature_size.to_string().blue());
    }
}
