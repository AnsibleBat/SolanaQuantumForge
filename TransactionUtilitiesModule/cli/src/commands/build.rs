use anyhow::Result;
use clap::{Args, Subcommand};
use colored::*;
use qf_transaction::{
    builder::{InstructionBuilder, TransactionBuilder},
    serialize::QuantumSerializable,
    types::*,
};
use solana_sdk::{
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    system_instruction,
};
use std::path::PathBuf;

use crate::{config::CliConfig, utils::*};

#[derive(Args)]
pub struct BuildCommand {
    #[command(subcommand)]
    action: BuildAction,
}

#[derive(Subcommand)]
enum BuildAction {
    Transfer {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    Custom {
        #[arg(long)]
        program_id: String,
        #[arg(long)]
        accounts: Vec<String>,
        #[arg(long)]
        data: Option<String>,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    FromJson {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

impl BuildCommand {
    pub async fn execute(&self, config: &CliConfig) -> Result<()> {
        match &self.action {
            BuildAction::Transfer { from, to, amount, output } => {
                self.build_transfer(config, from, to, amount, output.as_deref()).await
            }
            BuildAction::Custom { program_id, accounts, data, output } => {
                self.build_custom(config, program_id, accounts, data.as_deref(), output.as_deref()).await
            }
            BuildAction::FromJson { input, output } => {
                self.build_from_json(config, input, output.as_deref()).await
            }
        }
    }

    async fn build_transfer(
        &self,
        config: &CliConfig,
        from: &str,
        to: &str,
        amount: &str,
        output: Option<&std::path::Path>,
    ) -> Result<()> {
        let from_pubkey = parse_pubkey(from)?;
        let to_pubkey = parse_pubkey(to)?;
        let lamports = parse_lamports(amount)?;

        println!("Building transfer transaction...");
        println!("  From: {}", format_pubkey(&from_pubkey).cyan());
        println!("  To: {}", format_pubkey(&to_pubkey).cyan());
        println!("  Amount: {}", format_lamports(lamports).green());

        let instruction = if config.crypto_mode.is_post_quantum() {
            qf_transaction::utils::create_quantum_transfer_instruction(
                &from_pubkey,
                &to_pubkey,
                lamports,
                config.crypto_mode,
            )?
        } else {
            system_instruction::transfer(&from_pubkey, &to_pubkey, lamports)
        };

        let mut builder = TransactionBuilder::new(&config.hybrid_config)
            .fee_payer(from_pubkey)
            .add_instruction(instruction);

        let client = qf_transaction_client::QuantumTransactionClient::new(&config.rpc_url);
        let recent_blockhash = client.get_recent_blockhash().await?;
        builder = builder.recent_blockhash(recent_blockhash);

        let transaction = builder.build()?;
        let quantum_transaction = QuantumTransaction::new(transaction, config.crypto_mode);

        print_transaction_summary(&quantum_transaction);

        if let Some(output_path) = output {
            let serialized = quantum_transaction.serialize_quantum(
                qf_transaction::serialize::SerializationFormat::Json
            )?;
            std::fs::write(output_path, serialized)?;
            println!("{} Transaction saved to: {}", "✓".green(), output_path.display());
        } else {
            let serialized = quantum_transaction.serialize_to_string(
                qf_transaction::serialize::SerializationFormat::Json
            )?;
            println!("\n{}", "Transaction JSON:".bold());
            println!("{}", serialized);
        }

        Ok(())
    }

    async fn build_custom(
        &self,
        config: &CliConfig,
        program_id: &str,
        accounts: &[String],
        data: Option<&str>,
        output: Option<&std::path::Path>,
    ) -> Result<()> {
        let program_pubkey = parse_pubkey(program_id)?;
        
        println!("Building custom instruction...");
        println!("  Program ID: {}", format_pubkey(&program_pubkey).cyan());

        let mut account_metas = Vec::new();
        for account_str in accounts {
            let parts: Vec<&str> = account_str.split(',').collect();
            if parts.len() != 3 {
                return Err(anyhow::anyhow!(
                    "Invalid account format. Expected: pubkey,writable,signer"
                ));
            }

            let pubkey = parse_pubkey(parts[0])?;
            let is_writable = parts[1].parse::<bool>()?;
            let is_signer = parts[2].parse::<bool>()?;

            let account_meta = if is_signer {
                if is_writable {
                    AccountMeta::new(pubkey, true)
                } else {
                    AccountMeta::new_readonly(pubkey, true)
                }
            } else {
                if is_writable {
                    AccountMeta::new(pubkey, false)
                } else {
                    AccountMeta::new_readonly(pubkey, false)
                }
            };

            account_metas.push(account_meta);
            println!("  Account: {} (W:{}, S:{})", 
                format_pubkey(&pubkey).yellow(), 
                is_writable, 
                is_signer
            );
        }

        let instruction_data = if let Some(data_str) = data {
            if data_str.starts_with("0x") {
                hex::decode(&data_str[2..])?
            } else {
                data_str.as_bytes().to_vec()
            }
        } else {
            Vec::new()
        };

        let instruction = if config.crypto_mode.is_post_quantum() {
            InstructionBuilder::new_quantum_signed(
                program_pubkey,
                account_metas,
                instruction_data,
                qf_hybrid::HybridSignature::default(),
            )?
        } else {
            Instruction {
                program_id: program_pubkey,
                accounts: account_metas,
                data: instruction_data,
            }
        };

        let fee_payer = if let Some(first_signer) = instruction.accounts.iter()
            .find(|acc| acc.is_signer) {
            first_signer.pubkey
        } else {
            return Err(anyhow::anyhow!("No signer account found for fee payer"));
        };

        let mut builder = TransactionBuilder::new(&config.hybrid_config)
            .fee_payer(fee_payer)
            .add_instruction(instruction);

        let client = qf_transaction_client::QuantumTransactionClient::new(&config.rpc_url);
        let recent_blockhash = client.get_recent_blockhash().await?;
        builder = builder.recent_blockhash(recent_blockhash);

        let transaction = builder.build()?;
        let quantum_transaction = QuantumTransaction::new(transaction, config.crypto_mode);

        print_transaction_summary(&quantum_transaction);

        if let Some(output_path) = output {
            let serialized = quantum_transaction.serialize_quantum(
                qf_transaction::serialize::SerializationFormat::Json
            )?;
            std::fs::write(output_path, serialized)?;
            println!("{} Transaction saved to: {}", "✓".green(), output_path.display());
        } else {
            let serialized = quantum_transaction.serialize_to_string(
                qf_transaction::serialize::SerializationFormat::Json
            )?;
            println!("\n{}", "Transaction JSON:".bold());
            println!("{}", serialized);
        }

        Ok(())
    }

    async fn build_from_json(
        &self,
        config: &CliConfig,
        input: &std::path::Path,
        output: Option<&std::path::Path>,
    ) -> Result<()> {
        validate_file_exists(input)?;

        println!("Building transaction from JSON...");
        println!("  Input: {}", input.display().cyan());

        let json_data = parse_json_file(input)?;
        
        let instructions: Vec<Instruction> = serde_json::from_value(
            json_data.get("instructions")
                .ok_or_else(|| anyhow::anyhow!("Missing 'instructions' field in JSON"))?
                .clone()
        )?;

        let fee_payer: Pubkey = serde_json::from_value(
            json_data.get("fee_payer")
                .ok_or_else(|| anyhow::anyhow!("Missing 'fee_payer' field in JSON"))?
                .clone()
        )?;

        let mut builder = TransactionBuilder::new(&config.hybrid_config)
            .fee_payer(fee_payer);

        for instruction in instructions {
            builder = builder.add_instruction(instruction);
        }

        let client = qf_transaction_client::QuantumTransactionClient::new(&config.rpc_url);
        let recent_blockhash = client.get_recent_blockhash().await?;
        builder = builder.recent_blockhash(recent_blockhash);

        let transaction = builder.build()?;
        let quantum_transaction = QuantumTransaction::new(transaction, config.crypto_mode);

        print_transaction_summary(&quantum_transaction);

        if let Some(output_path) = output {
            let serialized = quantum_transaction.serialize_quantum(
                qf_transaction::serialize::SerializationFormat::Json
            )?;
            std::fs::write(output_path, serialized)?;
            println!("{} Transaction saved to: {}", "✓".green(), output_path.display());
        } else {
            let serialized = quantum_transaction.serialize_to_string(
                qf_transaction::serialize::SerializationFormat::Json
            )?;
            println!("\n{}", "Transaction JSON:".bold());
            println!("{}", serialized);
        }

        Ok(())
    }
}
