use clap::Subcommand;
use anyhow::Result;
use std::path::PathBuf;
use qf_dilithium::{
    constants::ParameterSet,
    serialize::{DilithiumPublicKey, DilithiumSecretKey, DilithiumSignature},
    sign::hash_message,
};
use qf_dilithium_client::{
    DilithiumRpcClient, DilithiumTransactionBuilder, submit_with_retry,
    TransactionRetryConfig, ClientResult,
};
use solana_client::rpc_client::RpcClient;
use solana_sdk::{
    signature::Keypair,
    pubkey::Pubkey,
    commitment_config::CommitmentConfig,
    instruction::AccountMeta,
};
use crate::{OutputFormat, parse_parameter_set};

#[derive(Subcommand)]
pub enum RpcCommands {
    Submit {
        #[arg(long, default_value = "https://api.devnet.solana.com")]
        rpc_url: String,
        
        #[arg(long)]
        program_id: String,
        
        #[arg(short, long)]
        public_key_file: PathBuf,
        
        #[arg(short, long)]
        signature_file: PathBuf,
        
        #[arg(short, long)]
        message_hash: String,
        
        #[arg(long)]
        payer_keypair: PathBuf,
        
        #[arg(long, default_value = "100000")]
        compute_units: u32,
        
        #[arg(long, default_value = "1000")]
        priority_fee: u64,
        
        #[arg(long)]
        simulate_only: bool,
    },
    BatchSubmit {
        #[arg(long, default_value = "https://api.devnet.solana.com")]
        rpc_url: String,
        
        #[arg(long)]
        program_id: String,
        
        #[arg(long)]
        batch_file: PathBuf,
        
        #[arg(long)]
        payer_keypair: PathBuf,
        
        #[arg(long, default_value = "200000")]
        compute_units: u32,
        
        #[arg(long, default_value = "2000")]
        priority_fee: u64,
        
        #[arg(long)]
        simulate_only: bool,
    },
    Status {
        #[arg(long, default_value = "https://api.devnet.solana.com")]
        rpc_url: String,
        
        #[arg(short, long)]
        signature: String,
    },
    Balance {
        #[arg(long, default_value = "https://api.devnet.solana.com")]
        rpc_url: String,
        
        #[arg(short, long)]
        address: String,
    },
    Airdrop {
        #[arg(long, default_value = "https://api.devnet.solana.com")]
        rpc_url: String,
        
        #[arg(short, long)]
        address: String,
        
        #[arg(long, default_value = "1.0")]
        amount: f64,
    },
}

pub async fn handle_rpc_command(
    command: RpcCommands,
    format: Option<OutputFormat>,
) -> Result<()> {
    match command {
        RpcCommands::Submit {
            rpc_url,
            program_id,
            public_key_file,
            signature_file,
            message_hash,
            payer_keypair,
            compute_units,
            priority_fee,
            simulate_only,
        } => {
            submit_dilithium_signature(
                &rpc_url,
                &program_id,
                &public_key_file,
                &signature_file,
                &message_hash,
                &payer_keypair,
                compute_units,
                priority_fee,
                simulate_only,
                format,
            ).await
        }
        
        RpcCommands::BatchSubmit {
            rpc_url,
            program_id,
            batch_file,
            payer_keypair,
            compute_units,
            priority_fee,
            simulate_only,
        } => {
            batch_submit_signatures(
                &rpc_url,
                &program_id,
                &batch_file,
                &payer_keypair,
                compute_units,
                priority_fee,
                simulate_only,
                format,
            ).await
        }
        
        RpcCommands::Status { rpc_url, signature } => {
            check_transaction_status(&rpc_url, &signature, format).await
        }
        
        RpcCommands::Balance { rpc_url, address } => {
            check_balance(&rpc_url, &address, format).await
        }
        
        RpcCommands::Airdrop { rpc_url, address, amount } => {
            request_airdrop(&rpc_url, &address, amount, format).await
        }
    }
}

async fn submit_dilithium_signature(
    rpc_url: &str,
    program_id: &str,
    public_key_file: &PathBuf,
    signature_file: &PathBuf,
    message_hash: &str,
    payer_keypair_file: &PathBuf,
    compute_units: u32,
    priority_fee: u64,
    simulate_only: bool,
    format: Option<OutputFormat>,
) -> Result<()> {
    let program_id = program_id.parse::<Pubkey>()?;
    let payer_keypair = read_keypair_file(payer_keypair_file)?;
    
    let public_key_data = std::fs::read_to_string(public_key_file)?;
    let public_key: DilithiumPublicKey = serde_json::from_str(&public_key_data)?;
    
    let signature_data = std::fs::read_to_string(signature_file)?;
    let signature: DilithiumSignature = serde_json::from_str(&signature_data)?;
    
    let message_hash_bytes = hex::decode(message_hash)?;
    let message_hash: [u8; 32] = message_hash_bytes.try_into()
        .map_err(|_| anyhow::anyhow!("Message hash must be 32 bytes"))?;
    
    let rpc_client = RpcClient::new(rpc_url.to_string());
    let recent_blockhash = rpc_client.get_latest_blockhash().await?;
    
    let accounts = vec![
        AccountMeta::new(payer_keypair.pubkey(), true),
    ];
    
    let transaction = DilithiumTransactionBuilder::new(program_id)
        .add_dilithium_verification(&public_key, &message_hash, &signature, accounts)?
        .set_compute_unit_limit(compute_units)
        .set_compute_unit_price(priority_fee)
        .build(&payer_keypair, recent_blockhash)?;
    
    if simulate_only {
        let simulation = rpc_client.simulate_transaction(&transaction).await?;
        
        match format.unwrap_or(OutputFormat::Text) {
            OutputFormat::Json => {
                println!("{}", serde_json::to_string_pretty(&simulation)?);
            }
            _ => {
                println!("Simulation successful!");
                if let Some(logs) = simulation.logs {
                    println!("Logs:");
                    for log in logs {
                        println!("  {}", log);
                    }
                }
                if let Some(units_consumed) = simulation.units_consumed {
                    println!("Compute units consumed: {}", units_consumed);
                }
            }
        }
    } else {
        let config = TransactionRetryConfig::default();
        let signature = submit_with_retry(&rpc_client, transaction, config).await?;
        
        match format.unwrap_or(OutputFormat::Text) {
            OutputFormat::Json => {
                let result = serde_json::json!({
                    "signature": signature.to_string(),
                    "status": "submitted"
                });
                println!("{}", serde_json::to_string_pretty(&result)?);
            }
            _ => {
                println!("Transaction submitted successfully!");
                println!("Signature: {}", signature);
                println!("Explorer: https://explorer.solana.com/tx/{}?cluster=devnet", signature);
            }
        }
    }
    
    Ok(())
}

async fn batch_submit_signatures(
    rpc_url: &str,
    program_id: &str,
    batch_file: &PathBuf,
    payer_keypair_file: &PathBuf,
    compute_units: u32,
    priority_fee: u64,
    simulate_only: bool,
    format: Option<OutputFormat>,
) -> Result<()> {
    let program_id = program_id.parse::<Pubkey>()?;
    let payer_keypair = read_keypair_file(payer_keypair_file)?;
    
    let batch_data = std::fs::read_to_string(batch_file)?;
    let batch: Vec<BatchItem> = serde_json::from_str(&batch_data)?;
    
    let rpc_client = RpcClient::new(rpc_url.to_string());
    let recent_blockhash = rpc_client.get_latest_blockhash().await?;
    
    let mut builder = DilithiumTransactionBuilder::new(program_id)
        .set_compute_unit_limit(compute_units)
        .set_compute_unit_price(priority_fee);
    
    for item in &batch {
        let message_hash_bytes = hex::decode(&item.message_hash)?;
        let message_hash: [u8; 32] = message_hash_bytes.try_into()
            .map_err(|_| anyhow::anyhow!("Message hash must be 32 bytes"))?;
        
        let accounts = vec![
            AccountMeta::new(payer_keypair.pubkey(), true),
        ];
        
        builder = builder.add_dilithium_verification(
            &item.public_key,
            &message_hash,
            &item.signature,
            accounts,
        )?;
    }
    
    let transaction = builder.build(&payer_keypair, recent_blockhash)?;
    
    if simulate_only {
        let simulation = rpc_client.simulate_transaction(&transaction).await?;
        
        match format.unwrap_or(OutputFormat::Text) {
            OutputFormat::Json => {
                println!("{}", serde_json::to_string_pretty(&simulation)?);
            }
            _ => {
                println!("Batch simulation successful!");
                println!("Verifications: {}", batch.len());
                if let Some(units_consumed) = simulation.units_consumed {
                    println!("Compute units consumed: {}", units_consumed);
                }
            }
        }
    } else {
        let config = TransactionRetryConfig::default();
        let signature = submit_with_retry(&rpc_client, transaction, config).await?;
        
        match format.unwrap_or(OutputFormat::Text) {
            OutputFormat::Json => {
                let result = serde_json::json!({
                    "signature": signature.to_string(),
                    "verifications": batch.len(),
                    "status": "submitted"
                });
                println!("{}", serde_json::to_string_pretty(&result)?);
            }
            _ => {
                println!("Batch transaction submitted successfully!");
                println!("Verifications: {}", batch.len());
                println!("Signature: {}", signature);
                println!("Explorer: https://explorer.solana.com/tx/{}?cluster=devnet", signature);
            }
        }
    }
    
    Ok(())
}

async fn check_transaction_status(
    rpc_url: &str,
    signature: &str,
    format: Option<OutputFormat>,
) -> Result<()> {
    let rpc_client = RpcClient::new(rpc_url.to_string());
    let signature = signature.parse()?;
    
    let status = rpc_client.get_signature_status_with_commitment(
        &signature,
        CommitmentConfig::confirmed(),
    ).await?;
    
    match format.unwrap_or(OutputFormat::Text) {
        OutputFormat::Json => {
            let result = serde_json::json!({
                "signature": signature.to_string(),
                "status": status
            });
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        _ => {
            println!("Transaction: {}", signature);
            match status {
                Some(Ok(())) => println!("Status: Confirmed"),
                Some(Err(e)) => println!("Status: Failed - {:?}", e),
                None => println!("Status: Not found or pending"),
            }
        }
    }
    
    Ok(())
}

async fn check_balance(
    rpc_url: &str,
    address: &str,
    format: Option<OutputFormat>,
) -> Result<()> {
    let rpc_client = RpcClient::new(rpc_url.to_string());
    let pubkey = address.parse::<Pubkey>()?;
    
    let balance = rpc_client.get_balance(&pubkey).await?;
    let sol_balance = balance as f64 / 1_000_000_000.0;
    
    match format.unwrap_or(OutputFormat::Text) {
        OutputFormat::Json => {
            let result = serde_json::json!({
                "address": address,
                "balance_lamports": balance,
                "balance_sol": sol_balance
            });
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        _ => {
            println!("Address: {}", address);
            println!("Balance: {} SOL ({} lamports)", sol_balance, balance);
        }
    }
    
    Ok(())
}

async fn request_airdrop(
    rpc_url: &str,
    address: &str,
    amount: f64,
    format: Option<OutputFormat>,
) -> Result<()> {
    let rpc_client = RpcClient::new(rpc_url.to_string());
    let pubkey = address.parse::<Pubkey>()?;
    let lamports = (amount * 1_000_000_000.0) as u64;
    
    let signature = rpc_client.request_airdrop(&pubkey, lamports).await?;
    
    match format.unwrap_or(OutputFormat::Text) {
        OutputFormat::Json => {
            let result = serde_json::json!({
                "address": address,
                "amount_sol": amount,
                "amount_lamports": lamports,
                "signature": signature.to_string()
            });
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        _ => {
            println!("Airdrop requested successfully!");
            println!("Address: {}", address);
            println!("Amount: {} SOL", amount);
            println!("Signature: {}", signature);
            println!("Explorer: https://explorer.solana.com/tx/{}?cluster=devnet", signature);
        }
    }
    
    Ok(())
}

fn read_keypair_file(file_path: &PathBuf) -> Result<Keypair> {
    let keypair_data = std::fs::read_to_string(file_path)?;
    let keypair_bytes: Vec<u8> = serde_json::from_str(&keypair_data)?;
    Ok(Keypair::from_bytes(&keypair_bytes)?)
}

#[derive(serde::Deserialize)]
struct BatchItem {
    public_key: DilithiumPublicKey,
    signature: DilithiumSignature,
    message_hash: String,
}

#[derive(Clone, Debug)]
pub enum OutputFormat {
    Json,
    Text,
}

impl std::str::FromStr for OutputFormat {
    type Err = String;
    
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "json" => Ok(OutputFormat::Json),
            "text" => Ok(OutputFormat::Text),
            _ => Err(format!("Invalid output format: {}", s)),
        }
    }
}
