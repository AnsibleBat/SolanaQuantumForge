use clap::Subcommand;
use anyhow::Result;
use std::path::PathBuf;
use qf_dilithium::{
    constants::ParameterSet,
    keygen::{generate_keypair_random, generate_keypair_from_seed, derive_keypair, utils},
    serialize::DilithiumKeypair,
};
use crate::{OutputFormat, parse_parameter_set};

#[derive(Subcommand)]
pub enum KeygenCommands {
    Random {
        #[arg(short, long, default_value = "dilithium3")]
        parameter_set: String,
        
        #[arg(short, long)]
        output: Option<PathBuf>,
        
        #[arg(long)]
        public_key_only: bool,
    },
    FromSeed {
        #[arg(short, long, default_value = "dilithium3")]
        parameter_set: String,
        
        #[arg(short, long)]
        seed: String,
        
        #[arg(short, long)]
        output: Option<PathBuf>,
        
        #[arg(long)]
        public_key_only: bool,
    },
    Derive {
        #[arg(short, long, default_value = "dilithium3")]
        parameter_set: String,
        
        #[arg(short, long)]
        seed: String,
        
        #[arg(short, long)]
        path: String,
        
        #[arg(short, long)]
        output: Option<PathBuf>,
        
        #[arg(long)]
        public_key_only: bool,
    },
    Mnemonic {
        #[arg(short, long, default_value = "dilithium3")]
        parameter_set: String,
        
        #[arg(short, long)]
        mnemonic: String,
        
        #[arg(long, default_value = "")]
        passphrase: String,
        
        #[arg(short, long)]
        output: Option<PathBuf>,
        
        #[arg(long)]
        public_key_only: bool,
    },
}

pub async fn handle_keygen_command(command: KeygenCommands, format: OutputFormat) -> Result<()> {
    match command {
        KeygenCommands::Random { parameter_set, output, public_key_only } => {
            let param_set = parse_parameter_set(&parameter_set)?;
            let keypair = generate_keypair_random(param_set)?;
            output_keypair(&keypair, output, format, public_key_only).await
        }
        KeygenCommands::FromSeed { parameter_set, seed, output, public_key_only } => {
            let param_set = parse_parameter_set(&parameter_set)?;
            let seed_bytes = parse_seed(&seed)?;
            let keypair = generate_keypair_from_seed(param_set, &seed_bytes)?;
            output_keypair(&keypair, output, format, public_key_only).await
        }
        KeygenCommands::Derive { parameter_set, seed, path, output, public_key_only } => {
            let param_set = parse_parameter_set(&parameter_set)?;
            let seed_bytes = parse_seed(&seed)?;
            let derivation_path = parse_derivation_path(&path)?;
            let keypair = derive_keypair(param_set, &seed_bytes, &derivation_path)?;
            output_keypair(&keypair, output, format, public_key_only).await
        }
        KeygenCommands::Mnemonic { parameter_set, mnemonic, passphrase, output, public_key_only } => {
            let param_set = parse_parameter_set(&parameter_set)?;
            let seed_bytes = utils::mnemonic_to_seed(&mnemonic, &passphrase);
            let keypair = generate_keypair_from_seed(param_set, &seed_bytes)?;
            output_keypair(&keypair, output, format, public_key_only).await
        }
    }
}

async fn output_keypair(
    keypair: &DilithiumKeypair,
    output: Option<PathBuf>,
    format: OutputFormat,
    public_key_only: bool,
) -> Result<()> {
    let output_data = match format {
        OutputFormat::Json => {
            if public_key_only {
                serde_json::json!({
                    "parameter_set": keypair.parameter_set().name(),
                    "public_key": keypair.public_key.to_hex(),
                    "public_key_base64": keypair.public_key.to_base64(),
                    "size_bytes": keypair.public_key.size()
                })
            } else {
                serde_json::json!({
                    "parameter_set": keypair.parameter_set().name(),
                    "public_key": keypair.public_key.to_hex(),
                    "public_key_base64": keypair.public_key.to_base64(),
                    "secret_key": keypair.secret_key.to_hex(),
                    "secret_key_base64": keypair.secret_key.to_base64(),
                    "public_key_size": keypair.public_key.size(),
                    "secret_key_size": keypair.secret_key.size()
                })
            }
        }
        OutputFormat::Hex => {
            if public_key_only {
                serde_json::json!({
                    "public_key": keypair.public_key.to_hex()
                })
            } else {
                serde_json::json!({
                    "public_key": keypair.public_key.to_hex(),
                    "secret_key": keypair.secret_key.to_hex()
                })
            }
        }
        OutputFormat::Base64 => {
            if public_key_only {
                serde_json::json!({
                    "public_key": keypair.public_key.to_base64()
                })
            } else {
                serde_json::json!({
                    "public_key": keypair.public_key.to_base64(),
                    "secret_key": keypair.secret_key.to_base64()
                })
            }
        }
        OutputFormat::Text => {
            if public_key_only {
                serde_json::json!({
                    "message": "Public key generated successfully",
                    "parameter_set": keypair.parameter_set().name(),
                    "public_key_hex": keypair.public_key.to_hex(),
                    "size_bytes": keypair.public_key.size()
                })
            } else {
                serde_json::json!({
                    "message": "Keypair generated successfully",
                    "parameter_set": keypair.parameter_set().name(),
                    "public_key_hex": keypair.public_key.to_hex(),
                    "secret_key_hex": keypair.secret_key.to_hex(),
                    "public_key_size": keypair.public_key.size(),
                    "secret_key_size": keypair.secret_key.size()
                })
            }
        }
    };
    
    let output_string = match format {
        OutputFormat::Text => {
            let mut result = String::new();
            if public_key_only {
                result.push_str(&format!("Public key generated successfully\n"));
                result.push_str(&format!("Parameter Set: {}\n", keypair.parameter_set().name()));
                result.push_str(&format!("Public Key (hex): {}\n", keypair.public_key.to_hex()));
                result.push_str(&format!("Size: {} bytes\n", keypair.public_key.size()));
            } else {
                result.push_str(&format!("Keypair generated successfully\n"));
                result.push_str(&format!("Parameter Set: {}\n", keypair.parameter_set().name()));
                result.push_str(&format!("Public Key (hex): {}\n", keypair.public_key.to_hex()));
                result.push_str(&format!("Secret Key (hex): {}\n", keypair.secret_key.to_hex()));
                result.push_str(&format!("Public Key Size: {} bytes\n", keypair.public_key.size()));
                result.push_str(&format!("Secret Key Size: {} bytes\n", keypair.secret_key.size()));
            }
            result
        }
        _ => serde_json::to_string_pretty(&output_data)?,
    };
    
    match output {
        Some(path) => {
            tokio::fs::write(&path, &output_string).await?;
            println!("Keypair written to: {}", path.display());
        }
        None => {
            print!("{}", output_string);
        }
    }
    
    Ok(())
}

fn parse_seed(seed_str: &str) -> Result<Vec<u8>> {
    if seed_str.len() == 64 {
        hex::decode(seed_str).map_err(|e| anyhow::anyhow!("Invalid hex seed: {}", e))
    } else if seed_str.len() == 44 && seed_str.ends_with('=') {
        base64::decode(seed_str).map_err(|e| anyhow::anyhow!("Invalid base64 seed: {}", e))
    } else {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(seed_str.as_bytes());
        Ok(hasher.finalize().to_vec())
    }
}

fn parse_derivation_path(path_str: &str) -> Result<Vec<u32>> {
    let path_str = path_str.trim_start_matches("m/");
    let parts: Result<Vec<u32>, _> = path_str
        .split('/')
        .map(|part| {
            let part = part.trim_end_matches('\'');
            part.parse::<u32>()
        })
        .collect();
    
    parts.map_err(|e| anyhow::anyhow!("Invalid derivation path: {}", e))
}