use clap::Subcommand;
use anyhow::Result;
use std::path::PathBuf;
use qf_dilithium::{
    constants::ParameterSet,
    serialize::{DilithiumSecretKey, DilithiumSignature},
    sign::{sign_direct, sign_prehashed, sign_hash, hash_message},
};
use crate::{OutputFormat, parse_parameter_set};

#[derive(Subcommand)]
pub enum SignCommands {
    Message {
        #[arg(short, long, default_value = "dilithium3")]
        parameter_set: String,
        
        #[arg(short, long)]
        secret_key: String,
        
        #[arg(short, long)]
        message: String,
        
        #[arg(short, long)]
        output: Option<PathBuf>,
        
        #[arg(long)]
        prehash: bool,
    },
    File {
        #[arg(short, long, default_value = "dilithium3")]
        parameter_set: String,
        
        #[arg(short, long)]
        secret_key: String,
        
        #[arg(short, long)]
        file: PathBuf,
        
        #[arg(short, long)]
        output: Option<PathBuf>,
        
        #[arg(long)]
        prehash: bool,
    },
    Hash {
        #[arg(short, long, default_value = "dilithium3")]
        parameter_set: String,
        
        #[arg(short, long)]
        secret_key: String,
        
        #[arg(long)]
        hash: String,
        
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    Batch {
        #[arg(short, long, default_value = "dilithium3")]
        parameter_set: String,
        
        #[arg(short, long)]
        secret_key: String,
        
        #[arg(short, long)]
        input_file: PathBuf,
        
        #[arg(short, long)]
        output: Option<PathBuf>,
        
        #[arg(long)]
        prehash: bool,
    },
}

pub async fn handle_sign_command(command: SignCommands, format: OutputFormat) -> Result<()> {
    match command {
        SignCommands::Message { parameter_set, secret_key, message, output, prehash } => {
            let param_set = parse_parameter_set(&parameter_set)?;
            let sk = parse_secret_key(&secret_key, param_set)?;
            
            let signature = if prehash {
                sign_prehashed(&sk, message.as_bytes())?
            } else {
                sign_direct(&sk, message.as_bytes())?
            };
            
            output_signature(&signature, output, format).await
        }
        SignCommands::File { parameter_set, secret_key, file, output, prehash } => {
            let param_set = parse_parameter_set(&parameter_set)?;
            let sk = parse_secret_key(&secret_key, param_set)?;
            let file_content = tokio::fs::read(&file).await?;
            
            let signature = if prehash {
                sign_prehashed(&sk, &file_content)?
            } else {
                sign_direct(&sk, &file_content)?
            };
            
            output_signature(&signature, output, format).await
        }
        SignCommands::Hash { parameter_set, secret_key, hash, output } => {
            let param_set = parse_parameter_set(&parameter_set)?;
            let sk = parse_secret_key(&secret_key, param_set)?;
            let hash_bytes = parse_hash(&hash)?;
            
            let signature = sign_hash(&sk, &hash_bytes)?;
            
            output_signature(&signature, output, format).await
        }
        SignCommands::Batch { parameter_set, secret_key, input_file, output, prehash } => {
            let param_set = parse_parameter_set(&parameter_set)?;
            let sk = parse_secret_key(&secret_key, param_set)?;
            
            let input_content = tokio::fs::read_to_string(&input_file).await?;
            let messages: Vec<&str> = input_content.lines().collect();
            
            let mut signatures = Vec::new();
            for message in messages {
                let signature = if prehash {
                    sign_prehashed(&sk, message.as_bytes())?
                } else {
                    sign_direct(&sk, message.as_bytes())?
                };
                signatures.push(signature);
            }
            
            output_batch_signatures(&signatures, output, format).await
        }
    }
}

async fn output_signature(
    signature: &DilithiumSignature,
    output: Option<PathBuf>,
    format: OutputFormat,
) -> Result<()> {
    let output_data = match format {
        OutputFormat::Json => {
            serde_json::json!({
                "parameter_set": signature.parameter_set.name(),
                "signature": signature.to_hex(),
                "signature_base64": signature.to_base64(),
                "size_bytes": signature.size()
            })
        }
        OutputFormat::Hex => {
            serde_json::json!({
                "signature": signature.to_hex()
            })
        }
        OutputFormat::Base64 => {
            serde_json::json!({
                "signature": signature.to_base64()
            })
        }
        OutputFormat::Text => {
            serde_json::json!({
                "message": "Message signed successfully",
                "parameter_set": signature.parameter_set.name(),
                "signature_hex": signature.to_hex(),
                "size_bytes": signature.size()
            })
        }
    };
    
    let output_string = match format {
        OutputFormat::Text => {
            let mut result = String::new();
            result.push_str(&format!("Message signed successfully\n"));
            result.push_str(&format!("Parameter Set: {}\n", signature.parameter_set.name()));
            result.push_str(&format!("Signature (hex): {}\n", signature.to_hex()));
            result.push_str(&format!("Size: {} bytes\n", signature.size()));
            result
        }
        _ => serde_json::to_string_pretty(&output_data)?,
    };
    
    match output {
        Some(path) => {
            tokio::fs::write(&path, &output_string).await?;
            println!("Signature written to: {}", path.display());
        }
        None => {
            print!("{}", output_string);
        }
    }
    
    Ok(())
}

async fn output_batch_signatures(
    signatures: &[DilithiumSignature],
    output: Option<PathBuf>,
    format: OutputFormat,
) -> Result<()> {
    let output_data = match format {
        OutputFormat::Json => {
            let sigs: Vec<_> = signatures.iter().map(|sig| {
                serde_json::json!({
                    "parameter_set": sig.parameter_set.name(),
                    "signature": sig.to_hex(),
                    "signature_base64": sig.to_base64(),
                    "size_bytes": sig.size()
                })
            }).collect();
            serde_json::json!({
                "signatures": sigs,
                "count": signatures.len()
            })
        }
        OutputFormat::Hex => {
            let sigs: Vec<_> = signatures.iter().map(|sig| sig.to_hex()).collect();
            serde_json::json!({
                "signatures": sigs
            })
        }
        OutputFormat::Base64 => {
            let sigs: Vec<_> = signatures.iter().map(|sig| sig.to_base64()).collect();
            serde_json::json!({
                "signatures": sigs
            })
        }
        OutputFormat::Text => {
            serde_json::json!({
                "message": format!("{} messages signed successfully", signatures.len()),
                "signatures": signatures.iter().map(|sig| sig.to_hex()).collect::<Vec<_>>()
            })
        }
    };
    
    let output_string = match format {
        OutputFormat::Text => {
            let mut result = String::new();
            result.push_str(&format!("{} messages signed successfully\n", signatures.len()));
            for (i, signature) in signatures.iter().enumerate() {
                result.push_str(&format!("Signature {}: {}\n", i + 1, signature.to_hex()));
            }
            result
        }
        _ => serde_json::to_string_pretty(&output_data)?,
    };
    
    match output {
        Some(path) => {
            tokio::fs::write(&path, &output_string).await?;
            println!("Batch signatures written to: {}", path.display());
        }
        None => {
            print!("{}", output_string);
        }
    }
    
    Ok(())
}

fn parse_secret_key(key_str: &str, param_set: ParameterSet) -> Result<DilithiumSecretKey> {
    if key_str.len() == param_set.secret_key_size() * 2 {
        let key_bytes = hex::decode(key_str)?;
        DilithiumSecretKey::from_bytes(param_set, &key_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid secret key: {:?}", e))
    } else if key_str.starts_with('{') {
        let json: serde_json::Value = serde_json::from_str(key_str)?;
        let hex_key = json["secret_key"].as_str()
            .ok_or_else(|| anyhow::anyhow!("No secret_key field in JSON"))?;
        let key_bytes = hex::decode(hex_key)?;
        DilithiumSecretKey::from_bytes(param_set, &key_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid secret key: {:?}", e))
    } else {
        let key_bytes = base64::decode(key_str)?;
        DilithiumSecretKey::from_bytes(param_set, &key_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid secret key: {:?}", e))
    }
}

fn parse_hash(hash_str: &str) -> Result<[u8; 32]> {
    if hash_str.len() == 64 {
        let hash_bytes = hex::decode(hash_str)?;
        if hash_bytes.len() == 32 {
            let mut result = [0u8; 32];
            result.copy_from_slice(&hash_bytes);
            Ok(result)
        } else {
            Err(anyhow::anyhow!("Hash must be exactly 32 bytes"))
        }
    } else if hash_str.len() == 44 && hash_str.ends_with('=') {
        let hash_bytes = base64::decode(hash_str)?;
        if hash_bytes.len() == 32 {
            let mut result = [0u8; 32];
            result.copy_from_slice(&hash_bytes);
            Ok(result)
        } else {
            Err(anyhow::anyhow!("Hash must be exactly 32 bytes"))
        }
    } else {
        let hash_bytes = hash_message(hash_str.as_bytes());
        Ok(hash_bytes)
    }
}