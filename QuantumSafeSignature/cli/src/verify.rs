use clap::Subcommand;
use anyhow::Result;
use std::path::PathBuf;
use qf_dilithium::{
    constants::ParameterSet,
    serialize::{DilithiumPublicKey, DilithiumSignature},
    verify::{verify_direct, verify_prehashed, verify_hash, batch_verify},
    sign::hash_message,
};
use crate::{OutputFormat, parse_parameter_set};

#[derive(Subcommand)]
pub enum VerifyCommands {
    Message {
        #[arg(short, long, default_value = "dilithium3")]
        parameter_set: String,
        
        #[arg(short, long)]
        public_key: String,
        
        #[arg(short, long)]
        message: String,
        
        #[arg(short, long)]
        signature: String,
        
        #[arg(long)]
        prehash: bool,
    },
    File {
        #[arg(short, long, default_value = "dilithium3")]
        parameter_set: String,
        
        #[arg(short, long)]
        public_key: String,
        
        #[arg(short, long)]
        file: PathBuf,
        
        #[arg(short, long)]
        signature: String,
        
        #[arg(long)]
        prehash: bool,
    },
    Hash {
        #[arg(short, long, default_value = "dilithium3")]
        parameter_set: String,
        
        #[arg(short, long)]
        public_key: String,
        
        #[arg(long)]
        hash: String,
        
        #[arg(short, long)]
        signature: String,
    },
    Batch {
        #[arg(short, long, default_value = "dilithium3")]
        parameter_set: String,
        
        #[arg(short, long)]
        public_key: String,
        
        #[arg(short, long)]
        input_file: PathBuf,
        
        #[arg(short, long)]
        signatures_file: PathBuf,
        
        #[arg(long)]
        prehash: bool,
    },
    Multisig {
        #[arg(short, long, default_value = "dilithium3")]
        parameter_set: String,
        
        #[arg(short, long)]
        public_keys: Vec<String>,
        
        #[arg(short, long)]
        message: String,
        
        #[arg(short, long)]
        signatures: Vec<String>,
        
        #[arg(long, default_value = "1")]
        threshold: usize,
        
        #[arg(long)]
        prehash: bool,
    },
}

pub async fn handle_verify_command(command: VerifyCommands, format: OutputFormat) -> Result<()> {
    match command {
        VerifyCommands::Message { parameter_set, public_key, message, signature, prehash } => {
            let param_set = parse_parameter_set(&parameter_set)?;
            let pk = parse_public_key(&public_key, param_set)?;
            let sig = parse_signature(&signature, param_set)?;
            
            let is_valid = if prehash {
                verify_prehashed(&pk, message.as_bytes(), &sig)?
            } else {
                verify_direct(&pk, message.as_bytes(), &sig)?
            };
            
            output_verification_result(is_valid, format).await
        }
        VerifyCommands::File { parameter_set, public_key, file, signature, prehash } => {
            let param_set = parse_parameter_set(&parameter_set)?;
            let pk = parse_public_key(&public_key, param_set)?;
            let sig = parse_signature(&signature, param_set)?;
            let file_content = tokio::fs::read(&file).await?;
            
            let is_valid = if prehash {
                verify_prehashed(&pk, &file_content, &sig)?
            } else {
                verify_direct(&pk, &file_content, &sig)?
            };
            
            output_verification_result(is_valid, format).await
        }
        VerifyCommands::Hash { parameter_set, public_key, hash, signature } => {
            let param_set = parse_parameter_set(&parameter_set)?;
            let pk = parse_public_key(&public_key, param_set)?;
            let sig = parse_signature(&signature, param_set)?;
            let hash_bytes = parse_hash(&hash)?;
            
            let is_valid = verify_hash(&pk, &hash_bytes, &sig)?;
            
            output_verification_result(is_valid, format).await
        }
        VerifyCommands::Batch { parameter_set, public_key, input_file, signatures_file, prehash } => {
            let param_set = parse_parameter_set(&parameter_set)?;
            let pk = parse_public_key(&public_key, param_set)?;
            
            let input_content = tokio::fs::read_to_string(&input_file).await?;
            let messages: Vec<&str> = input_content.lines().collect();
            
            let signatures_content = tokio::fs::read_to_string(&signatures_file).await?;
            let signature_lines: Vec<&str> = signatures_content.lines().collect();
            
            if messages.len() != signature_lines.len() {
                return Err(anyhow::anyhow!("Number of messages and signatures must match"));
            }
            
            let mut signatures = Vec::new();
            for sig_line in signature_lines {
                signatures.push(parse_signature(sig_line, param_set)?);
            }
            
            let message_bytes: Vec<&[u8]> = messages.iter().map(|m| m.as_bytes()).collect();
            let results = if prehash {
                let mut results = Vec::new();
                for (message, signature) in message_bytes.iter().zip(signatures.iter()) {
                    results.push(verify_prehashed(&pk, message, signature)?);
                }
                results
            } else {
                let mut results = Vec::new();
                for (message, signature) in message_bytes.iter().zip(signatures.iter()) {
                    results.push(verify_direct(&pk, message, signature)?);
                }
                results
            };
            
            output_batch_verification_results(&results, format).await
        }
        VerifyCommands::Multisig { parameter_set, public_keys, message, signatures, threshold, prehash } => {
            let param_set = parse_parameter_set(&parameter_set)?;
            
            if public_keys.len() != signatures.len() {
                return Err(anyhow::anyhow!("Number of public keys and signatures must match"));
            }
            
            let mut pks = Vec::new();
            for pk_str in &public_keys {
                pks.push(parse_public_key(pk_str, param_set)?);
            }
            
            let mut sigs = Vec::new();
            for sig_str in &signatures {
                sigs.push(parse_signature(sig_str, param_set)?);
            }
            
            let message_bytes = message.as_bytes();
            let mut valid_count = 0;
            
            for (pk, sig) in pks.iter().zip(sigs.iter()) {
                let is_valid = if prehash {
                    verify_prehashed(pk, message_bytes, sig)?
                } else {
                    verify_direct(pk, message_bytes, sig)?
                };
                
                if is_valid {
                    valid_count += 1;
                }
            }
            
            let multisig_valid = valid_count >= threshold;
            output_multisig_verification_result(multisig_valid, valid_count, threshold, format).await
        }
    }
}

async fn output_verification_result(is_valid: bool, format: OutputFormat) -> Result<()> {
    let output_data = match format {
        OutputFormat::Json => {
            serde_json::json!({
                "valid": is_valid,
                "message": if is_valid { "Signature is valid" } else { "Signature is invalid" }
            })
        }
        _ => {
            serde_json::json!({
                "valid": is_valid
            })
        }
    };
    
    let output_string = match format {
        OutputFormat::Text => {
            if is_valid {
                "Signature is valid\n".to_string()
            } else {
                "Signature is invalid\n".to_string()
            }
        }
        _ => serde_json::to_string_pretty(&output_data)?,
    };
    
    print!("{}", output_string);
    
    if !is_valid {
        std::process::exit(1);
    }
    
    Ok(())
}

async fn output_batch_verification_results(results: &[bool], format: OutputFormat) -> Result<()> {
    let valid_count = results.iter().filter(|&&valid| valid).count();
    let total_count = results.len();
    
    let output_data = match format {
        OutputFormat::Json => {
            serde_json::json!({
                "results": results,
                "valid_count": valid_count,
                "total_count": total_count,
                "all_valid": valid_count == total_count
            })
        }
        _ => {
            serde_json::json!({
                "valid_count": valid_count,
                "total_count": total_count,
                "all_valid": valid_count == total_count
            })
        }
    };
    
    let output_string = match format {
        OutputFormat::Text => {
            let mut result = String::new();
            result.push_str(&format!("Batch verification results:\n"));
            result.push_str(&format!("Valid signatures: {}/{}\n", valid_count, total_count));
            if valid_count == total_count {
                result.push_str("All signatures are valid\n");
            } else {
                result.push_str("Some signatures are invalid\n");
                for (i, &valid) in results.iter().enumerate() {
                    if !valid {
                        result.push_str(&format!("  Signature {} is invalid\n", i + 1));
                    }
                }
            }
            result
        }
        _ => serde_json::to_string_pretty(&output_data)?,
    };
    
    print!("{}", output_string);
    
    if valid_count != total_count {
        std::process::exit(1);
    }
    
    Ok(())
}

async fn output_multisig_verification_result(
    is_valid: bool,
    valid_count: usize,
    threshold: usize,
    format: OutputFormat,
) -> Result<()> {
    let output_data = match format {
        OutputFormat::Json => {
            serde_json::json!({
                "multisig_valid": is_valid,
                "valid_signatures": valid_count,
                "threshold": threshold,
                "message": if is_valid {
                    format!("Multisig valid: {}/{} signatures (threshold: {})", valid_count, valid_count, threshold)
                } else {
                    format!("Multisig invalid: {}/{} signatures (threshold: {})", valid_count, valid_count, threshold)
                }
            })
        }
        _ => {
            serde_json::json!({
                "multisig_valid": is_valid,
                "valid_signatures": valid_count,
                "threshold": threshold
            })
        }
    };
    
    let output_string = match format {
        OutputFormat::Text => {
            let mut result = String::new();
            result.push_str(&format!("Multisig verification result:\n"));
            result.push_str(&format!("Valid signatures: {}\n", valid_count));
            result.push_str(&format!("Required threshold: {}\n", threshold));
            if is_valid {
                result.push_str("Multisig signature is valid\n");
            } else {
                result.push_str("Multisig signature is invalid (insufficient valid signatures)\n");
            }
            result
        }
        _ => serde_json::to_string_pretty(&output_data)?,
    };
    
    print!("{}", output_string);
    
    if !is_valid {
        std::process::exit(1);
    }
    
    Ok(())
}

fn parse_public_key(key_str: &str, param_set: ParameterSet) -> Result<DilithiumPublicKey> {
    if key_str.len() == param_set.public_key_size() * 2 {
        let key_bytes = hex::decode(key_str)?;
        DilithiumPublicKey::from_bytes(param_set, &key_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid public key: {:?}", e))
    } else if key_str.starts_with('{') {
        let json: serde_json::Value = serde_json::from_str(key_str)?;
        let hex_key = json["public_key"].as_str()
            .ok_or_else(|| anyhow::anyhow!("No public_key field in JSON"))?;
        let key_bytes = hex::decode(hex_key)?;
        DilithiumPublicKey::from_bytes(param_set, &key_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid public key: {:?}", e))
    } else {
        let key_bytes = base64::decode(key_str)?;
        DilithiumPublicKey::from_bytes(param_set, &key_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid public key: {:?}", e))
    }
}

fn parse_signature(sig_str: &str, param_set: ParameterSet) -> Result<DilithiumSignature> {
    if sig_str.len() == param_set.signature_size() * 2 {
        let sig_bytes = hex::decode(sig_str)?;
        DilithiumSignature::from_bytes(param_set, &sig_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid signature: {:?}", e))
    } else if sig_str.starts_with('{') {
        let json: serde_json::Value = serde_json::from_str(sig_str)?;
        let hex_sig = json["signature"].as_str()
            .ok_or_else(|| anyhow::anyhow!("No signature field in JSON"))?;
        let sig_bytes = hex::decode(hex_sig)?;
        DilithiumSignature::from_bytes(param_set, &sig_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid signature: {:?}", e))
    } else {
        let sig_bytes = base64::decode(sig_str)?;
        DilithiumSignature::from_bytes(param_set, &sig_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid signature: {:?}", e))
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