use clap::{Parser, Subcommand};
use anyhow::Result;
use std::path::PathBuf;

mod keygen;
mod sign;
mod verify;
mod rpc;

#[derive(Parser)]
#[command(name = "qf-cli")]
#[command(about = "Quantum-safe Dilithium CLI for Solana")]
#[command(version = env!("CARGO_PKG_VERSION"))]
struct Cli {
    #[command(subcommand)]
    command: Commands,
    
    #[arg(long, global = true)]
    format: Option<OutputFormat>,
    
    #[arg(long, global = true)]
    verbose: bool,
}

#[derive(Subcommand)]
enum Commands {
    Keygen {
        #[command(subcommand)]
        command: keygen::KeygenCommands,
    },
    Sign {
        #[command(subcommand)]
        command: sign::SignCommands,
    },
    Verify {
        #[command(subcommand)]
        command: verify::VerifyCommands,
    },
    Rpc {
        #[command(subcommand)]
        command: rpc::RpcCommands,
    },
    Info {
        parameter_set: Option<String>,
    },
    Benchmark {
        parameter_set: String,
        
        #[arg(long, default_value = "1000")]
        iterations: usize,
    },
}

#[derive(Clone, Debug)]
enum OutputFormat {
    Json,
    Hex,
    Base64,
    Text,
}

impl std::str::FromStr for OutputFormat {
    type Err = String;
    
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "json" => Ok(OutputFormat::Json),
            "hex" => Ok(OutputFormat::Hex),
            "base64" => Ok(OutputFormat::Base64),
            "text" => Ok(OutputFormat::Text),
            _ => Err(format!("Invalid format: {}", s)),
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    
    if cli.verbose {
        env_logger::init();
    }
    
    match cli.command {
        Commands::Keygen { command } => {
            keygen::handle_keygen_command(command, cli.format.unwrap_or(OutputFormat::Json)).await
        }
        Commands::Sign { command } => {
            sign::handle_sign_command(command, cli.format.unwrap_or(OutputFormat::Hex)).await
        }
        Commands::Verify { command } => {
            verify::handle_verify_command(command, cli.format.unwrap_or(OutputFormat::Text)).await
        }
        Commands::Rpc { command } => {
            rpc::handle_rpc_command(command, cli.format).await
        }
        Commands::Info { parameter_set } => {
            handle_info_command(parameter_set, cli.format.unwrap_or(OutputFormat::Text)).await
        }
        Commands::Benchmark { parameter_set, iterations } => {
            handle_benchmark_command(parameter_set, iterations, cli.format.unwrap_or(OutputFormat::Text)).await
        }
    }
}

async fn handle_info_command(parameter_set: Option<String>, format: OutputFormat) -> Result<()> {
    use qf_dilithium::constants::ParameterSet;
    use qf_dilithium::utils;
    
    match parameter_set {
        Some(param_str) => {
            let param_set = parse_parameter_set(&param_str)?;
            let info = utils::get_size_info(param_set);
            
            match format {
                OutputFormat::Json => {
                    let json = serde_json::json!({
                        "parameter_set": param_set.name(),
                        "public_key_size": info.public_key_size,
                        "secret_key_size": info.secret_key_size,
                        "signature_size": info.signature_size,
                        "security_level": info.security_level,
                        "nist_category": param_set.nist_category()
                    });
                    println!("{}", serde_json::to_string_pretty(&json)?);
                }
                _ => {
                    println!("Parameter Set: {}", param_set.name());
                    println!("Public Key Size: {} bytes", info.public_key_size);
                    println!("Secret Key Size: {} bytes", info.secret_key_size);
                    println!("Signature Size: {} bytes", info.signature_size);
                    println!("Security Level: {} bits", info.security_level);
                    println!("NIST Category: {}", param_set.nist_category());
                }
            }
        }
        None => {
            println!("Available Parameter Sets:");
            for &param_set in &[ParameterSet::Dilithium2, ParameterSet::Dilithium3, ParameterSet::Dilithium5] {
                let info = utils::get_size_info(param_set);
                println!("  {}: {} bit security, {} byte signatures", 
                    param_set.name(), info.security_level, info.signature_size);
            }
            println!();
            println!("Use 'qf-cli info <parameter_set>' for detailed information.");
        }
    }
    
    Ok(())
}

async fn handle_benchmark_command(parameter_set: String, iterations: usize, format: OutputFormat) -> Result<()> {
    use qf_dilithium::{
        constants::ParameterSet,
        keygen::generate_keypair_random,
        sign::sign_direct,
        verify::verify_direct,
        utils
    };
    use std::time::Instant;
    
    let param_set = parse_parameter_set(&parameter_set)?;
    
    println!("Benchmarking {} with {} iterations...", param_set.name(), iterations);
    
    let keygen_start = Instant::now();
    let mut keypairs = Vec::new();
    for _ in 0..iterations {
        keypairs.push(generate_keypair_random(param_set)?);
    }
    let keygen_duration = keygen_start.elapsed();
    
    let message = b"Benchmark message for signing and verification";
    let mut signatures = Vec::new();
    
    let sign_start = Instant::now();
    for keypair in &keypairs {
        signatures.push(sign_direct(&keypair.secret_key, message)?);
    }
    let sign_duration = sign_start.elapsed();
    
    let verify_start = Instant::now();
    for (keypair, signature) in keypairs.iter().zip(signatures.iter()) {
        let is_valid = verify_direct(&keypair.public_key, message, signature)?;
        assert!(is_valid);
    }
    let verify_duration = verify_start.elapsed();
    
    let keygen_per_op = keygen_duration / iterations as u32;
    let sign_per_op = sign_duration / iterations as u32;
    let verify_per_op = verify_duration / iterations as u32;
    
    match format {
        OutputFormat::Json => {
            let json = serde_json::json!({
                "parameter_set": param_set.name(),
                "iterations": iterations,
                "keygen_total_ms": keygen_duration.as_millis(),
                "keygen_per_op_us": keygen_per_op.as_micros(),
                "sign_total_ms": sign_duration.as_millis(),
                "sign_per_op_us": sign_per_op.as_micros(),
                "verify_total_ms": verify_duration.as_millis(),
                "verify_per_op_us": verify_per_op.as_micros(),
                "estimated_cycle_time_ns": utils::estimate_cycle_time(param_set).as_nanos()
            });
            println!("{}", serde_json::to_string_pretty(&json)?);
        }
        _ => {
            println!("Benchmark Results for {}:", param_set.name());
            println!("  Key Generation: {} total, {} per operation", 
                format_duration(keygen_duration), format_duration(keygen_per_op));
            println!("  Signing: {} total, {} per operation", 
                format_duration(sign_duration), format_duration(sign_per_op));
            println!("  Verification: {} total, {} per operation", 
                format_duration(verify_duration), format_duration(verify_per_op));
            println!("  Estimated cycle time: {}", 
                format_duration(utils::estimate_cycle_time(param_set)));
        }
    }
    
    Ok(())
}

fn parse_parameter_set(param_str: &str) -> Result<qf_dilithium::constants::ParameterSet> {
    use qf_dilithium::constants::ParameterSet;
    
    match param_str.to_lowercase().as_str() {
        "dilithium2" | "2" => Ok(ParameterSet::Dilithium2),
        "dilithium3" | "3" => Ok(ParameterSet::Dilithium3),
        "dilithium5" | "5" => Ok(ParameterSet::Dilithium5),
        _ => Err(anyhow::anyhow!("Invalid parameter set: {}. Use 'dilithium2', 'dilithium3', or 'dilithium5'", param_str)),
    }
}

fn format_duration(duration: std::time::Duration) -> String {
    let nanos = duration.as_nanos();
    if nanos < 1_000 {
        format!("{}ns", nanos)
    } else if nanos < 1_000_000 {
        format!("{:.2}μs", nanos as f64 / 1_000.0)
    } else if nanos < 1_000_000_000 {
        format!("{:.2}ms", nanos as f64 / 1_000_000.0)
    } else {
        format!("{:.2}s", nanos as f64 / 1_000_000_000.0)
    }
}