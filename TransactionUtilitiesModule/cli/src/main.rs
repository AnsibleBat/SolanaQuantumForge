use anyhow::Result;
use clap::{Parser, Subcommand};
use colored::*;
use std::path::PathBuf;

mod commands;
mod config;
mod utils;

use commands::*;
use config::CliConfig;

#[derive(Parser)]
#[command(name = "qf-tx")]
#[command(about = "Quantum-safe transaction utilities for Solana")]
#[command(version = "0.1.0")]
#[command(author = "AnsibleBat <ansiblebat@proton.me>")]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    #[arg(short, long, global = true)]
    verbose: bool,

    #[arg(long, global = true, default_value = "https://api.devnet.solana.com")]
    rpc_url: String,

    #[arg(long, global = true, default_value = "classical")]
    crypto_mode: String,
}

#[derive(Subcommand)]
enum Commands {
    Build(BuildCommand),
    Sign(SignCommand),
    Submit(SubmitCommand),
    Verify(VerifyCommand),
    Fee(FeeCommand),
    Multisig(MultisigCommand),
    Wallet(WalletCommand),
    Batch(BatchCommand),
    Config(ConfigCommand),
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    if cli.verbose {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("debug")).init();
    } else {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    }

    let config = CliConfig::load(cli.config.as_deref(), &cli.rpc_url, &cli.crypto_mode)?;

    match cli.command {
        Commands::Build(cmd) => cmd.execute(&config).await,
        Commands::Sign(cmd) => cmd.execute(&config).await,
        Commands::Submit(cmd) => cmd.execute(&config).await,
        Commands::Verify(cmd) => cmd.execute(&config).await,
        Commands::Fee(cmd) => cmd.execute(&config).await,
        Commands::Multisig(cmd) => cmd.execute(&config).await,
        Commands::Wallet(cmd) => cmd.execute(&config).await,
        Commands::Batch(cmd) => cmd.execute(&config).await,
        Commands::Config(cmd) => cmd.execute(&config).await,
    }
}

fn print_success(message: &str) {
    println!("{} {}", "✓".green().bold(), message);
}

fn print_error(message: &str) {
    eprintln!("{} {}", "✗".red().bold(), message);
}

fn print_warning(message: &str) {
    println!("{} {}", "⚠".yellow().bold(), message);
}

fn print_info(message: &str) {
    println!("{} {}", "ℹ".blue().bold(), message);
}
