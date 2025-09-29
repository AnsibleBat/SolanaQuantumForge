use anyhow::{Context, Result};
use qf_transaction::types::*;
use serde_json::Value;
use solana_sdk::{pubkey::Pubkey, signature::Signature};
use std::str::FromStr;

pub fn parse_pubkey(s: &str) -> Result<Pubkey> {
    Pubkey::from_str(s).with_context(|| format!("Invalid public key: {}", s))
}

pub fn parse_signature(s: &str) -> Result<Signature> {
    Signature::from_str(s).with_context(|| format!("Invalid signature: {}", s))
}

pub fn parse_lamports(s: &str) -> Result<u64> {
    if s.ends_with("SOL") {
        let sol_amount = s.trim_end_matches("SOL").trim().parse::<f64>()
            .with_context(|| format!("Invalid SOL amount: {}", s))?;
        Ok((sol_amount * 1_000_000_000.0) as u64)
    } else {
        s.parse::<u64>()
            .with_context(|| format!("Invalid lamports amount: {}", s))
    }
}

pub fn format_lamports(lamports: u64) -> String {
    if lamports >= 1_000_000_000 {
        format!("{:.9} SOL", lamports as f64 / 1_000_000_000.0)
    } else if lamports >= 1_000_000 {
        format!("{:.6} mSOL", lamports as f64 / 1_000_000.0)
    } else if lamports >= 1_000 {
        format!("{:.3} μSOL", lamports as f64 / 1_000.0)
    } else {
        format!("{} lamports", lamports)
    }
}

pub fn format_signature(signature: &Signature) -> String {
    let sig_str = signature.to_string();
    format!("{}...{}", &sig_str[..8], &sig_str[sig_str.len()-8..])
}

pub fn format_pubkey(pubkey: &Pubkey) -> String {
    let key_str = pubkey.to_string();
    format!("{}...{}", &key_str[..8], &key_str[key_str.len()-8..])
}

pub fn format_duration(duration: std::time::Duration) -> String {
    let secs = duration.as_secs();
    let millis = duration.subsec_millis();
    
    if secs > 0 {
        format!("{}.{:03}s", secs, millis)
    } else {
        format!("{}ms", millis)
    }
}

pub fn format_tps(tps: f64) -> String {
    if tps >= 1000.0 {
        format!("{:.1}k TPS", tps / 1000.0)
    } else {
        format!("{:.1} TPS", tps)
    }
}

pub fn format_compute_units(cu: u32) -> String {
    if cu >= 1_000_000 {
        format!("{:.1}M CU", cu as f64 / 1_000_000.0)
    } else if cu >= 1_000 {
        format!("{:.1}k CU", cu as f64 / 1_000.0)
    } else {
        format!("{} CU", cu)
    }
}

pub fn format_crypto_mode(mode: qf_hybrid::CryptoMode) -> &'static str {
    match mode {
        qf_hybrid::CryptoMode::Classical => "Classical",
        qf_hybrid::CryptoMode::PostQuantum => "Post-Quantum",
        qf_hybrid::CryptoMode::Hybrid => "Hybrid",
    }
}

pub fn format_signature_algorithm(algorithm: SignatureAlgorithm) -> &'static str {
    match algorithm {
        SignatureAlgorithm::Ed25519 => "Ed25519",
        SignatureAlgorithm::Dilithium2 => "Dilithium2",
        SignatureAlgorithm::Dilithium3 => "Dilithium3",
        SignatureAlgorithm::Dilithium5 => "Dilithium5",
    }
}

pub fn format_batch_priority(priority: BatchPriority) -> &'static str {
    match priority {
        BatchPriority::Low => "Low",
        BatchPriority::Normal => "Normal",
        BatchPriority::High => "High",
        BatchPriority::Critical => "Critical",
    }
}

pub fn parse_json_file(path: &std::path::Path) -> Result<Value> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read file: {}", path.display()))?;
    
    serde_json::from_str(&content)
        .with_context(|| format!("Failed to parse JSON file: {}", path.display()))
}

pub fn write_json_file(path: &std::path::Path, value: &Value) -> Result<()> {
    let content = serde_json::to_string_pretty(value)
        .context("Failed to serialize JSON")?;
    
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create directory: {}", parent.display()))?;
    }
    
    std::fs::write(path, content)
        .with_context(|| format!("Failed to write file: {}", path.display()))?;
    
    Ok(())
}

pub fn confirm_action(prompt: &str) -> Result<bool> {
    use std::io::{self, Write};
    
    print!("{} (y/N): ", prompt);
    io::stdout().flush()?;
    
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    
    Ok(input.trim().to_lowercase() == "y" || input.trim().to_lowercase() == "yes")
}

pub fn read_password(prompt: &str) -> Result<String> {
    use std::io::{self, Write};
    
    print!("{}: ", prompt);
    io::stdout().flush()?;
    
    let password = rpassword::read_password()
        .context("Failed to read password")?;
    
    Ok(password)
}

pub fn validate_file_exists(path: &std::path::Path) -> Result<()> {
    if !path.exists() {
        return Err(anyhow::anyhow!("File does not exist: {}", path.display()));
    }
    Ok(())
}

pub fn validate_directory_exists(path: &std::path::Path) -> Result<()> {
    if !path.exists() {
        return Err(anyhow::anyhow!("Directory does not exist: {}", path.display()));
    }
    if !path.is_dir() {
        return Err(anyhow::anyhow!("Path is not a directory: {}", path.display()));
    }
    Ok(())
}

pub fn create_progress_bar(len: u64, message: &str) -> indicatif::ProgressBar {
    use indicatif::{ProgressBar, ProgressStyle};
    
    let pb = ProgressBar::new(len);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} {msg}")
            .unwrap()
            .progress_chars("#>-")
    );
    pb.set_message(message.to_string());
    pb
}

pub fn print_transaction_summary(transaction: &QuantumTransaction) {
    use colored::*;
    
    println!("{}", "Transaction Summary:".bold().underline());
    println!("  Crypto Mode: {}", format_crypto_mode(transaction.metadata.crypto_mode).cyan());
    println!("  Instructions: {}", transaction.transaction.message.instructions.len().to_string().yellow());
    println!("  Signatures: {}", transaction.quantum_signatures.len().to_string().yellow());
    println!("  Estimated CU: {}", format_compute_units(transaction.metadata.estimated_compute_units).green());
    println!("  Estimated Fee: {}", format_lamports(transaction.metadata.estimated_fee).green());
    println!("  Size: {} bytes", transaction.size().to_string().blue());
    
    if let Some(nonce) = transaction.metadata.nonce {
        println!("  Nonce: {}", hex::encode(&nonce[..8]).purple());
    }
}

pub fn print_verification_result(result: &VerificationResult) {
    use colored::*;
    
    let status = if result.is_valid { "VALID".green() } else { "INVALID".red() };
    println!("{}: {}", "Verification Status".bold(), status);
    
    println!("  Signatures Verified: {}", result.details.signatures_verified.to_string().green());
    if result.details.signatures_failed > 0 {
        println!("  Signatures Failed: {}", result.details.signatures_failed.to_string().red());
    }
    println!("  Compute Units Used: {}", format_compute_units(result.details.compute_units_used).blue());
    
    if !result.details.errors.is_empty() {
        println!("  Errors:");
        for error in &result.details.errors {
            println!("    - {}", error.red());
        }
    }
}

pub fn print_fee_estimate(estimate: &FeeEstimate) {
    use colored::*;
    
    println!("{}", "Fee Estimate:".bold().underline());
    println!("  Base Fee: {}", format_lamports(estimate.base_fee).cyan());
    println!("  Signature Fee: {}", format_lamports(estimate.signature_fee).cyan());
    println!("  Compute Unit Fee: {}", format_lamports(estimate.compute_unit_fee).cyan());
    if estimate.priority_fee > 0 {
        println!("  Priority Fee: {}", format_lamports(estimate.priority_fee).yellow());
    }
    println!("  Total Fee: {}", format_lamports(estimate.total_fee).green().bold());
    println!("  Confidence: {}%", estimate.confidence.to_string().blue());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_lamports() {
        assert_eq!(parse_lamports("1000000000").unwrap(), 1_000_000_000);
        assert_eq!(parse_lamports("1SOL").unwrap(), 1_000_000_000);
        assert_eq!(parse_lamports("0.5 SOL").unwrap(), 500_000_000);
        assert_eq!(parse_lamports("1000").unwrap(), 1000);
    }

    #[test]
    fn test_format_lamports() {
        assert_eq!(format_lamports(1_000_000_000), "1.000000000 SOL");
        assert_eq!(format_lamports(500_000_000), "0.500000000 SOL");
        assert_eq!(format_lamports(1_000_000), "1.000000 mSOL");
        assert_eq!(format_lamports(1_000), "1.000 μSOL");
        assert_eq!(format_lamports(500), "500 lamports");
    }

    #[test]
    fn test_format_duration() {
        assert_eq!(format_duration(std::time::Duration::from_secs(1)), "1.000s");
        assert_eq!(format_duration(std::time::Duration::from_millis(500)), "500ms");
        assert_eq!(format_duration(std::time::Duration::from_millis(1500)), "1.500s");
    }

    #[test]
    fn test_format_tps() {
        assert_eq!(format_tps(1500.0), "1.5k TPS");
        assert_eq!(format_tps(500.0), "500.0 TPS");
        assert_eq!(format_tps(50.5), "50.5 TPS");
    }

    #[test]
    fn test_format_compute_units() {
        assert_eq!(format_compute_units(1_500_000), "1.5M CU");
        assert_eq!(format_compute_units(1_500), "1.5k CU");
        assert_eq!(format_compute_units(500), "500 CU");
    }

    #[test]
    fn test_format_crypto_mode() {
        assert_eq!(format_crypto_mode(qf_hybrid::CryptoMode::Classical), "Classical");
        assert_eq!(format_crypto_mode(qf_hybrid::CryptoMode::PostQuantum), "Post-Quantum");
        assert_eq!(format_crypto_mode(qf_hybrid::CryptoMode::Hybrid), "Hybrid");
    }
}
