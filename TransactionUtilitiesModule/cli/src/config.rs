use anyhow::{Context, Result};
use qf_hybrid::{CryptoMode, HybridConfig};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliConfig {
    pub rpc_url: String,
    pub crypto_mode: CryptoMode,
    pub hybrid_config: HybridConfig,
    pub wallet_path: Option<PathBuf>,
    pub default_keypair: Option<String>,
    pub fee_payer: Option<String>,
    pub commitment: String,
    pub timeout_seconds: u64,
    pub max_retries: usize,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            rpc_url: "https://api.devnet.solana.com".to_string(),
            crypto_mode: CryptoMode::Classical,
            hybrid_config: HybridConfig::new(CryptoMode::Classical),
            wallet_path: None,
            default_keypair: None,
            fee_payer: None,
            commitment: "confirmed".to_string(),
            timeout_seconds: 30,
            max_retries: 3,
        }
    }
}

impl CliConfig {
    pub fn load(config_path: Option<&Path>, rpc_url: &str, crypto_mode: &str) -> Result<Self> {
        let mut config = if let Some(path) = config_path {
            Self::load_from_file(path)?
        } else {
            Self::load_default()?
        };

        config.rpc_url = rpc_url.to_string();
        config.crypto_mode = parse_crypto_mode(crypto_mode)?;
        config.hybrid_config = HybridConfig::new(config.crypto_mode);

        Ok(config)
    }

    fn load_from_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;
        
        let config: Self = serde_json::from_str(&content)
            .with_context(|| format!("Failed to parse config file: {}", path.display()))?;
        
        Ok(config)
    }

    fn load_default() -> Result<Self> {
        let config_dir = dirs::config_dir()
            .context("Failed to get config directory")?
            .join("qf-transaction");

        let config_file = config_dir.join("config.json");

        if config_file.exists() {
            Self::load_from_file(&config_file)
        } else {
            Ok(Self::default())
        }
    }

    pub fn save(&self, path: Option<&Path>) -> Result<()> {
        let config_path = if let Some(path) = path {
            path.to_path_buf()
        } else {
            let config_dir = dirs::config_dir()
                .context("Failed to get config directory")?
                .join("qf-transaction");

            std::fs::create_dir_all(&config_dir)
                .context("Failed to create config directory")?;

            config_dir.join("config.json")
        };

        let content = serde_json::to_string_pretty(self)
            .context("Failed to serialize config")?;

        std::fs::write(&config_path, content)
            .with_context(|| format!("Failed to write config file: {}", config_path.display()))?;

        Ok(())
    }

    pub fn get_wallet_path(&self) -> PathBuf {
        self.wallet_path.clone().unwrap_or_else(|| {
            dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".config")
                .join("qf-transaction")
                .join("wallet.json")
        })
    }

    pub fn get_commitment(&self) -> solana_sdk::commitment_config::CommitmentConfig {
        match self.commitment.as_str() {
            "processed" => solana_sdk::commitment_config::CommitmentConfig::processed(),
            "confirmed" => solana_sdk::commitment_config::CommitmentConfig::confirmed(),
            "finalized" => solana_sdk::commitment_config::CommitmentConfig::finalized(),
            _ => solana_sdk::commitment_config::CommitmentConfig::confirmed(),
        }
    }
}

fn parse_crypto_mode(mode: &str) -> Result<CryptoMode> {
    match mode.to_lowercase().as_str() {
        "classical" | "classic" => Ok(CryptoMode::Classical),
        "post-quantum" | "postquantum" | "pq" => Ok(CryptoMode::PostQuantum),
        "hybrid" => Ok(CryptoMode::Hybrid),
        _ => Err(anyhow::anyhow!("Invalid crypto mode: {}. Valid options: classical, post-quantum, hybrid", mode)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_crypto_mode() {
        assert_eq!(parse_crypto_mode("classical").unwrap(), CryptoMode::Classical);
        assert_eq!(parse_crypto_mode("post-quantum").unwrap(), CryptoMode::PostQuantum);
        assert_eq!(parse_crypto_mode("hybrid").unwrap(), CryptoMode::Hybrid);
        assert!(parse_crypto_mode("invalid").is_err());
    }

    #[test]
    fn test_default_config() {
        let config = CliConfig::default();
        assert_eq!(config.crypto_mode, CryptoMode::Classical);
        assert_eq!(config.commitment, "confirmed");
        assert_eq!(config.timeout_seconds, 30);
        assert_eq!(config.max_retries, 3);
    }

    #[test]
    fn test_commitment_parsing() {
        let mut config = CliConfig::default();
        
        config.commitment = "processed".to_string();
        assert_eq!(config.get_commitment(), solana_sdk::commitment_config::CommitmentConfig::processed());
        
        config.commitment = "confirmed".to_string();
        assert_eq!(config.get_commitment(), solana_sdk::commitment_config::CommitmentConfig::confirmed());
        
        config.commitment = "finalized".to_string();
        assert_eq!(config.get_commitment(), solana_sdk::commitment_config::CommitmentConfig::finalized());
        
        config.commitment = "invalid".to_string();
        assert_eq!(config.get_commitment(), solana_sdk::commitment_config::CommitmentConfig::confirmed());
    }
}
