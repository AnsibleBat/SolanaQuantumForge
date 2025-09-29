! # Quantum-Safe Transaction Utilities
!
! This crate provides comprehensive utilities for building, signing, and managing
! Solana transactions with quantum-safe cryptographic primitives. It supports
! both classical (ed25519/ECDH) and post-quantum (Dilithium/Kyber) cryptography,
! enabling seamless migration and hybrid operations.
!
! ## Features
!
! - **Transaction Builders**: Ergonomic builders for quantum-safe transactions
! - **Multi-Signature Support**: Hybrid and quantum-safe multisig scenarios
! - **Fee Estimation**: Accurate fee calculation for quantum-safe operations
! - **Verification**: Off-chain verification utilities
! - **Serialization**: Efficient Borsh serialization for all transaction types
!
! ## Example
!
! ```rust,no_run
! use qf_transaction::prelude::*;
! use qf_hybrid::CryptoMode;
! use solana_sdk::pubkey::Pubkey;
!
! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
! // Create a transaction builder with hybrid cryptography
! let config = HybridConfig::new(CryptoMode::Hybrid);
! let mut builder = TransactionBuilder::new(&config);
!
! // Add quantum-safe instruction
! builder.add_quantum_instruction(
!     Pubkey::new_unique(),
!     vec![],
!     b"quantum_safe_data".to_vec(),
! )?;
!
! // Build and sign transaction
! let transaction = builder.build_and_sign(&payer_keypair).await?;
! # Ok(())
! # }
! ```

#![deny(missing_docs)]
#![warn(clippy::all)]

pub mod builder;
pub mod constants;
pub mod errors;
pub mod fee;
pub mod multisig;
pub mod performance;
pub mod security;
pub mod serialize;
pub mod types;
pub mod utils;
pub mod verify;

/// Prelude module for convenient imports
pub mod prelude {
    pub use crate::builder::*;
    pub use crate::constants::*;
    pub use crate::errors::*;
    pub use crate::fee::*;
    pub use crate::multisig::*;
    pub use crate::serialize::*;
    pub use crate::types::*;
    pub use crate::utils::*;
    pub use crate::verify::*;
    pub use qf_hybrid::{CryptoMode, HybridConfig, HybridKeyPair, HybridSignature};
}

// Re-export commonly used types
pub use builder::{InstructionBuilder, TransactionBuilder};
pub use constants::*;
pub use errors::{TransactionError, TransactionResult};
pub use fee::FeeEstimator;
pub use multisig::MultiSigBuilder;
pub use types::*;

#[cfg(test)]
mod tests {
    use super::*;
    use qf_hybrid::CryptoMode;
    use solana_sdk::pubkey::Pubkey;

    #[test]
    fn test_transaction_builder_creation() {
        let config = qf_hybrid::HybridConfig::new(CryptoMode::Classical);
        let builder = TransactionBuilder::new(&config);
        assert_eq!(builder.crypto_mode(), CryptoMode::Classical);
    }

    #[test]
    fn test_instruction_builder_creation() {
        let program_id = Pubkey::new_unique();
        let builder = InstructionBuilder::new(program_id);
        assert_eq!(builder.program_id(), program_id);
    }

    #[test]
    fn test_multisig_builder_creation() {
        let config = qf_hybrid::HybridConfig::new(CryptoMode::PostQuantum);
        let builder = MultiSigBuilder::new(&config, 2, 3);
        assert_eq!(builder.threshold(), 2);
        assert_eq!(builder.total_signers(), 3);
    }
}
