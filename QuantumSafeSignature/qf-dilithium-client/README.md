# qf-dilithium-client

Solana RPC client utilities for integrating CRYSTALS-Dilithium quantum-safe signatures with Solana blockchain applications.

## Features

- **Hybrid Transaction Support**: Seamlessly combine ed25519 transaction signing with Dilithium signature verification
- **Wallet Integration**: Support for popular Solana wallets with Dilithium extensions
- **Batch Operations**: Efficient batch verification of multiple Dilithium signatures
- **Transaction Building**: Intuitive builder pattern for constructing Dilithium-enabled transactions
- **Error Handling**: Comprehensive error types with retry mechanisms
- **Compute Unit Optimization**: Automatic compute unit estimation and optimization

## Quick Start

```rust
use qf_dilithium_client::{DilithiumRpcClient, DilithiumWallet};
use qf_dilithium::{ParameterSet, generate_keypair_random, sign_hash};
use solana_sdk::signature::Keypair;

// Create a Dilithium-enabled wallet
let ed25519_keypair = Keypair::new();
let wallet = DilithiumWallet::new(ed25519_keypair, ParameterSet::Dilithium3)?;

// Create RPC client
let rpc_client = DilithiumRpcClient::new(
    "https://api.devnet-beta.solana.com".to_string(),
    program_id,
);

// Sign and submit a quantum-safe transaction
let message_hash = [42u8; 32];
let signature = wallet.sign_message_hash(&message_hash, None)?;
let keypair = wallet.get_default_dilithium_keypair().unwrap();

let tx_signature = rpc_client.verify_signature_on_chain(
    &keypair.public_key,
    &message_hash,
    &signature,
    &wallet.ed25519_keypair,
    accounts,
).await?;
```

## Transaction Builder

```rust
use qf_dilithium_client::DilithiumTransactionBuilder;

let transaction = DilithiumTransactionBuilder::new(program_id)
    .add_dilithium_verification(&public_key, &message_hash, &signature, accounts)
    .set_compute_unit_limit(100_000)
    .set_compute_unit_price(1000)
    .build(&payer, recent_blockhash)?;
```

## Wallet Adapters

The client supports multiple wallet adapters for different Solana wallet providers:

- `DilithiumWallet`: Native wallet with full Dilithium support
- `PhantomWalletAdapter`: Integration with Phantom wallet
- Custom adapters can be implemented using the `WalletAdapter` trait

## Error Handling

All operations return `ClientResult<T>` with comprehensive error types:

```rust
match result {
    Ok(signature) => println!("Transaction successful: {}", signature),
    Err(ClientError::ComputeUnitLimitExceeded { used, limit }) => {
        println!("Increase compute units: used {}, limit {}", used, limit);
    }
    Err(e) if e.is_retryable() => {
        // Retry the operation
    }
    Err(e) => println!("Error: {}", e),
}
```

## Compute Unit Optimization

The client automatically estimates compute unit requirements based on parameter sets:

- Dilithium2: ~45,000 CU per verification
- Dilithium3: ~70,000 CU per verification  
- Dilithium5: ~115,000 CU per verification

Batch operations provide significant compute unit savings for multiple verifications.
