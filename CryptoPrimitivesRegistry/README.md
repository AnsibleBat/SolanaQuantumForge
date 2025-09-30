# Crypto Primitives Registry Module

A comprehensive, dynamic registry system for managing multiple post-quantum and classical cryptographic primitives within the Solana QuantumForge Framework.

## Overview

The Crypto Primitives Registry Module provides a centralized, extensible system for registering and managing cryptographic primitives including:

- **Post-Quantum Signatures**: CRYSTALS-Dilithium, Falcon
- **Post-Quantum KEMs**: CRYSTALS-Kyber, NTRU  
- **Classical Primitives**: Ed25519, ECDH
- **Custom Primitives**: Plugin-based extensibility

## Features

- 🔐 **Dynamic Algorithm Management**: Runtime and compile-time primitive selection
- 🔧 **Trait-Based Extensibility**: `QuantumSafeSigner` and `QuantumSafeKEM` traits
- 🔌 **Plugin Support**: Dynamic loading of custom primitives
- ⚡ **Solana Optimized**: <1050 CU overhead, SBF compatible
- 🛡️ **Security Audited**: Constant-time operations, formal verification
- 🌐 **Cross-Chain Compatible**: NIST-standard encoding

## Module Structure

```
qf-registry/              # Off-chain std crate
qf-registry-bpf/          # On-chain no_std crate  
qf-registry-client/       # RPC client utilities
cli/                      # CLI tools for registry management
docs/                     # Comprehensive documentation
examples/                 # Usage examples and plugin templates
```

## Quick Start

### Off-Chain Usage

```rust
use qf_registry::{CryptoRegistry, AlgoId};

let mut registry = CryptoRegistry::new();
registry.load_config("crypto_registry.toml")?;

// Use a registered algorithm
let signer = registry.get(AlgoId::Dilithium2)?;
let (pk, sk) = signer.keypair()?;
let signature = signer.sign(b"message", &sk)?;
```

### On-Chain Usage

```rust
use qf_registry_bpf::{validate_algorithm, AlgoId};

#[program]
pub mod my_program {
    use super::*;
    
    pub fn verify_signature(
        ctx: Context<VerifySignature>,
        algo_id: AlgoId,
        message: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<()> {
        validate_algorithm(&ctx.accounts.registry_config, algo_id)?;
        // Verification logic...
        Ok(())
    }
}
```

## Configuration

Create a `crypto_registry.toml` file:

```toml
[registry]
enabled_algos = ["Dilithium2", "Kyber512", "Ed25519"]
security_level = 1
plugin_paths = ["./plugins/custom_kem.so"]

[algorithms.Dilithium2]
security_level = 2
key_size = 1312
signature_size = 2420

[algorithms.Kyber512] 
security_level = 1
public_key_size = 800
ciphertext_size = 768
```

## Security

- **Constant-Time Operations**: All cryptographic operations use constant-time implementations
- **Memory Safety**: Automatic zeroization of sensitive data
- **Plugin Validation**: Digital signature verification for plugins
- **Formal Verification**: Critical functions verified with Kani
- **Side-Channel Resistance**: Tested with dudect

## Performance

- **Compute Units**: <1050 CU per registry operation
- **Throughput**: 1000+ TPS with batch processing  
- **Memory**: <4KB stack usage for on-chain operations
- **Latency**: <1ms registry lookups with caching

## Development

### Building

```bash
cargo build --release
```

### Testing

```bash
# Unit tests
cargo test

# Integration tests  
cargo test --test integration

# Fuzzing
cargo fuzz run registry_ops

# Security audit
cargo audit
```

### Plugin Development

See `examples/plugin.rs` for a complete plugin template.

## License

Licensed under the Apache License, Version 2.0.

## Contributing

Please read our security guidelines in `SECURITY.md` before contributing.
