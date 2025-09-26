# Solana QuantumForge 🔐⚡

**Next-generation quantum-safe cryptography framework for the Solana blockchain ecosystem**

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.70%2B-orange.svg)](https://www.rust-lang.org)
[![Solana](https://img.shields.io/badge/solana-1.18%2B-purple.svg)](https://solana.com)

## 🌟 Overview

Solana QuantumForge is a comprehensive framework that brings quantum-resistant cryptography to the Solana blockchain. As quantum computers advance toward breaking current cryptographic standards, this project provides a seamless transition path to post-quantum security while maintaining Solana's high-performance characteristics.

### 🎯 Key Features

- **🛡️ Quantum-Safe Security**: Implementation of NIST-standardized CRYSTALS-Dilithium (FIPS 204) signatures
- **⚡ Solana-Optimized**: Custom optimizations for Solana's BPF environment with minimal compute unit overhead
- **🔧 Developer-Friendly**: Comprehensive tooling including CLI, client libraries, and Anchor integration
- **🏗️ Production-Ready**: Professional-grade implementation with extensive testing and documentation
- **🔄 Hybrid Compatibility**: Seamless integration with existing ed25519 infrastructure
- **📊 Multiple Security Levels**: Support for Dilithium2, Dilithium3, and Dilithium5 parameter sets

## 🏗️ Architecture

The framework consists of several interconnected components:

```
┌─────────────────────────────────────────────────────────────┐
│                    Solana QuantumForge                      │
├─────────────────────────────────────────────────────────────┤
│  📱 Applications & Wallets                                  │
├─────────────────────────────────────────────────────────────┤
│  🔧 qf-cli          │  📚 qf-dilithium-client              │
│  Command Line Tool  │  RPC Client Library                  │
├─────────────────────────────────────────────────────────────┤
│  🖥️ qf-dilithium     │  ⛓️ qf-dilithium-bpf                │
│  Off-chain (std)    │  On-chain (no_std)                  │
├─────────────────────────────────────────────────────────────┤
│  🧮 qf-ntt                                                  │
│  Optimized Number Theoretic Transform                       │
├─────────────────────────────────────────────────────────────┤
│  🌐 Solana Blockchain Infrastructure                        │
└─────────────────────────────────────────────────────────────┘
```

## 🚀 Quick Start

### Prerequisites

- Rust 1.70+ with `wasm32-unknown-unknown` target
- Solana CLI tools 1.18+
- Node.js 16+ (for web integration)

### Installation

```bash
# Clone the repository
git clone https://github.com/AnsibleBat/SolanaQuantumForge.git
cd SolanaQuantumForge

# Build all components
cargo build --release

# Install CLI tool
cargo install --path QuantumSafeSignature/cli
```

### Basic Usage

#### 1. Generate Quantum-Safe Keys

```bash
# Generate a Dilithium3 keypair
qf-cli keygen random --parameter-set dilithium3 --output my-keypair.json

# Generate from seed for reproducible keys
qf-cli keygen from-seed --seed "your-secure-seed" --parameter-set dilithium3
```

#### 2. Sign Messages

```bash
# Sign a message
qf-cli sign message \
  --secret-key my-keypair.json \
  --message "Hello, quantum-safe world!" \
  --output signature.json

# Sign a file
qf-cli sign file \
  --secret-key my-keypair.json \
  --file document.pdf \
  --output signature.json
```

#### 3. Verify Signatures

```bash
# Verify a signature
qf-cli verify message \
  --public-key my-keypair.json \
  --message "Hello, quantum-safe world!" \
  --signature signature.json

# Batch verify multiple signatures
qf-cli verify batch --batch-file signatures.json
```

#### 4. Submit to Solana Devnet

```bash
# Submit quantum-safe signature verification to Solana
qf-cli rpc submit \
  --rpc-url https://api.devnet.solana.com \
  --program-id <your-program-id> \
  --public-key-file my-keypair.json \
  --signature-file signature.json \
  --message-hash <32-byte-hex-hash> \
  --payer-keypair payer.json

# Check transaction status
qf-cli rpc status --signature <transaction-signature>

# Request devnet airdrop
qf-cli rpc airdrop --address <your-address> --amount 2.0
```

## 📦 Components

### 🧮 qf-ntt
High-performance Number Theoretic Transform implementation optimized for CRYSTALS-Dilithium operations.

**Features:**
- Constant-time polynomial arithmetic
- Montgomery reduction optimizations
- In-place transformations for minimal memory usage
- `no_std` compatibility for Solana BPF

### 🖥️ qf-dilithium (Off-chain)
Comprehensive Dilithium implementation for off-chain operations with full standard library support.

**Features:**
- Complete CRYSTALS-Dilithium implementation
- Multiple serialization formats (Borsh, JSON, hex, base64)
- Deterministic key generation with HKDF
- Batch operations and performance optimizations
- Comprehensive error handling

### ⛓️ qf-dilithium-bpf (On-chain)
Lightweight Dilithium verification optimized for Solana's BPF environment.

**Features:**
- `no_std` compatibility
- Minimal compute unit usage
- Stack-optimized operations (< 4KB)
- Anchor framework integration
- Batch verification support

### 📚 qf-dilithium-client
RPC client library for integrating Dilithium signatures with Solana applications.

**Features:**
- Hybrid transaction support (ed25519 + Dilithium)
- Wallet adapter interfaces
- Transaction builder with compute unit optimization
- Retry mechanisms and error handling
- Batch operation support

### 🔧 qf-cli
Command-line interface for all Dilithium operations and Solana integration.

**Features:**
- Complete key lifecycle management
- Message signing and verification
- Solana RPC integration
- Multiple output formats
- Batch operations

## 🔬 Technical Specifications

### Parameter Sets Comparison

| Parameter Set | Security Level | Public Key | Secret Key | Signature | Use Case |
|---------------|----------------|------------|------------|-----------|----------|
| **Dilithium2** | NIST Level 2 (128-bit) | 1,312 bytes | 2,528 bytes | 2,420 bytes | High throughput, mobile apps |
| **Dilithium3** | NIST Level 3 (192-bit) | 1,952 bytes | 4,000 bytes | 3,293 bytes | General purpose, recommended |
| **Dilithium5** | NIST Level 5 (256-bit) | 2,592 bytes | 4,864 bytes | 4,595 bytes | High security, long-term storage |

### Performance Metrics (Solana Devnet)

| Operation | Dilithium2 | Dilithium3 | Dilithium5 |
|-----------|------------|------------|------------|
| **Verification (CU)** | ~45,000 | ~70,000 | ~115,000 |
| **Batch Verification** | ~35,000/sig | ~55,000/sig | ~90,000/sig |
| **Memory Usage** | ~4KB stack | ~6KB stack | ~8KB stack |

### Security Properties

- **Quantum Resistance**: Secure against Shor's and Grover's algorithms
- **Classical Security**: Based on lattice problems (MLWE, MSIS)
- **Side-Channel Resistance**: Constant-time implementations
- **Forward Security**: Supports key rotation and hierarchical derivation

## 🛠️ Development

### Building from Source

```bash
# Build all workspace members
cargo build --release

# Run tests
cargo test --all

# Run benchmarks
cargo bench --all

# Check for no_std compatibility
cargo check --target wasm32-unknown-unknown --no-default-features
```

### Testing on Solana Devnet

```bash
# Start local validator (optional)
solana-test-validator

# Set CLI to devnet
solana config set --url https://api.devnet.solana.com

# Deploy your program (if needed)
solana program deploy target/deploy/your_program.so

# Test with CLI
qf-cli rpc submit --rpc-url https://api.devnet.solana.com [options...]
```

### Integration Examples

#### Rust Application
```rust
use qf_dilithium::{generate_keypair_random, sign_hash, verify_hash, ParameterSet};
use qf_dilithium_client::DilithiumRpcClient;

// Generate keypair
let keypair = generate_keypair_random(ParameterSet::Dilithium3)?;

// Sign message hash
let message_hash = [42u8; 32];
let signature = sign_hash(&keypair.secret_key, &message_hash)?;

// Verify on-chain
let client = DilithiumRpcClient::new("https://api.devnet.solana.com".to_string(), program_id);
let tx_sig = client.verify_signature_on_chain(
    &keypair.public_key,
    &message_hash,
    &signature,
    &payer_keypair,
    accounts,
).await?;
```

#### Anchor Program
```rust
use qf_dilithium_bpf::anchor::*;

#[program]
pub mod quantum_safe_program {
    use super::*;
    
    pub fn verify_dilithium_signature(
        ctx: Context<VerifySignature>,
        message_hash: [u8; 32],
        signature_data: Vec<u8>,
    ) -> Result<()> {
        // Verification logic using qf-dilithium-bpf
        Ok(())
    }
}
```

## 🔐 Security Considerations

### Quantum Threat Timeline
- **2030-2035**: Cryptographically relevant quantum computers expected
- **Today**: Begin migration to post-quantum cryptography
- **Recommendation**: Hybrid approach during transition period

### Best Practices
1. **Key Management**: Use hardware security modules for key storage
2. **Parameter Selection**: Choose appropriate parameter set for security requirements
3. **Hybrid Deployment**: Maintain ed25519 compatibility during migration
4. **Regular Updates**: Monitor NIST standards for algorithm updates
5. **Testing**: Thoroughly test on devnet before mainnet deployment

## 🤝 Contributing

We welcome contributions! Please see our [Contributing Guidelines](CONTRIBUTING.md) for details.

### Development Workflow
1. Fork the repository
2. Create a feature branch
3. Make your changes with tests
4. Run the full test suite
5. Submit a pull request

### Areas for Contribution
- Performance optimizations
- Additional parameter sets
- Wallet integrations
- Documentation improvements
- Security audits

## 📚 Documentation

- [Security Documentation](QuantumSafeSignature/docs/security.md) - **FIPS 204 Compliance & Security Analysis**
- [Security Policy](SECURITY.md) - **Vulnerability Reporting & Security Procedures**
- [API Documentation](docs/api.md)
- [Performance Guide](docs/optimization.md)
- [Migration Guide](docs/migration.md)
- [Examples](docs/examples.md)

## 🗺️ Roadmap

### Phase 1: Foundation (Completed ✅)
- [x] Core Dilithium implementation
- [x] Solana BPF optimization
- [x] CLI tooling
- [x] Basic RPC integration

### Phase 2: Enhancement (Completed ✅)
- [x] Constant-time implementation for side-channel resistance
- [x] Comprehensive fuzzing with cargo-fuzz and libFuzzer
- [x] Side-channel analysis with dudect-style timing tests
- [x] Enhanced security documentation and procedures
- [x] NIST compliance validation and test vectors

### Phase 3: Ecosystem (Planned 📋)
- [ ] DeFi protocol integrations
- [ ] Cross-chain bridges
- [ ] Hardware wallet support
- [ ] Mobile SDK

### Phase 4: Advanced Features (Future 🔮)
- [ ] Threshold signatures
- [ ] Zero-knowledge proofs
- [ ] Additional PQC algorithms
- [ ] Formal verification

## 📄 License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- **NIST** for standardizing CRYSTALS-Dilithium
- **Solana Foundation** for the high-performance blockchain platform
- **Rust Community** for excellent cryptographic libraries
- **Post-Quantum Cryptography Research Community**

## 📞 Support

- **GitHub Issues**: [Report bugs and request features](https://github.com/AnsibleBat/SolanaQuantumForge/issues)
- **Discussions**: [Community discussions](https://github.com/AnsibleBat/SolanaQuantumForge/discussions)
- **Security**: For security issues, please email security@quantumforge.dev

---

**⚠️ Security Notice**: This is experimental software. While based on NIST-standardized algorithms, please conduct thorough security reviews before production use.

**🚀 Ready for the Quantum Future**: Start building quantum-resistant applications on Solana today!
