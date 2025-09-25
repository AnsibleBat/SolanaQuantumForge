# qf-ntt

Optimized Number Theoretic Transform implementation for CRYSTALS-Dilithium lattice operations in the Solana QuantumForge framework.

## Features

- High-performance NTT and inverse NTT operations
- Montgomery arithmetic optimizations
- `no_std` compatibility for Solana BPF programs
- Constant-time polynomial operations
- In-place transformations to minimize memory usage

## Usage

```rust
use qf_ntt::{ntt, inv_ntt, poly_add, poly_mul_ntt, Poly};

let mut poly1: Poly = [0; 256];
let mut poly2: Poly = [0; 256];

// Initialize polynomials
poly1[0] = 1;
poly2[1] = 1;

// Perform NTT-based multiplication
let mut result = [0; 256];
poly_mul_ntt(&mut poly1, &mut poly2, &mut result);
```

## Performance

Optimized for Solana's BPF environment with:
- In-place operations to minimize stack usage
- Precomputed twiddle factors
- Montgomery reduction for efficient modular arithmetic
- Barrett reduction for range reduction

## Security

All operations are designed to be constant-time to prevent side-channel attacks.
