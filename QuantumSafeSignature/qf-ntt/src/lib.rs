//! Optimized Number Theoretic Transform (NTT) implementation for Dilithium
//!
//! This crate provides efficient NTT operations for polynomial arithmetic
//! used in the CRYSTALS-Dilithium post-quantum signature scheme.

#![cfg_attr(not(feature = "std"), no_std)]
#![deny(missing_docs)]
#![warn(clippy::all)]

/// Montgomery arithmetic operations
pub mod montgomery;
/// Mathematical constants for NTT operations
pub mod constants;

use constants::*;
use montgomery::*;

/// Polynomial type representing 256 coefficients
pub type Poly = [i32; N];

/// Forward Number Theoretic Transform
/// Transforms polynomial from coefficient to NTT domain
#[inline]
pub fn ntt(poly: &mut Poly) {
    let mut len = N / 2;
    let mut k = 1;

    while len >= 1 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[k % ZETAS.len()];
            k += 1;

            for j in start..(start + len) {
                let t = mont_mul(zeta, poly[j + len]);
                poly[j + len] = poly[j] - t;
                poly[j] = poly[j] + t;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// Inverse Number Theoretic Transform
/// Transforms polynomial from NTT domain back to coefficients
#[inline]
pub fn inv_ntt(poly: &mut Poly) {
    let mut len = 1;
    let mut k = 127; // Start from the end of ZETAS_INV

    while len < N {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS_INV[k % ZETAS_INV.len()];
            k = k.wrapping_sub(1);

            for j in start..(start + len) {
                let t = poly[j];
                poly[j] = barrett_reduce(t + poly[j + len]);
                poly[j + len] = mont_mul(zeta, t - poly[j + len]);
            }
            start += 2 * len;
        }
        len <<= 1;
    }

    for coeff in poly.iter_mut() {
        *coeff = mont_mul(*coeff, NINV);
        *coeff = barrett_reduce(*coeff);
    }
}

/// Add two polynomials coefficient-wise
#[inline]
pub fn poly_add(a: &Poly, b: &Poly, result: &mut Poly) {
    for i in 0..N {
        result[i] = barrett_reduce(a[i] + b[i]);
    }
}

/// Subtract two polynomials coefficient-wise
#[inline]
pub fn poly_sub(a: &Poly, b: &Poly, result: &mut Poly) {
    for i in 0..N {
        result[i] = barrett_reduce(a[i] - b[i]);
    }
}

/// Multiply two polynomials using NTT
#[inline]
pub fn poly_mul_ntt(a: &mut Poly, b: &mut Poly, result: &mut Poly) {
    let mut a_ntt = *a;
    let mut b_ntt = *b;

    ntt(&mut a_ntt);
    ntt(&mut b_ntt);

    for i in 0..N {
        result[i] = mont_mul(a_ntt[i], b_ntt[i]);
    }

    inv_ntt(result);
}

/// Pointwise multiplication in Montgomery domain
#[inline]
pub fn poly_pointwise_montgomery(a: &Poly, b: &Poly, result: &mut Poly) {
    for i in 0..N {
        result[i] = mont_mul(a[i], b[i]);
    }
}

/// Reduce all coefficients modulo q
#[inline]
pub fn poly_reduce(poly: &mut Poly) {
    for coeff in poly.iter_mut() {
        *coeff = reduce(*coeff);
    }
}

/// Conditionally add q to negative coefficients
#[inline]
pub fn poly_caddq(poly: &mut Poly) {
    for coeff in poly.iter_mut() {
        *coeff = caddq(*coeff);
    }
}

/// Freeze coefficients to canonical range
#[inline]
pub fn poly_freeze(poly: &mut Poly) {
    for coeff in poly.iter_mut() {
        *coeff = freeze(*coeff);
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ntt_inv_ntt() {
        let mut poly = [0; N];
        poly[0] = 1;
        poly[1] = 2;
        poly[2] = 3;
        poly[3] = 4;
        let original = poly;

        ntt(&mut poly);
        inv_ntt(&mut poly);

        for i in 0..N {
            assert_eq!(poly[i], original[i], "NTT and inverse NTT failed at index {}", i);
        }
    }

    #[test]
    fn test_poly_operations() {
        let a = [1; N];
        let b = [2; N];
        let mut result = [0; N];

        poly_add(&a, &b, &mut result);
        for &coeff in &result {
            assert_eq!(coeff, 3, "Poly addition failed");
        }

        poly_sub(&a, &b, &mut result);
        for &coeff in &result {
            assert_eq!(coeff, Q - 1, "Poly subtraction failed");
        }
    }

    #[test]
    fn test_poly_mul_ntt() {
        let mut a = [1; N];
        let mut b = [1; N];
        let mut result = [0; N];

        poly_mul_ntt(&mut a, &mut b, &mut result);
        for &coeff in &result {
            assert_eq!(coeff, N as i32, "Poly multiplication failed");
        }
    }

    #[test]
    fn test_poly_pointwise_montgomery() {
        let a = [2; N];
        let b = [3; N];
        let mut result = [0; N];

        poly_pointwise_montgomery(&a, &b, &mut result);
        for &coeff in &result {
            assert_eq!(coeff, 6, "Pointwise multiplication failed");
        }
    }

    #[test]
    fn test_poly_reduce() {
        let mut poly = [Q + 1; N];
        poly_reduce(&mut poly);
        for &coeff in &poly {
            assert_eq!(coeff, 1, "Poly reduction failed");
        }
    }

    #[test]
    fn test_poly_caddq() {
        let mut poly = [-1; N];
        poly_caddq(&mut poly);
        for &coeff in &poly {
            assert_eq!(coeff, Q - 1, "Poly caddq failed");
        }
    }

    #[test]
    fn test_poly_freeze() {
        let mut poly = [Q + 1; N];
        poly_freeze(&mut poly);
        for &coeff in &poly {
            assert_eq!(coeff, 1, "Poly freeze failed");
        }
    }
}