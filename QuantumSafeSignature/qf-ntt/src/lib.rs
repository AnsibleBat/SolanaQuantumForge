#![cfg_attr(not(feature = "std"), no_std)]
#![deny(missing_docs)]
#![warn(clippy::all)]

pub mod montgomery;
pub mod constants;

use constants::*;
use montgomery::*;

pub type Poly = [i32; N];

#[inline(always)]
pub fn ntt(poly: &mut Poly) {
    let mut len = N / 2;
    let mut k = 1;
    
    while len >= 1 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[k];
            k += 1;
            
            let mut j = start;
            while j < start + len {
                let t = mont_mul(zeta, poly[j + len]);
                poly[j + len] = poly[j] - t;
                poly[j] = poly[j] + t;
                j += 1;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

#[inline(always)]
pub fn inv_ntt(poly: &mut Poly) {
    let mut len = 1;
    let mut k = 127;
    
    while len < N {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[k];
            k -= 1;
            
            let mut j = start;
            while j < start + len {
                let t = poly[j];
                poly[j] = barrett_reduce(t + poly[j + len]);
                poly[j + len] = mont_mul(zeta, t - poly[j + len]);
                j += 1;
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    
    for coeff in poly.iter_mut() {
        *coeff = mont_mul(*coeff, NINV);
    }
}

#[inline(always)]
pub fn poly_add(a: &Poly, b: &Poly, result: &mut Poly) {
    for i in 0..N {
        result[i] = a[i] + b[i];
    }
}

#[inline(always)]
pub fn poly_sub(a: &Poly, b: &Poly, result: &mut Poly) {
    for i in 0..N {
        result[i] = a[i] - b[i];
    }
}

#[inline(always)]
pub fn poly_mul_ntt(a: &mut Poly, b: &mut Poly, result: &mut Poly) {
    ntt(a);
    ntt(b);
    
    for i in 0..N {
        result[i] = mont_mul(a[i], b[i]);
    }
    
    inv_ntt(result);
}

#[inline(always)]
pub fn poly_pointwise_montgomery(a: &Poly, b: &Poly, result: &mut Poly) {
    for i in 0..N {
        result[i] = mont_mul(a[i], b[i]);
    }
}

pub fn poly_reduce(poly: &mut Poly) {
    for coeff in poly.iter_mut() {
        *coeff = reduce(*coeff);
    }
}

pub fn poly_caddq(poly: &mut Poly) {
    for coeff in poly.iter_mut() {
        *coeff = caddq(*coeff);
    }
}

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
        let mut poly = [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let original = poly;
        
        ntt(&mut poly);
        inv_ntt(&mut poly);
        
        for i in 0..N {
            assert_eq!(poly[i], original[i]);
        }
    }
    
    #[test]
    fn test_poly_operations() {
        let a = [1; N];
        let b = [2; N];
        let mut result = [0; N];
        
        poly_add(&a, &b, &mut result);
        for &coeff in &result {
            assert_eq!(coeff, 3);
        }
        
        poly_sub(&a, &b, &mut result);
        for &coeff in &result {
            assert_eq!(coeff, -1);
        }
    }
}
