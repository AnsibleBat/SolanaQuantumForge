#![cfg_attr(not(feature = "std"), no_std)]

use crate::constants::ParameterSet;
use crate::errors::{DilithiumBpfError, DilithiumBpfResult};
use qf_ntt::{ntt, inv_ntt, poly_pointwise_montgomery, Poly};

pub struct BpfLatticeContext {
    pub parameter_set: ParameterSet,
    pub k: usize,
    pub l: usize,
    pub gamma1: i32,
    pub gamma2: i32,
    pub beta: i32,
}

impl BpfLatticeContext {
    pub const fn new(parameter_set: ParameterSet) -> Self {
        match parameter_set {
            ParameterSet::Dilithium2 => Self {
                parameter_set,
                k: 4,
                l: 4,
                gamma1: 1 << 17,
                gamma2: (8380417 - 1) / 88,
                beta: 78,
            },
            ParameterSet::Dilithium3 => Self {
                parameter_set,
                k: 6,
                l: 5,
                gamma1: 1 << 19,
                gamma2: (8380417 - 1) / 32,
                beta: 196,
            },
            ParameterSet::Dilithium5 => Self {
                parameter_set,
                k: 8,
                l: 7,
                gamma1: 1 << 19,
                gamma2: (8380417 - 1) / 32,
                beta: 120,
            },
        }
    }
}

pub fn bpf_matrix_vector_multiply(
    matrix: &[Poly],
    vector: &[Poly],
    result: &mut [Poly],
    rows: usize,
    cols: usize,
) -> DilithiumBpfResult<()> {
    if vector.len() != cols || result.len() != rows {
        return Err(DilithiumBpfError::InvalidSignatureFormat);
    }
    
    for i in 0..rows {
        result[i] = [0i32; 256];
        for j in 0..cols {
            let mut temp = [0i32; 256];
            let mut a = matrix[i * cols + j];
            let mut b = vector[j];
            
            ntt(&mut a);
            ntt(&mut b);
            poly_pointwise_montgomery(&a, &b, &mut temp);
            inv_ntt(&mut temp);
            
            for k in 0..256 {
                result[i][k] = result[i][k].wrapping_add(temp[k]);
            }
        }
    }
    
    Ok(())
}

pub fn bpf_decompose_poly(poly: &Poly, gamma2: i32) -> (Poly, Poly) {
    let mut high = [0i32; 256];
    let mut low = [0i32; 256];
    
    for i in 0..256 {
        let r = poly[i];
        let r1 = (r + 127) >> 7;
        let r0 = r - r1 * 128;
        
        if r0 > gamma2 {
            high[i] = r1 + 1;
            low[i] = r0 - 2 * gamma2 - 1;
        } else {
            high[i] = r1;
            low[i] = r0;
        }
    }
    
    (high, low)
}

pub fn bpf_use_hint(hint: &Poly, r: &Poly, gamma2: i32) -> Poly {
    let mut result = [0i32; 256];
    
    for i in 0..256 {
        let (mut r1, r0) = bpf_decompose_poly(&[r[i]; 256], gamma2);
        
        if hint[i] == 1 {
            if r0[0] > 0 {
                r1[0] = r1[0].wrapping_add(1);
            } else {
                r1[0] = r1[0].wrapping_sub(1);
            }
        }
        
        result[i] = r1[0];
    }
    
    result
}

pub fn bpf_check_norm_bound(poly: &Poly, bound: i32) -> bool {
    for &coeff in poly {
        if coeff.abs() >= bound {
            return false;
        }
    }
    true
}

pub fn bpf_poly_subtract(a: &Poly, b: &Poly) -> Poly {
    let mut result = [0i32; 256];
    for i in 0..256 {
        result[i] = a[i].wrapping_sub(b[i]);
    }
    result
}

pub fn bpf_poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut result = [0i32; 256];
    for i in 0..256 {
        result[i] = a[i].wrapping_add(b[i]);
    }
    result
}

pub fn bpf_challenge_poly(seed: &[u8; 32], tau: usize) -> Poly {
    let mut poly = [0i32; 256];
    let mut count = 0;
    
    for (i, &byte) in seed.iter().enumerate() {
        if count >= tau {
            break;
        }
        
        let pos = (byte as usize) % 256;
        if poly[pos] == 0 {
            poly[pos] = if (i % 2) == 0 { 1 } else { -1 };
            count += 1;
        }
    }
    
    poly
}

pub struct BpfVerificationBuffers {
    pub temp_poly1: Poly,
    pub temp_poly2: Poly,
    pub temp_poly3: Poly,
    pub matrix_result: [Poly; 8],
    pub vector_buffer: [Poly; 7],
}

impl BpfVerificationBuffers {
    pub fn new() -> Self {
        Self {
            temp_poly1: [0i32; 256],
            temp_poly2: [0i32; 256],
            temp_poly3: [0i32; 256],
            matrix_result: [[0i32; 256]; 8],
            vector_buffer: [[0i32; 256]; 7],
        }
    }
    
    pub fn clear(&mut self) {
        self.temp_poly1 = [0i32; 256];
        self.temp_poly2 = [0i32; 256];
        self.temp_poly3 = [0i32; 256];
        self.matrix_result = [[0i32; 256]; 8];
        self.vector_buffer = [[0i32; 256]; 7];
    }
}

impl Default for BpfVerificationBuffers {
    fn default() -> Self {
        Self::new()
    }
}

pub fn bpf_verify_signature_core(
    public_matrix: &[Poly],
    public_vector: &[Poly],
    signature_z: &[Poly],
    signature_h: &[Poly],
    challenge: &Poly,
    ctx: &BpfLatticeContext,
    buffers: &mut BpfVerificationBuffers,
) -> DilithiumBpfResult<bool> {
    for poly in signature_z {
        if !bpf_check_norm_bound(poly, ctx.gamma1 - ctx.beta) {
            return Ok(false);
        }
    }
    
    bpf_matrix_vector_multiply(
        public_matrix,
        signature_z,
        &mut buffers.matrix_result[..ctx.k],
        ctx.k,
        ctx.l,
    )?;
    
    for i in 0..ctx.k {
        let mut temp_poly = *challenge;
        ntt(&mut temp_poly);
        let mut pub_poly = public_vector[i];
        ntt(&mut pub_poly);
        
        poly_pointwise_montgomery(&temp_poly, &pub_poly, &mut buffers.temp_poly1);
        inv_ntt(&mut buffers.temp_poly1);
        
        buffers.matrix_result[i] = bpf_poly_subtract(&buffers.matrix_result[i], &buffers.temp_poly1);
        
        buffers.temp_poly2 = bpf_use_hint(&signature_h[i], &buffers.matrix_result[i], ctx.gamma2);
        
        let (expected_high, _) = bpf_decompose_poly(&buffers.matrix_result[i], ctx.gamma2);
        
        for j in 0..256 {
            if buffers.temp_poly2[j] != expected_high[j] {
                return Ok(false);
            }
        }
    }
    
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_bpf_lattice_context() {
        let ctx = BpfLatticeContext::new(ParameterSet::Dilithium2);
        assert_eq!(ctx.k, 4);
        assert_eq!(ctx.l, 4);
        
        let ctx = BpfLatticeContext::new(ParameterSet::Dilithium3);
        assert_eq!(ctx.k, 6);
        assert_eq!(ctx.l, 5);
    }
    
    #[test]
    fn test_bpf_poly_operations() {
        let a = [1i32; 256];
        let b = [2i32; 256];
        
        let sum = bpf_poly_add(&a, &b);
        assert_eq!(sum[0], 3);
        
        let diff = bpf_poly_subtract(&a, &b);
        assert_eq!(diff[0], -1);
    }
    
    #[test]
    fn test_bpf_norm_check() {
        let good_poly = [100i32; 256];
        let bad_poly = [1000000i32; 256];
        
        assert!(bpf_check_norm_bound(&good_poly, 200));
        assert!(!bpf_check_norm_bound(&bad_poly, 200));
    }
    
    #[test]
    fn test_bpf_decomposition() {
        let poly = [12345i32; 256];
        let (high, low) = bpf_decompose_poly(&poly, 1000);
        
        assert_ne!(high[0], 0);
        assert_ne!(low[0], 0);
    }
    
    #[test]
    fn test_bpf_challenge() {
        let seed = [42u8; 32];
        let challenge = bpf_challenge_poly(&seed, 39);
        
        let nonzero_count = challenge.iter().filter(|&&x| x != 0).count();
        assert!(nonzero_count <= 39);
        
        for &coeff in &challenge {
            assert!(coeff == -1 || coeff == 0 || coeff == 1);
        }
    }
    
    #[test]
    fn test_verification_buffers() {
        let mut buffers = BpfVerificationBuffers::new();
        buffers.temp_poly1[0] = 42;
        
        buffers.clear();
        assert_eq!(buffers.temp_poly1[0], 0);
    }
}
