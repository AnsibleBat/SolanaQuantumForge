use crate::constants::ParameterSet;
use crate::errors::{DilithiumError, DilithiumResult};
use qf_ntt::{ntt, inv_ntt, poly_add, poly_sub, poly_pointwise_montgomery, Poly};
use rand::{CryptoRng, RngCore};
use zeroize::Zeroize;

pub struct LatticeContext {
    pub parameter_set: ParameterSet,
    pub k: usize,
    pub l: usize,
    pub eta: i32,
    pub tau: usize,
    pub beta: i32,
    pub gamma1: i32,
    pub gamma2: i32,
}

impl LatticeContext {
    pub fn new(parameter_set: ParameterSet) -> Self {
        match parameter_set {
            ParameterSet::Dilithium2 => Self {
                parameter_set,
                k: 4,
                l: 4,
                eta: 2,
                tau: 39,
                beta: 78,
                gamma1: 1 << 17,
                gamma2: (8380417 - 1) / 88,
            },
            ParameterSet::Dilithium3 => Self {
                parameter_set,
                k: 6,
                l: 5,
                eta: 4,
                tau: 49,
                beta: 196,
                gamma1: 1 << 19,
                gamma2: (8380417 - 1) / 32,
            },
            ParameterSet::Dilithium5 => Self {
                parameter_set,
                k: 8,
                l: 7,
                eta: 2,
                tau: 60,
                beta: 120,
                gamma1: 1 << 19,
                gamma2: (8380417 - 1) / 32,
            },
        }
    }
}

pub struct PolynomialMatrix {
    pub rows: usize,
    pub cols: usize,
    pub data: Vec<Poly>,
}

impl PolynomialMatrix {
    pub fn new(rows: usize, cols: usize) -> Self {
        Self {
            rows,
            cols,
            data: vec![[0i32; 256]; rows * cols],
        }
    }
    
    pub fn get(&self, row: usize, col: usize) -> &Poly {
        &self.data[row * self.cols + col]
    }
    
    pub fn get_mut(&mut self, row: usize, col: usize) -> &mut Poly {
        &mut self.data[row * self.cols + col]
    }
    
    pub fn multiply_vector(&self, vector: &[Poly], result: &mut [Poly]) -> DilithiumResult<()> {
        if vector.len() != self.cols || result.len() != self.rows {
            return Err(DilithiumError::InvalidMessage {
                reason: "Matrix-vector dimension mismatch".to_string(),
            });
        }
        
        for i in 0..self.rows {
            result[i] = [0i32; 256];
            for j in 0..self.cols {
                let mut temp = [0i32; 256];
                let mut a = *self.get(i, j);
                let mut b = vector[j];
                
                ntt(&mut a);
                ntt(&mut b);
                poly_pointwise_montgomery(&a, &b, &mut temp);
                inv_ntt(&mut temp);
                
                poly_add(&result[i], &temp, &mut result[i]);
            }
        }
        
        Ok(())
    }
}

impl Zeroize for PolynomialMatrix {
    fn zeroize(&mut self) {
        for poly in &mut self.data {
            poly.zeroize();
        }
    }
}

pub fn sample_uniform_poly<R: CryptoRng + RngCore>(rng: &mut R) -> Poly {
    let mut poly = [0i32; 256];
    for coeff in &mut poly {
        *coeff = rng.next_u32() as i32 % 8380417;
    }
    poly
}

pub fn sample_eta_poly<R: CryptoRng + RngCore>(rng: &mut R, eta: i32) -> Poly {
    let mut poly = [0i32; 256];
    for coeff in &mut poly {
        let val = (rng.next_u32() % (2 * eta as u32 + 1)) as i32;
        *coeff = val - eta;
    }
    poly
}

pub fn sample_gamma1_poly<R: CryptoRng + RngCore>(rng: &mut R, gamma1: i32) -> Poly {
    let mut poly = [0i32; 256];
    for coeff in &mut poly {
        let val = (rng.next_u32() % (2 * gamma1 as u32)) as i32;
        *coeff = val - gamma1 + 1;
    }
    poly
}

pub fn rejection_sample_z(z: &Poly, gamma1: i32, beta: i32) -> bool {
    for &coeff in z {
        if coeff.abs() >= gamma1 - beta {
            return false;
        }
    }
    true
}

pub fn decompose_poly(poly: &Poly, gamma2: i32) -> (Poly, Poly) {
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

pub fn power2round(poly: &Poly, d: u32) -> (Poly, Poly) {
    let mut high = [0i32; 256];
    let mut low = [0i32; 256];
    
    for i in 0..256 {
        let r = poly[i];
        let r1 = (r + (1 << (d - 1)) - 1) >> d;
        let r0 = r - (r1 << d);
        
        high[i] = r1;
        low[i] = r0;
    }
    
    (high, low)
}

pub fn make_hint(z: &Poly, r: &Poly, gamma2: i32) -> (Poly, usize) {
    let mut hint = [0i32; 256];
    let mut count = 0;
    
    for i in 0..256 {
        let (r1, _) = decompose_poly(&[r[i]; 256], gamma2);
        let (z1, _) = decompose_poly(&[z[i]; 256], gamma2);
        
        if r1[0] != z1[0] {
            hint[i] = 1;
            count += 1;
        }
    }
    
    (hint, count)
}

pub fn use_hint(hint: &Poly, r: &Poly, gamma2: i32) -> Poly {
    let mut result = [0i32; 256];
    
    for i in 0..256 {
        let (mut r1, r0) = decompose_poly(&[r[i]; 256], gamma2);
        
        if hint[i] == 1 {
            if r0[0] > 0 {
                r1[0] += 1;
            } else {
                r1[0] -= 1;
            }
        }
        
        result[i] = r1[0];
    }
    
    result
}

pub fn infinity_norm(poly: &Poly) -> i32 {
    poly.iter().map(|&x| x.abs()).max().unwrap_or(0)
}

pub fn check_norm_bound(poly: &Poly, bound: i32) -> bool {
    infinity_norm(poly) < bound
}

pub fn poly_challenge(seed: &[u8; 32], tau: usize) -> Poly {
    let mut poly = [0i32; 256];
    let mut hash = sha2::Sha256::new();
    
    use sha2::Digest;
    hash.update(seed);
    let result = hash.finalize();
    
    let mut count = 0;
    for (i, &byte) in result.iter().enumerate() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use rand::thread_rng;
    
    #[test]
    fn test_lattice_context() {
        let ctx = LatticeContext::new(ParameterSet::Dilithium2);
        assert_eq!(ctx.k, 4);
        assert_eq!(ctx.l, 4);
        assert_eq!(ctx.eta, 2);
        
        let ctx = LatticeContext::new(ParameterSet::Dilithium3);
        assert_eq!(ctx.k, 6);
        assert_eq!(ctx.l, 5);
        assert_eq!(ctx.eta, 4);
    }
    
    #[test]
    fn test_polynomial_matrix() {
        let mut matrix = PolynomialMatrix::new(2, 3);
        let poly = [1i32; 256];
        *matrix.get_mut(0, 1) = poly;
        
        assert_eq!(matrix.get(0, 1)[0], 1);
        assert_eq!(matrix.get(0, 0)[0], 0);
    }
    
    #[test]
    fn test_sampling() {
        let mut rng = thread_rng();
        
        let uniform_poly = sample_uniform_poly(&mut rng);
        assert!(uniform_poly.iter().all(|&x| x >= 0 && x < 8380417));
        
        let eta_poly = sample_eta_poly(&mut rng, 2);
        assert!(eta_poly.iter().all(|&x| x >= -2 && x <= 2));
        
        let gamma1_poly = sample_gamma1_poly(&mut rng, 1000);
        assert!(gamma1_poly.iter().all(|&x| x >= -999 && x <= 1000));
    }
    
    #[test]
    fn test_rejection_sampling() {
        let good_poly = [100i32; 256];
        let bad_poly = [1000000i32; 256];
        
        assert!(rejection_sample_z(&good_poly, 200000, 1000));
        assert!(!rejection_sample_z(&bad_poly, 200000, 1000));
    }
    
    #[test]
    fn test_decomposition() {
        let poly = [12345i32; 256];
        let (high, low) = decompose_poly(&poly, 1000);
        
        assert_ne!(high[0], 0);
        assert_ne!(low[0], 0);
    }
    
    #[test]
    fn test_power2round() {
        let poly = [12345i32; 256];
        let (high, low) = power2round(&poly, 8);
        
        assert_eq!(high[0] * 256 + low[0], poly[0]);
    }
    
    #[test]
    fn test_infinity_norm() {
        let poly = [-100, 50, 200, -300, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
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
        
        assert_eq!(infinity_norm(&poly), 300);
    }
    
    #[test]
    fn test_challenge_polynomial() {
        let seed = [42u8; 32];
        let challenge = poly_challenge(&seed, 39);
        
        let nonzero_count = challenge.iter().filter(|&&x| x != 0).count();
        assert!(nonzero_count <= 39);
        
        for &coeff in &challenge {
            assert!(coeff == -1 || coeff == 0 || coeff == 1);
        }
    }
}
