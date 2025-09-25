use qf_ntt::*;

#[test]
fn test_ntt_correctness() {
    let mut poly = [0i32; 256];
    poly[0] = 1;
    poly[1] = 2;
    poly[255] = 3;
    
    let original = poly;
    
    ntt(&mut poly);
    inv_ntt(&mut poly);
    
    for i in 0..256 {
        assert_eq!(poly[i], original[i], "Mismatch at index {}", i);
    }
}

#[test]
fn test_polynomial_addition() {
    let a = [1i32; 256];
    let b = [2i32; 256];
    let mut result = [0i32; 256];
    
    poly_add(&a, &b, &mut result);
    
    for &coeff in &result {
        assert_eq!(coeff, 3);
    }
}

#[test]
fn test_polynomial_subtraction() {
    let a = [5i32; 256];
    let b = [2i32; 256];
    let mut result = [0i32; 256];
    
    poly_sub(&a, &b, &mut result);
    
    for &coeff in &result {
        assert_eq!(coeff, 3);
    }
}

#[test]
fn test_polynomial_multiplication() {
    let mut a = [0i32; 256];
    let mut b = [0i32; 256];
    let mut result = [0i32; 256];
    
    a[0] = 1;
    a[1] = 2;
    b[0] = 3;
    b[1] = 4;
    
    poly_mul_ntt(&mut a, &mut b, &mut result);
    
    assert_eq!(result[0], 3);
    assert_eq!(result[1], 10);
    assert_eq!(result[2], 8);
}

#[test]
fn test_pointwise_montgomery() {
    let a = [100i32; 256];
    let b = [200i32; 256];
    let mut result = [0i32; 256];
    
    poly_pointwise_montgomery(&a, &b, &mut result);
    
    for &coeff in &result {
        assert!(coeff != 0);
    }
}

#[test]
fn test_poly_reduce() {
    let mut poly = [constants::Q + 100; 256];
    poly_reduce(&mut poly);
    
    for &coeff in &poly {
        assert!(coeff < constants::Q && coeff >= -constants::Q);
    }
}

#[test]
fn test_poly_freeze() {
    let mut poly = [-100i32; 256];
    poly_freeze(&mut poly);
    
    for &coeff in &poly {
        assert!(coeff >= 0 && coeff < constants::Q);
    }
}
