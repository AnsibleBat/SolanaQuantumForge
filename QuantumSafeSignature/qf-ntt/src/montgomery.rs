use crate::constants::*;

/// Montgomery multiplication in the Montgomery domain
/// Computes (a * b * R^(-1)) mod Q where R = 2^32
#[inline(always)]
pub fn mont_mul(a: i32, b: i32) -> i32 {
    let t = (a as i64) * (b as i64);
    let u = ((t as i32).wrapping_mul(QINV)) as i64;
    let result = (t - u * (Q as i64)) >> 32;
    result as i32
}

/// Reduce coefficient to the range [-Q/2, Q/2)
#[inline(always)]
pub fn reduce(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * Q
}

/// Conditionally add Q to make coefficient positive
#[inline(always)]
pub fn caddq(a: i32) -> i32 {
    a + ((a >> 31) & Q)
}

/// Freeze coefficient to canonical range [0, Q)
#[inline(always)]
pub fn freeze(a: i32) -> i32 {
    let r = barrett_reduce(a);
    let m = r - Q;
    m + ((m >> 31) & Q)
}

/// Barrett reduction to reduce coefficient modulo Q
#[inline(always)]
pub fn barrett_reduce(a: i32) -> i32 {
    let v = ((1i64 << 26) + (Q as i64) / 2) / (Q as i64);
    let t = (v * (a as i64) + (1i64 << 25)) >> 26;
    a - (t as i32) * Q
}

/// Montgomery reduction for 64-bit input
#[inline(always)]
pub fn mont_reduce(a: i64) -> i32 {
    let u = (a as i32).wrapping_mul(QINV);
    let t = (a - (u as i64) * (Q as i64)) >> 32;
    t as i32
}

/// Convert coefficient to Montgomery domain
#[inline(always)]
pub fn to_mont(a: i32) -> i32 {
    mont_mul(a, MONT)
}

/// Convert coefficient from Montgomery domain
#[inline(always)]
pub fn from_mont(a: i32) -> i32 {
    mont_mul(a, 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_mont_mul() {
        let a = 12345;
        let b = 67890;
        let result = mont_mul(a, b);
        assert!(result < Q && result >= -Q);
    }
    
    #[test]
    fn test_reduce() {
        let a = Q + 100;
        let result = reduce(a);
        assert!(result < Q && result >= -Q);
    }
    
    #[test]
    fn test_freeze() {
        let a = -100;
        let result = freeze(a);
        assert!(result >= 0 && result < Q);
    }
    
    #[test]
    fn test_barrett_reduce() {
        let a = 2 * Q + 1000;
        let result = barrett_reduce(a);
        assert!(result < Q && result >= -Q);
    }
}
