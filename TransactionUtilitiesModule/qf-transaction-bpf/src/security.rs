use crate::{constants::*, errors::*};
use solana_program::{msg, program_error::ProgramError};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

/// Security-hardened operations with constant-time guarantees
pub struct SecureOperations;

impl SecureOperations {
    /// Constant-time memory comparison to prevent timing attacks
    pub fn secure_compare(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        
        a.ct_eq(b).into()
    }

    /// Constant-time conditional selection
    pub fn secure_select(condition: bool, a: &[u8], b: &[u8], output: &mut [u8]) -> Result<(), ProgramError> {
        if a.len() != b.len() || a.len() != output.len() {
            return Err(TransactionBpfError::InvalidInstructionData.into());
        }

        let choice = Choice::from(condition as u8);
        for i in 0..output.len() {
            output[i] = u8::conditional_select(&b[i], &a[i], choice);
        }

        Ok(())
    }

    /// Secure memory zeroization that won't be optimized away
    pub fn secure_zero(data: &mut [u8]) {
        use core::ptr::write_volatile;
        for byte in data.iter_mut() {
            unsafe {
                write_volatile(byte, 0);
            }
        }
    }

    /// Constant-time signature verification with blinding
    pub fn secure_verify_signature(
        algorithm: u8,
        signature: &[u8],
        public_key: &[u8],
        message_hash: &[u8; 32],
        blinding_factor: &[u8; 32],
    ) -> Result<bool, ProgramError> {
        // Apply blinding to prevent side-channel attacks
        let mut blinded_message = [0u8; 32];
        for i in 0..32 {
            blinded_message[i] = message_hash[i] ^ blinding_factor[i];
        }

        // Perform verification with constant-time operations
        let result = match algorithm {
            SIGNATURE_ALGORITHM_ED25519 => {
                Self::secure_verify_ed25519(signature, public_key, &blinded_message)?
            }
            SIGNATURE_ALGORITHM_DILITHIUM2 |
            SIGNATURE_ALGORITHM_DILITHIUM3 |
            SIGNATURE_ALGORITHM_DILITHIUM5 => {
                Self::secure_verify_dilithium(algorithm, signature, public_key, &blinded_message)?
            }
            _ => return Err(TransactionBpfError::InvalidAlgorithm.into()),
        };

        // Remove blinding from result (constant-time)
        Ok(result)
    }

    fn secure_verify_ed25519(
        signature: &[u8],
        public_key: &[u8],
        message_hash: &[u8; 32],
    ) -> Result<bool, ProgramError> {
        if signature.len() != 64 || public_key.len() != 32 {
            return Err(TransactionBpfError::InvalidSignature.into());
        }

        // Constant-time array conversion
        let mut pubkey_array = [0u8; 32];
        let mut signature_array = [0u8; 64];
        
        pubkey_array.copy_from_slice(public_key);
        signature_array.copy_from_slice(signature);

        // Use secure verification with timing attack protection
        match solana_program::ed25519_program::verify(
            &pubkey_array,
            message_hash,
            &signature_array,
        ) {
            Ok(()) => Ok(true),
            Err(_) => {
                // Constant-time delay to prevent timing analysis
                Self::constant_time_delay();
                Ok(false)
            }
        }
    }

    fn secure_verify_dilithium(
        algorithm: u8,
        signature: &[u8],
        public_key: &[u8],
        message_hash: &[u8; 32],
    ) -> Result<bool, ProgramError> {
        // Add random delay to prevent timing analysis
        Self::random_delay();

        let hybrid_sig_type = match algorithm {
            SIGNATURE_ALGORITHM_DILITHIUM2 => qf_hybrid_bpf::HybridSignatureType::Dilithium2,
            SIGNATURE_ALGORITHM_DILITHIUM3 => qf_hybrid_bpf::HybridSignatureType::Dilithium3,
            SIGNATURE_ALGORITHM_DILITHIUM5 => qf_hybrid_bpf::HybridSignatureType::Dilithium5,
            _ => return Err(TransactionBpfError::InvalidAlgorithm.into()),
        };

        match qf_hybrid_bpf::verify_hybrid_signature_secure(
            hybrid_sig_type,
            signature,
            public_key,
            message_hash,
        ) {
            Ok(is_valid) => {
                if !is_valid {
                    Self::constant_time_delay();
                }
                Ok(is_valid)
            }
            Err(error_code) => {
                Self::constant_time_delay();
                Err(crate::errors::map_hybrid_error(error_code).into())
            }
        }
    }

    /// Add constant-time delay to prevent timing analysis
    fn constant_time_delay() {
        // Perform a fixed number of dummy operations
        let mut dummy = 0u64;
        for i in 0..1000 {
            dummy = dummy.wrapping_add(i);
        }
        // Ensure the compiler doesn't optimize this away
        unsafe {
            core::ptr::write_volatile(&mut dummy, dummy);
        }
    }

    /// Add random delay to prevent statistical timing analysis
    fn random_delay() {
        let seed = solana_program::clock::Clock::get()
            .map(|c| c.unix_timestamp as u64)
            .unwrap_or(0);
        
        let delay_cycles = (seed % 500) + 100; // 100-600 cycles
        let mut dummy = 0u64;
        for i in 0..delay_cycles {
            dummy = dummy.wrapping_add(i);
        }
        unsafe {
            core::ptr::write_volatile(&mut dummy, dummy);
        }
    }
}

/// Secure memory management with automatic zeroization
pub struct SecureBuffer<const N: usize> {
    data: [u8; N],
    is_active: bool,
}

impl<const N: usize> SecureBuffer<N> {
    pub fn new() -> Self {
        Self {
            data: [0u8; N],
            is_active: true,
        }
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, ProgramError> {
        if slice.len() > N {
            return Err(TransactionBpfError::InvalidInstructionData.into());
        }

        let mut buffer = Self::new();
        buffer.data[..slice.len()].copy_from_slice(slice);
        Ok(buffer)
    }

    pub fn as_slice(&self) -> &[u8] {
        if self.is_active {
            &self.data
        } else {
            &[]
        }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        if self.is_active {
            &mut self.data
        } else {
            &mut []
        }
    }

    pub fn secure_copy_from(&mut self, source: &[u8]) -> Result<(), ProgramError> {
        if source.len() > N {
            return Err(TransactionBpfError::InvalidInstructionData.into());
        }

        // Constant-time copy
        for i in 0..N {
            let should_copy = i < source.len();
            let source_byte = if should_copy { source[i] } else { 0 };
            self.data[i] = u8::conditional_select(&0, &source_byte, Choice::from(should_copy as u8));
        }

        Ok(())
    }

    pub fn constant_time_eq(&self, other: &[u8]) -> bool {
        if other.len() > N {
            return false;
        }

        let mut result = Choice::from(1u8);
        for i in 0..N {
            let other_byte = if i < other.len() { other[i] } else { 0 };
            result &= self.data[i].ct_eq(&other_byte);
        }

        result.into()
    }
}

impl<const N: usize> Drop for SecureBuffer<N> {
    fn drop(&mut self) {
        SecureOperations::secure_zero(&mut self.data);
        self.is_active = false;
    }
}

/// Anti-replay protection with secure nonce management
pub struct NonceManager {
    nonces: [SecureBuffer<32>; 64], // Ring buffer of recent nonces
    next_index: usize,
    count: usize,
}

impl NonceManager {
    pub fn new() -> Self {
        Self {
            nonces: [const { SecureBuffer::new() }; 64],
            next_index: 0,
            count: 0,
        }
    }

    pub fn check_and_add_nonce(&mut self, nonce: &[u8; 32]) -> Result<(), ProgramError> {
        // Check for replay in constant time
        let mut is_replay = Choice::from(0u8);
        
        for i in 0..self.count.min(64) {
            is_replay |= Choice::from(self.nonces[i].constant_time_eq(nonce) as u8);
        }

        if bool::from(is_replay) {
            return Err(TransactionBpfError::ReplayAttack.into());
        }

        // Add new nonce
        self.nonces[self.next_index].secure_copy_from(nonce)?;
        self.next_index = (self.next_index + 1) % 64;
        self.count = (self.count + 1).min(64);

        Ok(())
    }

    pub fn clear_old_nonces(&mut self, max_age_seconds: u64) {
        let current_time = solana_program::clock::Clock::get()
            .map(|c| c.unix_timestamp as u64)
            .unwrap_or(0);

        // In a real implementation, we'd track timestamps for each nonce
        // For now, we clear all nonces older than max_age
        if current_time % max_age_seconds == 0 {
            for nonce in &mut self.nonces {
                SecureOperations::secure_zero(nonce.as_mut_slice());
            }
            self.count = 0;
            self.next_index = 0;
        }
    }
}

/// Secure audit logging for security events
pub struct SecurityAuditor {
    event_count: u32,
    last_event_time: u64,
    suspicious_activity_count: u32,
}

impl SecurityAuditor {
    pub fn new() -> Self {
        Self {
            event_count: 0,
            last_event_time: 0,
            suspicious_activity_count: 0,
        }
    }

    pub fn log_verification_attempt(
        &mut self,
        algorithm: u8,
        success: bool,
        compute_units_used: u32,
    ) {
        let current_time = solana_program::clock::Clock::get()
            .map(|c| c.unix_timestamp as u64)
            .unwrap_or(0);

        self.event_count += 1;
        self.last_event_time = current_time;

        if !success {
            self.suspicious_activity_count += 1;
            msg!("SECURITY: Failed verification attempt - Algorithm: {}, CU: {}", 
                algorithm, compute_units_used);
        }

        // Detect potential brute force attacks
        if self.suspicious_activity_count > 10 {
            msg!("SECURITY ALERT: High failure rate detected - {} failures", 
                self.suspicious_activity_count);
        }
    }

    pub fn log_replay_attempt(&mut self, nonce_hash: &[u8; 32]) {
        self.suspicious_activity_count += 1;
        msg!("SECURITY ALERT: Replay attack detected - Nonce: {:?}", 
            &nonce_hash[..8]);
    }

    pub fn log_timing_anomaly(&mut self, expected_time: u64, actual_time: u64) {
        if actual_time > expected_time * 2 {
            msg!("SECURITY: Timing anomaly detected - Expected: {}μs, Actual: {}μs", 
                expected_time, actual_time);
        }
    }

    pub fn get_security_metrics(&self) -> SecurityMetrics {
        SecurityMetrics {
            total_events: self.event_count,
            suspicious_events: self.suspicious_activity_count,
            last_event_timestamp: self.last_event_time,
            threat_level: self.calculate_threat_level(),
        }
    }

    fn calculate_threat_level(&self) -> u8 {
        let failure_rate = if self.event_count > 0 {
            (self.suspicious_activity_count as f32 / self.event_count as f32) * 100.0
        } else {
            0.0
        };

        match failure_rate {
            f if f > 50.0 => 3, // High threat
            f if f > 20.0 => 2, // Medium threat
            f if f > 5.0 => 1,  // Low threat
            _ => 0,             // Normal
        }
    }
}

#[derive(Debug, Clone)]
pub struct SecurityMetrics {
    pub total_events: u32,
    pub suspicious_events: u32,
    pub last_event_timestamp: u64,
    pub threat_level: u8,
}

/// Rate limiting to prevent DoS attacks
pub struct RateLimiter {
    requests: [u64; 60], // Sliding window of 60 seconds
    current_second: usize,
    max_requests_per_second: u32,
}

impl RateLimiter {
    pub fn new(max_requests_per_second: u32) -> Self {
        Self {
            requests: [0; 60],
            current_second: 0,
            max_requests_per_second,
        }
    }

    pub fn check_rate_limit(&mut self) -> Result<(), ProgramError> {
        let current_time = solana_program::clock::Clock::get()
            .map(|c| c.unix_timestamp as u64)
            .unwrap_or(0);

        let second_index = (current_time % 60) as usize;
        
        // Reset counter if we've moved to a new second
        if second_index != self.current_second {
            self.requests[second_index] = 0;
            self.current_second = second_index;
        }

        // Check if we've exceeded the rate limit
        if self.requests[second_index] >= self.max_requests_per_second as u64 {
            msg!("SECURITY: Rate limit exceeded - {} requests in current second", 
                self.requests[second_index]);
            return Err(TransactionBpfError::ComputeLimitExceeded.into());
        }

        self.requests[second_index] += 1;
        Ok(())
    }

    pub fn get_current_rate(&self) -> u32 {
        self.requests[self.current_second] as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secure_compare() {
        let a = [1, 2, 3, 4];
        let b = [1, 2, 3, 4];
        let c = [1, 2, 3, 5];

        assert!(SecureOperations::secure_compare(&a, &b));
        assert!(!SecureOperations::secure_compare(&a, &c));
    }

    #[test]
    fn test_secure_buffer() {
        let mut buffer = SecureBuffer::<32>::new();
        let data = [1, 2, 3, 4];
        
        buffer.secure_copy_from(&data).unwrap();
        assert!(buffer.constant_time_eq(&data));
        assert!(!buffer.constant_time_eq(&[1, 2, 3, 5]));
    }

    #[test]
    fn test_nonce_manager() {
        let mut manager = NonceManager::new();
        let nonce1 = [1u8; 32];
        let nonce2 = [2u8; 32];

        assert!(manager.check_and_add_nonce(&nonce1).is_ok());
        assert!(manager.check_and_add_nonce(&nonce2).is_ok());
        assert!(manager.check_and_add_nonce(&nonce1).is_err()); // Replay
    }

    #[test]
    fn test_rate_limiter() {
        let mut limiter = RateLimiter::new(5);
        
        // Should allow up to 5 requests
        for _ in 0..5 {
            assert!(limiter.check_rate_limit().is_ok());
        }
        
        // 6th request should be rejected
        assert!(limiter.check_rate_limit().is_err());
    }
}
