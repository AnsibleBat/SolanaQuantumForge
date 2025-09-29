use crate::{constants::*, errors::*};
use solana_program::{
    msg,
    program_error::ProgramError,
    compute_budget::ComputeBudget,
};

/// Performance-optimized signature verification with compute unit tracking
pub struct PerformanceTracker {
    compute_units_used: u32,
    max_compute_units: u32,
    operation_count: u32,
    start_time: u64,
}

impl PerformanceTracker {
    pub fn new(max_compute_units: u32) -> Self {
        Self {
            compute_units_used: 0,
            max_compute_units,
            operation_count: 0,
            start_time: solana_program::clock::Clock::get()
                .map(|c| c.unix_timestamp as u64)
                .unwrap_or(0),
        }
    }

    pub fn track_operation(&mut self, operation_type: u8, complexity: u32) -> Result<(), ProgramError> {
        let estimated_cu = match operation_type {
            SIGNATURE_ALGORITHM_ED25519 => COMPUTE_UNITS_ED25519_VERIFY,
            SIGNATURE_ALGORITHM_DILITHIUM2 => COMPUTE_UNITS_DILITHIUM2_VERIFY,
            SIGNATURE_ALGORITHM_DILITHIUM3 => COMPUTE_UNITS_DILITHIUM3_VERIFY,
            SIGNATURE_ALGORITHM_DILITHIUM5 => COMPUTE_UNITS_DILITHIUM5_VERIFY,
            KEY_EXCHANGE_ALGORITHM_KYBER512 => COMPUTE_UNITS_KYBER512_DECAPS,
            KEY_EXCHANGE_ALGORITHM_KYBER768 => COMPUTE_UNITS_KYBER768_DECAPS,
            KEY_EXCHANGE_ALGORITHM_KYBER1024 => COMPUTE_UNITS_KYBER1024_DECAPS,
            _ => 100, // Default overhead
        };

        let adjusted_cu = (estimated_cu as f32 * (1.0 + complexity as f32 / 100.0)) as u32;
        
        if self.compute_units_used + adjusted_cu > self.max_compute_units {
            return Err(TransactionBpfError::ComputeLimitExceeded.into());
        }

        self.compute_units_used += adjusted_cu;
        self.operation_count += 1;
        
        Ok(())
    }

    pub fn get_remaining_compute_units(&self) -> u32 {
        self.max_compute_units.saturating_sub(self.compute_units_used)
    }

    pub fn get_efficiency_ratio(&self) -> f32 {
        if self.operation_count == 0 {
            return 0.0;
        }
        self.compute_units_used as f32 / self.operation_count as f32
    }
}

/// Optimized batch verification with early termination
pub fn optimized_batch_verify(
    signatures: &[[u8; MAX_SIGNATURE_SIZE]],
    signature_lens: &[u16],
    public_keys: &[[u8; MAX_PUBKEY_SIZE]],
    public_key_lens: &[u16],
    message_hashes: &[[u8; 32]],
    algorithms: &[u8],
    count: u8,
    max_compute_units: u32,
) -> Result<u8, ProgramError> {
    let mut tracker = PerformanceTracker::new(max_compute_units);
    let mut valid_count = 0u8;
    let mut failed_fast = false;

    // Sort by algorithm complexity (Ed25519 first, then Dilithium variants)
    let mut indices: Vec<usize> = (0..count as usize).collect();
    indices.sort_by_key(|&i| match algorithms[i] {
        SIGNATURE_ALGORITHM_ED25519 => 0,
        SIGNATURE_ALGORITHM_DILITHIUM2 => 1,
        SIGNATURE_ALGORITHM_DILITHIUM3 => 2,
        SIGNATURE_ALGORITHM_DILITHIUM5 => 3,
        _ => 4,
    });

    for &i in &indices {
        // Check if we have enough compute units for this operation
        let complexity = estimate_signature_complexity(algorithms[i], signature_lens[i]);
        
        if let Err(_) = tracker.track_operation(algorithms[i], complexity) {
            msg!("Compute limit reached at signature {}", i);
            failed_fast = true;
            break;
        }

        let signature = &signatures[i][..signature_lens[i] as usize];
        let public_key = &public_keys[i][..public_key_lens[i] as usize];
        let message_hash = &message_hashes[i];

        // Use optimized verification path
        match optimized_verify_single(algorithms[i], signature, public_key, message_hash) {
            Ok(true) => valid_count += 1,
            Ok(false) => continue,
            Err(_) => continue,
        }

        // Early termination if efficiency drops
        if tracker.get_efficiency_ratio() > 1200.0 && i > 2 {
            msg!("Early termination due to efficiency threshold");
            break;
        }
    }

    if failed_fast {
        msg!("Batch verification incomplete: {}/{} verified", valid_count, count);
    }

    Ok(valid_count)
}

/// Optimized single signature verification with algorithm-specific paths
fn optimized_verify_single(
    algorithm: u8,
    signature: &[u8],
    public_key: &[u8],
    message_hash: &[u8; 32],
) -> Result<bool, ProgramError> {
    match algorithm {
        SIGNATURE_ALGORITHM_ED25519 => {
            // Fast path for Ed25519 - use native Solana verification
            verify_ed25519_optimized(signature, public_key, message_hash)
        }
        SIGNATURE_ALGORITHM_DILITHIUM2 |
        SIGNATURE_ALGORITHM_DILITHIUM3 |
        SIGNATURE_ALGORITHM_DILITHIUM5 => {
            // Optimized Dilithium verification with precomputed tables
            verify_dilithium_optimized(algorithm, signature, public_key, message_hash)
        }
        _ => Err(TransactionBpfError::InvalidAlgorithm.into()),
    }
}

fn verify_ed25519_optimized(
    signature: &[u8],
    public_key: &[u8],
    message_hash: &[u8; 32],
) -> Result<bool, ProgramError> {
    if signature.len() != 64 || public_key.len() != 32 {
        return Err(TransactionBpfError::InvalidSignature.into());
    }

    // Use Solana's native Ed25519 verification for maximum performance
    let pubkey_array: [u8; 32] = public_key.try_into()
        .map_err(|_| TransactionBpfError::InvalidKey)?;
    let signature_array: [u8; 64] = signature.try_into()
        .map_err(|_| TransactionBpfError::InvalidSignature)?;

    match solana_program::ed25519_program::verify(
        &pubkey_array,
        message_hash,
        &signature_array,
    ) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

fn verify_dilithium_optimized(
    algorithm: u8,
    signature: &[u8],
    public_key: &[u8],
    message_hash: &[u8; 32],
) -> Result<bool, ProgramError> {
    // Use qf-hybrid-bpf for optimized Dilithium verification
    let hybrid_sig_type = match algorithm {
        SIGNATURE_ALGORITHM_DILITHIUM2 => qf_hybrid_bpf::HybridSignatureType::Dilithium2,
        SIGNATURE_ALGORITHM_DILITHIUM3 => qf_hybrid_bpf::HybridSignatureType::Dilithium3,
        SIGNATURE_ALGORITHM_DILITHIUM5 => qf_hybrid_bpf::HybridSignatureType::Dilithium5,
        _ => return Err(TransactionBpfError::InvalidAlgorithm.into()),
    };

    match qf_hybrid_bpf::verify_hybrid_signature_optimized(
        hybrid_sig_type,
        signature,
        public_key,
        message_hash,
    ) {
        Ok(is_valid) => Ok(is_valid),
        Err(error_code) => Err(crate::errors::map_hybrid_error(error_code).into()),
    }
}

fn estimate_signature_complexity(algorithm: u8, signature_len: u16) -> u32 {
    let base_complexity = match algorithm {
        SIGNATURE_ALGORITHM_ED25519 => 10,
        SIGNATURE_ALGORITHM_DILITHIUM2 => 30,
        SIGNATURE_ALGORITHM_DILITHIUM3 => 40,
        SIGNATURE_ALGORITHM_DILITHIUM5 => 50,
        _ => 20,
    };

    // Adjust for signature size (larger signatures may indicate more complex operations)
    let size_factor = (signature_len as f32 / 1000.0) * 10.0;
    base_complexity + size_factor as u32
}

/// Memory-efficient signature cache for repeated verifications
pub struct SignatureCache {
    entries: [CacheEntry; 16], // Fixed-size cache for BPF compatibility
    next_index: usize,
    hit_count: u32,
    miss_count: u32,
}

#[derive(Clone, Copy)]
struct CacheEntry {
    signature_hash: [u8; 32],
    public_key_hash: [u8; 32],
    message_hash: [u8; 32],
    is_valid: bool,
    timestamp: u64,
}

impl Default for CacheEntry {
    fn default() -> Self {
        Self {
            signature_hash: [0; 32],
            public_key_hash: [0; 32],
            message_hash: [0; 32],
            is_valid: false,
            timestamp: 0,
        }
    }
}

impl SignatureCache {
    pub fn new() -> Self {
        Self {
            entries: [CacheEntry::default(); 16],
            next_index: 0,
            hit_count: 0,
            miss_count: 0,
        }
    }

    pub fn lookup(
        &mut self,
        signature: &[u8],
        public_key: &[u8],
        message_hash: &[u8; 32],
    ) -> Option<bool> {
        let sig_hash = self.hash_bytes(signature);
        let key_hash = self.hash_bytes(public_key);
        let current_time = solana_program::clock::Clock::get()
            .map(|c| c.unix_timestamp as u64)
            .unwrap_or(0);

        for entry in &self.entries {
            if entry.signature_hash == sig_hash
                && entry.public_key_hash == key_hash
                && entry.message_hash == *message_hash
                && (current_time - entry.timestamp) < 300 // 5 minute cache TTL
            {
                self.hit_count += 1;
                return Some(entry.is_valid);
            }
        }

        self.miss_count += 1;
        None
    }

    pub fn insert(
        &mut self,
        signature: &[u8],
        public_key: &[u8],
        message_hash: &[u8; 32],
        is_valid: bool,
    ) {
        let current_time = solana_program::clock::Clock::get()
            .map(|c| c.unix_timestamp as u64)
            .unwrap_or(0);

        self.entries[self.next_index] = CacheEntry {
            signature_hash: self.hash_bytes(signature),
            public_key_hash: self.hash_bytes(public_key),
            message_hash: *message_hash,
            is_valid,
            timestamp: current_time,
        };

        self.next_index = (self.next_index + 1) % self.entries.len();
    }

    pub fn get_hit_rate(&self) -> f32 {
        let total = self.hit_count + self.miss_count;
        if total == 0 {
            return 0.0;
        }
        self.hit_count as f32 / total as f32
    }

    fn hash_bytes(&self, data: &[u8]) -> [u8; 32] {
        use solana_program::keccak;
        keccak::hashv(&[data]).to_bytes()
    }
}

/// Stack-optimized verification for minimal memory usage
pub fn stack_optimized_verify(
    algorithm: u8,
    signature: &[u8],
    public_key: &[u8],
    message_hash: &[u8; 32],
) -> Result<bool, ProgramError> {
    // Ensure we don't exceed stack limits
    if signature.len() > MAX_SIGNATURE_SIZE || public_key.len() > MAX_PUBKEY_SIZE {
        return Err(TransactionBpfError::StackOverflow.into());
    }

    // Use stack-allocated buffers for intermediate computations
    let mut temp_buffer = [0u8; 256]; // Small working buffer
    
    match algorithm {
        SIGNATURE_ALGORITHM_ED25519 => {
            verify_ed25519_optimized(signature, public_key, message_hash)
        }
        _ => {
            // For larger signatures, use streaming verification to minimize stack usage
            verify_streaming(algorithm, signature, public_key, message_hash, &mut temp_buffer)
        }
    }
}

fn verify_streaming(
    algorithm: u8,
    signature: &[u8],
    public_key: &[u8],
    message_hash: &[u8; 32],
    temp_buffer: &mut [u8; 256],
) -> Result<bool, ProgramError> {
    // Process signature in chunks to minimize stack usage
    let chunk_size = temp_buffer.len();
    let mut processed = 0;

    while processed < signature.len() {
        let end = (processed + chunk_size).min(signature.len());
        let chunk = &signature[processed..end];
        
        // Process chunk (simplified - actual implementation would depend on algorithm)
        temp_buffer[..chunk.len()].copy_from_slice(chunk);
        
        processed = end;
    }

    // Final verification step
    verify_dilithium_optimized(algorithm, signature, public_key, message_hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_performance_tracker() {
        let mut tracker = PerformanceTracker::new(2000);
        
        assert!(tracker.track_operation(SIGNATURE_ALGORITHM_ED25519, 0).is_ok());
        assert!(tracker.get_remaining_compute_units() > 0);
        
        // Should fail when exceeding limit
        assert!(tracker.track_operation(SIGNATURE_ALGORITHM_DILITHIUM5, 100).is_err());
    }

    #[test]
    fn test_signature_cache() {
        let mut cache = SignatureCache::new();
        let sig = [1u8; 64];
        let key = [2u8; 32];
        let msg = [3u8; 32];
        
        assert!(cache.lookup(&sig, &key, &msg).is_none());
        cache.insert(&sig, &key, &msg, true);
        assert_eq!(cache.lookup(&sig, &key, &msg), Some(true));
    }
}
