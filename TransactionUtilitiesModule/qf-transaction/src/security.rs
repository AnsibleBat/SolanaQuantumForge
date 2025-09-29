use crate::{errors::*, types::*};
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, ZeroizeOnDrop};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

/// Secure memory container that automatically zeroizes on drop
#[derive(ZeroizeOnDrop)]
pub struct SecureMemory<T: Zeroize> {
    data: T,
    created_at: Instant,
    access_count: u32,
}

impl<T: Zeroize> SecureMemory<T> {
    pub fn new(data: T) -> Self {
        Self {
            data,
            created_at: Instant::now(),
            access_count: 0,
        }
    }

    pub fn access(&mut self) -> &T {
        self.access_count += 1;
        &self.data
    }

    pub fn access_mut(&mut self) -> &mut T {
        self.access_count += 1;
        &mut self.data
    }

    pub fn age(&self) -> Duration {
        self.created_at.elapsed()
    }

    pub fn access_count(&self) -> u32 {
        self.access_count
    }

    pub fn into_inner(mut self) -> T {
        // Move data out before drop to prevent zeroization
        let mut temp = unsafe { std::mem::zeroed() };
        std::mem::swap(&mut self.data, &mut temp);
        std::mem::forget(self); // Prevent drop
        temp
    }
}

/// Constant-time operations for security-critical comparisons
pub struct ConstantTimeOps;

impl ConstantTimeOps {
    /// Constant-time equality check for byte slices
    pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        a.ct_eq(b).into()
    }

    /// Constant-time conditional selection
    pub fn ct_select(condition: bool, if_true: &[u8], if_false: &[u8]) -> Vec<u8> {
        assert_eq!(if_true.len(), if_false.len());
        
        let choice = Choice::from(condition as u8);
        let mut result = vec![0u8; if_true.len()];
        
        for i in 0..result.len() {
            result[i] = u8::conditional_select(&if_false[i], &if_true[i], choice);
        }
        
        result
    }

    /// Constant-time signature verification with timing attack protection
    pub fn ct_verify_signature(
        signature: &QuantumSignature,
        message_hash: &[u8; 32],
        expected_result: bool,
    ) -> Result<bool, TransactionError> {
        let start_time = Instant::now();
        
        // Perform actual verification
        let actual_result = crate::verify::verify_quantum_signature_sync(signature, message_hash)?;
        
        // Add constant delay to prevent timing analysis
        let min_duration = Duration::from_micros(1000); // Minimum 1ms
        let elapsed = start_time.elapsed();
        if elapsed < min_duration {
            std::thread::sleep(min_duration - elapsed);
        }
        
        // Use constant-time comparison for result
        let result_choice = Choice::from(actual_result as u8);
        let expected_choice = Choice::from(expected_result as u8);
        let matches = result_choice.ct_eq(&expected_choice);
        
        Ok(bool::from(matches) && actual_result)
    }

    /// Secure random delay to prevent timing analysis
    pub fn random_delay(base_micros: u64, variance_micros: u64) {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let delay_micros = base_micros + rng.gen_range(0..variance_micros);
        std::thread::sleep(Duration::from_micros(delay_micros));
    }
}

/// Anti-replay attack protection with secure nonce tracking
pub struct ReplayProtection {
    seen_nonces: Arc<RwLock<HashMap<[u8; 32], NonceEntry>>>,
    max_nonces: usize,
    nonce_ttl: Duration,
    cleanup_interval: Duration,
    last_cleanup: Arc<RwLock<Instant>>,
}

#[derive(Debug, Clone)]
struct NonceEntry {
    timestamp: Instant,
    transaction_hash: [u8; 32],
    source_ip: Option<std::net::IpAddr>,
}

impl ReplayProtection {
    pub fn new(max_nonces: usize, nonce_ttl: Duration) -> Self {
        Self {
            seen_nonces: Arc::new(RwLock::new(HashMap::new())),
            max_nonces,
            nonce_ttl,
            cleanup_interval: Duration::from_secs(60),
            last_cleanup: Arc::new(RwLock::new(Instant::now())),
        }
    }

    pub fn check_nonce(
        &self,
        nonce: &[u8; 32],
        transaction_hash: &[u8; 32],
        source_ip: Option<std::net::IpAddr>,
    ) -> Result<(), TransactionError> {
        self.cleanup_if_needed();

        let mut nonces = self.seen_nonces.write().unwrap();
        
        // Check for replay
        if let Some(existing) = nonces.get(nonce) {
            // Log security event
            log::warn!(
                "Replay attack detected: nonce={:?}, original_tx={:?}, new_tx={:?}",
                &nonce[..8],
                &existing.transaction_hash[..8],
                &transaction_hash[..8]
            );
            
            return Err(TransactionError::security_violation(
                "Nonce replay detected".to_string()
            ));
        }

        // Check capacity
        if nonces.len() >= self.max_nonces {
            // Remove oldest entries
            let cutoff = Instant::now() - self.nonce_ttl;
            nonces.retain(|_, entry| entry.timestamp > cutoff);
            
            // If still at capacity, remove oldest
            if nonces.len() >= self.max_nonces {
                if let Some(oldest_nonce) = nonces
                    .iter()
                    .min_by_key(|(_, entry)| entry.timestamp)
                    .map(|(nonce, _)| *nonce)
                {
                    nonces.remove(&oldest_nonce);
                }
            }
        }

        // Add new nonce
        nonces.insert(*nonce, NonceEntry {
            timestamp: Instant::now(),
            transaction_hash: *transaction_hash,
            source_ip,
        });

        Ok(())
    }

    fn cleanup_if_needed(&self) {
        let mut last_cleanup = self.last_cleanup.write().unwrap();
        if last_cleanup.elapsed() >= self.cleanup_interval {
            let cutoff = Instant::now() - self.nonce_ttl;
            let mut nonces = self.seen_nonces.write().unwrap();
            let initial_count = nonces.len();
            
            nonces.retain(|_, entry| entry.timestamp > cutoff);
            
            let removed_count = initial_count - nonces.len();
            if removed_count > 0 {
                log::debug!("Cleaned up {} expired nonces", removed_count);
            }
            
            *last_cleanup = Instant::now();
        }
    }

    pub fn get_stats(&self) -> ReplayProtectionStats {
        let nonces = self.seen_nonces.read().unwrap();
        ReplayProtectionStats {
            active_nonces: nonces.len(),
            max_capacity: self.max_nonces,
            utilization: nonces.len() as f64 / self.max_nonces as f64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReplayProtectionStats {
    pub active_nonces: usize,
    pub max_capacity: usize,
    pub utilization: f64,
}

/// Rate limiting with adaptive thresholds
pub struct AdaptiveRateLimiter {
    windows: Arc<RwLock<HashMap<String, RateLimitWindow>>>,
    base_limit: u32,
    window_duration: Duration,
    adaptive_factor: f64,
    threat_multiplier: f64,
}

#[derive(Debug, Clone)]
struct RateLimitWindow {
    requests: Vec<Instant>,
    violations: u32,
    last_violation: Option<Instant>,
    current_limit: u32,
}

impl AdaptiveRateLimiter {
    pub fn new(base_limit: u32, window_duration: Duration) -> Self {
        Self {
            windows: Arc::new(RwLock::new(HashMap::new())),
            base_limit,
            window_duration,
            adaptive_factor: 0.8, // Reduce limit by 20% on violations
            threat_multiplier: 0.5, // Halve limit for high-threat clients
        }
    }

    pub fn check_rate_limit(
        &self,
        client_id: &str,
        threat_level: u8,
    ) -> Result<(), TransactionError> {
        let now = Instant::now();
        let mut windows = self.windows.write().unwrap();
        
        let window = windows.entry(client_id.to_string()).or_insert_with(|| {
            RateLimitWindow {
                requests: Vec::new(),
                violations: 0,
                last_violation: None,
                current_limit: self.base_limit,
            }
        });

        // Clean old requests
        window.requests.retain(|&timestamp| now.duration_since(timestamp) <= self.window_duration);

        // Calculate current limit based on threat level and history
        let mut effective_limit = window.current_limit;
        if threat_level >= 3 {
            effective_limit = (effective_limit as f64 * self.threat_multiplier) as u32;
        }

        // Check if limit exceeded
        if window.requests.len() >= effective_limit as usize {
            window.violations += 1;
            window.last_violation = Some(now);
            
            // Adapt limit downward on violations
            window.current_limit = (window.current_limit as f64 * self.adaptive_factor) as u32;
            window.current_limit = window.current_limit.max(1); // Minimum 1 request
            
            log::warn!(
                "Rate limit exceeded for client {}: {}/{} requests, threat_level={}",
                client_id, window.requests.len(), effective_limit, threat_level
            );
            
            return Err(TransactionError::rate_limit_exceeded(
                format!("Rate limit exceeded: {}/{}", window.requests.len(), effective_limit)
            ));
        }

        // Record request
        window.requests.push(now);

        // Gradually restore limit if no recent violations
        if let Some(last_violation) = window.last_violation {
            if now.duration_since(last_violation) > self.window_duration * 2 {
                window.current_limit = (window.current_limit + 1).min(self.base_limit);
            }
        }

        Ok(())
    }

    pub fn get_client_stats(&self, client_id: &str) -> Option<RateLimitStats> {
        let windows = self.windows.read().unwrap();
        windows.get(client_id).map(|window| RateLimitStats {
            current_requests: window.requests.len(),
            current_limit: window.current_limit,
            total_violations: window.violations,
            last_violation: window.last_violation,
        })
    }
}

#[derive(Debug, Clone)]
pub struct RateLimitStats {
    pub current_requests: usize,
    pub current_limit: u32,
    pub total_violations: u32,
    pub last_violation: Option<Instant>,
}

/// Security audit logger with structured logging
pub struct SecurityAuditLogger {
    events: Arc<RwLock<Vec<SecurityEvent>>>,
    max_events: usize,
    high_severity_count: Arc<RwLock<u32>>,
}

#[derive(Debug, Clone)]
pub struct SecurityEvent {
    pub timestamp: SystemTime,
    pub event_type: SecurityEventType,
    pub severity: SecuritySeverity,
    pub client_id: Option<String>,
    pub transaction_hash: Option<[u8; 32]>,
    pub details: String,
    pub metadata: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SecurityEventType {
    ReplayAttack,
    RateLimitViolation,
    InvalidSignature,
    TimingAnomaly,
    SuspiciousPattern,
    AuthenticationFailure,
    UnauthorizedAccess,
}

#[derive(Debug, Clone, PartialEq, PartialOrd)]
pub enum SecuritySeverity {
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl SecurityAuditLogger {
    pub fn new(max_events: usize) -> Self {
        Self {
            events: Arc::new(RwLock::new(Vec::new())),
            max_events,
            high_severity_count: Arc::new(RwLock::new(0)),
        }
    }

    pub fn log_event(&self, event: SecurityEvent) {
        let mut events = self.events.write().unwrap();
        
        // Count high severity events
        if event.severity >= SecuritySeverity::High {
            *self.high_severity_count.write().unwrap() += 1;
        }

        // Log to system logger
        match event.severity {
            SecuritySeverity::Critical => log::error!("SECURITY CRITICAL: {:?} - {}", event.event_type, event.details),
            SecuritySeverity::High => log::warn!("SECURITY HIGH: {:?} - {}", event.event_type, event.details),
            SecuritySeverity::Medium => log::warn!("SECURITY MEDIUM: {:?} - {}", event.event_type, event.details),
            SecuritySeverity::Low => log::info!("SECURITY LOW: {:?} - {}", event.event_type, event.details),
        }

        events.push(event);

        // Maintain size limit
        if events.len() > self.max_events {
            events.remove(0);
        }
    }

    pub fn log_replay_attack(&self, nonce: &[u8; 32], client_id: Option<String>) {
        let event = SecurityEvent {
            timestamp: SystemTime::now(),
            event_type: SecurityEventType::ReplayAttack,
            severity: SecuritySeverity::High,
            client_id,
            transaction_hash: None,
            details: format!("Replay attack detected with nonce: {:?}", &nonce[..8]),
            metadata: HashMap::new(),
        };
        self.log_event(event);
    }

    pub fn log_rate_limit_violation(&self, client_id: &str, current: usize, limit: u32) {
        let mut metadata = HashMap::new();
        metadata.insert("current_requests".to_string(), current.to_string());
        metadata.insert("limit".to_string(), limit.to_string());

        let event = SecurityEvent {
            timestamp: SystemTime::now(),
            event_type: SecurityEventType::RateLimitViolation,
            severity: SecuritySeverity::Medium,
            client_id: Some(client_id.to_string()),
            transaction_hash: None,
            details: format!("Rate limit exceeded: {}/{}", current, limit),
            metadata,
        };
        self.log_event(event);
    }

    pub fn log_timing_anomaly(&self, expected_ms: u64, actual_ms: u64, operation: &str) {
        let mut metadata = HashMap::new();
        metadata.insert("expected_ms".to_string(), expected_ms.to_string());
        metadata.insert("actual_ms".to_string(), actual_ms.to_string());
        metadata.insert("operation".to_string(), operation.to_string());

        let severity = if actual_ms > expected_ms * 3 {
            SecuritySeverity::High
        } else if actual_ms > expected_ms * 2 {
            SecuritySeverity::Medium
        } else {
            SecuritySeverity::Low
        };

        let event = SecurityEvent {
            timestamp: SystemTime::now(),
            event_type: SecurityEventType::TimingAnomaly,
            severity,
            client_id: None,
            transaction_hash: None,
            details: format!("Timing anomaly in {}: expected {}ms, got {}ms", operation, expected_ms, actual_ms),
            metadata,
        };
        self.log_event(event);
    }

    pub fn get_recent_events(&self, count: usize) -> Vec<SecurityEvent> {
        let events = self.events.read().unwrap();
        events.iter().rev().take(count).cloned().collect()
    }

    pub fn get_high_severity_count(&self) -> u32 {
        *self.high_severity_count.read().unwrap()
    }

    pub fn get_events_by_type(&self, event_type: SecurityEventType) -> Vec<SecurityEvent> {
        let events = self.events.read().unwrap();
        events.iter()
            .filter(|event| event.event_type == event_type)
            .cloned()
            .collect()
    }
}

/// Comprehensive security manager that coordinates all security components
pub struct SecurityManager {
    replay_protection: ReplayProtection,
    rate_limiter: AdaptiveRateLimiter,
    audit_logger: SecurityAuditLogger,
    threat_detector: ThreatDetector,
}

impl SecurityManager {
    pub fn new() -> Self {
        Self {
            replay_protection: ReplayProtection::new(10000, Duration::from_secs(3600)),
            rate_limiter: AdaptiveRateLimiter::new(100, Duration::from_secs(60)),
            audit_logger: SecurityAuditLogger::new(1000),
            threat_detector: ThreatDetector::new(),
        }
    }

    pub fn validate_transaction_security(
        &self,
        transaction: &QuantumTransaction,
        client_id: &str,
        source_ip: Option<std::net::IpAddr>,
    ) -> Result<(), TransactionError> {
        // Check rate limiting
        let threat_level = self.threat_detector.assess_threat(client_id, source_ip);
        self.rate_limiter.check_rate_limit(client_id, threat_level)?;

        // Check for replay attacks
        if let Some(nonce) = &transaction.metadata.nonce {
            let tx_hash = crate::utils::calculate_transaction_hash(transaction)?;
            self.replay_protection.check_nonce(nonce, &tx_hash, source_ip)?;
        }

        // Validate transaction age
        let current_time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        if current_time > transaction.metadata.created_at + 3600 {
            return Err(TransactionError::security_violation(
                "Transaction too old".to_string()
            ));
        }

        Ok(())
    }

    pub fn get_security_metrics(&self) -> SecurityMetrics {
        SecurityMetrics {
            replay_protection: self.replay_protection.get_stats(),
            high_severity_events: self.audit_logger.get_high_severity_count(),
            threat_level_distribution: self.threat_detector.get_threat_distribution(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SecurityMetrics {
    pub replay_protection: ReplayProtectionStats,
    pub high_severity_events: u32,
    pub threat_level_distribution: HashMap<u8, u32>,
}

/// Simple threat detection based on behavioral patterns
pub struct ThreatDetector {
    client_behaviors: Arc<RwLock<HashMap<String, ClientBehavior>>>,
}

#[derive(Debug, Clone)]
struct ClientBehavior {
    request_count: u32,
    failure_count: u32,
    last_seen: Instant,
    suspicious_patterns: u32,
}

impl ThreatDetector {
    pub fn new() -> Self {
        Self {
            client_behaviors: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn assess_threat(&self, client_id: &str, _source_ip: Option<std::net::IpAddr>) -> u8 {
        let behaviors = self.client_behaviors.read().unwrap();
        
        if let Some(behavior) = behaviors.get(client_id) {
            let failure_rate = if behavior.request_count > 0 {
                behavior.failure_count as f64 / behavior.request_count as f64
            } else {
                0.0
            };

            match failure_rate {
                f if f > 0.5 => 3, // High threat
                f if f > 0.2 => 2, // Medium threat
                f if f > 0.1 => 1, // Low threat
                _ => 0,            // Normal
            }
        } else {
            0 // New client, assume normal
        }
    }

    pub fn record_request(&self, client_id: &str, success: bool) {
        let mut behaviors = self.client_behaviors.write().unwrap();
        let behavior = behaviors.entry(client_id.to_string()).or_insert_with(|| {
            ClientBehavior {
                request_count: 0,
                failure_count: 0,
                last_seen: Instant::now(),
                suspicious_patterns: 0,
            }
        });

        behavior.request_count += 1;
        if !success {
            behavior.failure_count += 1;
        }
        behavior.last_seen = Instant::now();
    }

    pub fn get_threat_distribution(&self) -> HashMap<u8, u32> {
        let behaviors = self.client_behaviors.read().unwrap();
        let mut distribution = HashMap::new();

        for (client_id, _) in behaviors.iter() {
            let threat_level = self.assess_threat(client_id, None);
            *distribution.entry(threat_level).or_insert(0) += 1;
        }

        distribution
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secure_memory() {
        let mut secure_data = SecureMemory::new(vec![1, 2, 3, 4]);
        assert_eq!(secure_data.access(), &vec![1, 2, 3, 4]);
        assert_eq!(secure_data.access_count(), 1);
        
        // Data should be zeroized on drop
    }

    #[test]
    fn test_constant_time_ops() {
        let a = [1, 2, 3, 4];
        let b = [1, 2, 3, 4];
        let c = [1, 2, 3, 5];

        assert!(ConstantTimeOps::ct_eq(&a, &b));
        assert!(!ConstantTimeOps::ct_eq(&a, &c));

        let selected = ConstantTimeOps::ct_select(true, &a, &c);
        assert_eq!(selected, a);

        let selected = ConstantTimeOps::ct_select(false, &a, &c);
        assert_eq!(selected, c);
    }

    #[test]
    fn test_replay_protection() {
        let protection = ReplayProtection::new(100, Duration::from_secs(60));
        let nonce1 = [1u8; 32];
        let nonce2 = [2u8; 32];
        let tx_hash = [3u8; 32];

        // First use should succeed
        assert!(protection.check_nonce(&nonce1, &tx_hash, None).is_ok());
        
        // Second use should fail (replay)
        assert!(protection.check_nonce(&nonce1, &tx_hash, None).is_err());
        
        // Different nonce should succeed
        assert!(protection.check_nonce(&nonce2, &tx_hash, None).is_ok());
    }

    #[test]
    fn test_rate_limiter() {
        let limiter = AdaptiveRateLimiter::new(5, Duration::from_secs(60));
        let client_id = "test_client";

        // Should allow up to limit
        for _ in 0..5 {
            assert!(limiter.check_rate_limit(client_id, 0).is_ok());
        }

        // Should reject after limit
        assert!(limiter.check_rate_limit(client_id, 0).is_err());
    }

    #[test]
    fn test_security_audit_logger() {
        let logger = SecurityAuditLogger::new(100);
        
        logger.log_replay_attack(&[1u8; 32], Some("test_client".to_string()));
        logger.log_rate_limit_violation("test_client", 10, 5);

        let events = logger.get_recent_events(10);
        assert_eq!(events.len(), 2);
        assert_eq!(logger.get_high_severity_count(), 1); // Replay attack is high severity
    }
}
