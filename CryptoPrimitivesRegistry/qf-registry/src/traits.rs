use crate::{AlgoId, SecurityLevel, RegistryError, RegistryResult};
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use std::fmt::Debug;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct KeyMaterial {
    
    pub bytes: Vec<u8>,
    
    pub algorithm: AlgoId,
}

impl KeyMaterial {
    
    pub fn new(bytes: Vec<u8>, algorithm: AlgoId) -> Self {
        Self { bytes, algorithm }
    }

    
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    
    pub fn validate(&self) -> RegistryResult<()> {
        if self.bytes.is_empty() {
            return Err(RegistryError::InvalidKeyFormat("Key cannot be empty".to_string()));
        }
        
        Ok(())
    }
}

pub type PublicKey = KeyMaterial;

pub type PrivateKey = KeyMaterial;

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct Signature {
    
    pub bytes: Vec<u8>,
    
    pub algorithm: AlgoId,
}

impl Signature {
    
    pub fn new(bytes: Vec<u8>, algorithm: AlgoId) -> Self {
        Self { bytes, algorithm }
    }

    
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    
    pub fn validate(&self) -> RegistryResult<()> {
        if self.bytes.is_empty() {
            return Err(RegistryError::InvalidSignatureFormat("Signature cannot be empty".to_string()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct Ciphertext {
    
    pub bytes: Vec<u8>,
    
    pub algorithm: AlgoId,
}

impl Ciphertext {
    
    pub fn new(bytes: Vec<u8>, algorithm: AlgoId) -> Self {
        Self { bytes, algorithm }
    }

    
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    
    pub fn validate(&self) -> RegistryResult<()> {
        if self.bytes.is_empty() {
            return Err(RegistryError::InvalidCiphertextFormat("Ciphertext cannot be empty".to_string()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret {
    
    pub bytes: Vec<u8>,
    
    pub algorithm: AlgoId,
}

impl SharedSecret {
    
    pub fn new(bytes: Vec<u8>, algorithm: AlgoId) -> Self {
        Self { bytes, algorithm }
    }

    
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

pub trait QuantumSafeSigner: Send + Sync + Debug {
    
    fn keypair(&self) -> RegistryResult<(PublicKey, PrivateKey)>;

    
    fn sign(&self, message: &[u8], private_key: &PrivateKey) -> RegistryResult<Signature>;

    
    fn verify(&self, message: &[u8], signature: &Signature, public_key: &PublicKey) -> RegistryResult<bool>;

    
    fn algorithm_id(&self) -> AlgoId;

    
    fn security_level(&self) -> SecurityLevel;

    
    fn public_key_size(&self) -> usize;

    
    fn private_key_size(&self) -> usize;

    
    fn signature_size(&self) -> usize;

    
    fn is_post_quantum(&self) -> bool {
        self.algorithm_id().is_post_quantum()
    }

    
    fn validate_public_key(&self, public_key: &PublicKey) -> RegistryResult<()> {
        if public_key.algorithm != self.algorithm_id() {
            return Err(RegistryError::InvalidKeyFormat(
                format!("Key algorithm {:?} does not match signer algorithm {:?}", 
                    public_key.algorithm, self.algorithm_id())
            ));
        }
        if public_key.len() != self.public_key_size() {
            return Err(RegistryError::InvalidKeyFormat(
                format!("Public key size {} does not match expected size {}", 
                    public_key.len(), self.public_key_size())
            ));
        }
        Ok(())
    }

    
    fn validate_private_key(&self, private_key: &PrivateKey) -> RegistryResult<()> {
        if private_key.algorithm != self.algorithm_id() {
            return Err(RegistryError::InvalidKeyFormat(
                format!("Key algorithm {:?} does not match signer algorithm {:?}", 
                    private_key.algorithm, self.algorithm_id())
            ));
        }
        if private_key.len() != self.private_key_size() {
            return Err(RegistryError::InvalidKeyFormat(
                format!("Private key size {} does not match expected size {}", 
                    private_key.len(), self.private_key_size())
            ));
        }
        Ok(())
    }

    
    fn validate_signature(&self, signature: &Signature) -> RegistryResult<()> {
        if signature.algorithm != self.algorithm_id() {
            return Err(RegistryError::InvalidSignatureFormat(
                format!("Signature algorithm {:?} does not match signer algorithm {:?}", 
                    signature.algorithm, self.algorithm_id())
            ));
        }
        if signature.len() != self.signature_size() {
            return Err(RegistryError::InvalidSignatureFormat(
                format!("Signature size {} does not match expected size {}", 
                    signature.len(), self.signature_size())
            ));
        }
        Ok(())
    }
}

pub trait QuantumSafeKEM: Send + Sync + Debug {
    
    fn keypair(&self) -> RegistryResult<(PublicKey, PrivateKey)>;

    
    fn encapsulate(&self, public_key: &PublicKey) -> RegistryResult<(Ciphertext, SharedSecret)>;

    
    fn decapsulate(&self, ciphertext: &Ciphertext, private_key: &PrivateKey) -> RegistryResult<SharedSecret>;

    
    fn algorithm_id(&self) -> AlgoId;

    
    fn security_level(&self) -> SecurityLevel;

    
    fn public_key_size(&self) -> usize;

    
    fn private_key_size(&self) -> usize;

    
    fn ciphertext_size(&self) -> usize;

    
    fn shared_secret_size(&self) -> usize;

    
    fn is_post_quantum(&self) -> bool {
        self.algorithm_id().is_post_quantum()
    }

    
    fn validate_public_key(&self, public_key: &PublicKey) -> RegistryResult<()> {
        if public_key.algorithm != self.algorithm_id() {
            return Err(RegistryError::InvalidKeyFormat(
                format!("Key algorithm {:?} does not match KEM algorithm {:?}", 
                    public_key.algorithm, self.algorithm_id())
            ));
        }
        if public_key.len() != self.public_key_size() {
            return Err(RegistryError::InvalidKeyFormat(
                format!("Public key size {} does not match expected size {}", 
                    public_key.len(), self.public_key_size())
            ));
        }
        Ok(())
    }

    
    fn validate_private_key(&self, private_key: &PrivateKey) -> RegistryResult<()> {
        if private_key.algorithm != self.algorithm_id() {
            return Err(RegistryError::InvalidKeyFormat(
                format!("Key algorithm {:?} does not match KEM algorithm {:?}", 
                    private_key.algorithm, self.algorithm_id())
            ));
        }
        if private_key.len() != self.private_key_size() {
            return Err(RegistryError::InvalidKeyFormat(
                format!("Private key size {} does not match expected size {}", 
                    private_key.len(), self.private_key_size())
            ));
        }
        Ok(())
    }

    
    fn validate_ciphertext(&self, ciphertext: &Ciphertext) -> RegistryResult<()> {
        if ciphertext.algorithm != self.algorithm_id() {
            return Err(RegistryError::InvalidCiphertextFormat(
                format!("Ciphertext algorithm {:?} does not match KEM algorithm {:?}", 
                    ciphertext.algorithm, self.algorithm_id())
            ));
        }
        if ciphertext.len() != self.ciphertext_size() {
            return Err(RegistryError::InvalidCiphertextFormat(
                format!("Ciphertext size {} does not match expected size {}", 
                    ciphertext.len(), self.ciphertext_size())
            ));
        }
        Ok(())
    }
}

pub trait QuantumSafeTrait: Send + Sync + Debug {
    
    fn algorithm_id(&self) -> AlgoId;

    
    fn security_level(&self) -> SecurityLevel;

    
    fn operation_type(&self) -> CryptoOperation;

    
    fn is_post_quantum(&self) -> bool {
        self.algorithm_id().is_post_quantum()
    }

    
    fn metadata(&self) -> crate::AlgorithmMetadata {
        crate::AlgorithmMetadata::for_algorithm(self.algorithm_id())
    }

    
    fn validate_security_level(&self, min_level: SecurityLevel) -> RegistryResult<()> {
        if self.security_level() < min_level {
            return Err(RegistryError::SecurityLevelTooLow(
                self.security_level().as_u8(),
                min_level.as_u8()
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum CryptoOperation {
    
    Signature,
    
    KeyEncapsulation,
    
    Hybrid,
}

impl CryptoOperation {
    
    pub fn supports_signing(&self) -> bool {
        matches!(self, CryptoOperation::Signature | CryptoOperation::Hybrid)
    }

    
    pub fn supports_kem(&self) -> bool {
        matches!(self, CryptoOperation::KeyEncapsulation | CryptoOperation::Hybrid)
    }
}

#[derive(Debug)]
pub struct SignerWrapper<T: QuantumSafeSigner> {
    
    pub inner: T,
}

impl<T: QuantumSafeSigner> SignerWrapper<T> {
    
    pub fn new(inner: T) -> Self {
        Self { inner }
    }

    
    pub fn inner(&self) -> &T {
        &self.inner
    }

    
    pub fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: QuantumSafeSigner> QuantumSafeTrait for SignerWrapper<T> {
    fn algorithm_id(&self) -> AlgoId {
        self.inner.algorithm_id()
    }

    fn security_level(&self) -> SecurityLevel {
        self.inner.security_level()
    }

    fn operation_type(&self) -> CryptoOperation {
        CryptoOperation::Signature
    }
}

#[derive(Debug)]
pub struct KEMWrapper<T: QuantumSafeKEM> {
    
    pub inner: T,
}

impl<T: QuantumSafeKEM> KEMWrapper<T> {
    
    pub fn new(inner: T) -> Self {
        Self { inner }
    }

    
    pub fn inner(&self) -> &T {
        &self.inner
    }

    
    pub fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: QuantumSafeKEM> QuantumSafeTrait for KEMWrapper<T> {
    fn algorithm_id(&self) -> AlgoId {
        self.inner.algorithm_id()
    }

    fn security_level(&self) -> SecurityLevel {
        self.inner.security_level()
    }

    fn operation_type(&self) -> CryptoOperation {
        CryptoOperation::KeyEncapsulation
    }
}

pub trait HybridCrypto: QuantumSafeSigner + QuantumSafeKEM {}

#[derive(Debug)]
pub struct HybridWrapper<T: HybridCrypto> {
    
    pub inner: T,
}

impl<T: HybridCrypto> HybridWrapper<T> {
    
    pub fn new(inner: T) -> Self {
        Self { inner }
    }

    
    pub fn inner(&self) -> &T {
        &self.inner
    }

    
    pub fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: HybridCrypto> QuantumSafeTrait for HybridWrapper<T> {
    fn algorithm_id(&self) -> AlgoId {
        self.inner.algorithm_id()
    }

    fn security_level(&self) -> SecurityLevel {
        self.inner.security_level()
    }

    fn operation_type(&self) -> CryptoOperation {
        CryptoOperation::Hybrid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    
    #[derive(Debug)]
    struct MockSigner;

    impl QuantumSafeSigner for MockSigner {
        fn keypair(&self) -> RegistryResult<(PublicKey, PrivateKey)> {
            let public_key = PublicKey::new(vec![1; 32], AlgoId::Ed25519);
            let private_key = PrivateKey::new(vec![2; 32], AlgoId::Ed25519);
            Ok((public_key, private_key))
        }

        fn sign(&self, _message: &[u8], _private_key: &PrivateKey) -> RegistryResult<Signature> {
            Ok(Signature::new(vec![3; 64], AlgoId::Ed25519))
        }

        fn verify(&self, _message: &[u8], _signature: &Signature, _public_key: &PublicKey) -> RegistryResult<bool> {
            Ok(true)
        }

        fn algorithm_id(&self) -> AlgoId {
            AlgoId::Ed25519
        }

        fn security_level(&self) -> SecurityLevel {
            SecurityLevel::Level1
        }

        fn public_key_size(&self) -> usize {
            32
        }

        fn private_key_size(&self) -> usize {
            32
        }

        fn signature_size(&self) -> usize {
            64
        }
    }

    #[test]
    fn test_key_material() {
        let key = KeyMaterial::new(vec![1, 2, 3, 4], AlgoId::Ed25519);
        assert_eq!(key.len(), 4);
        assert!(!key.is_empty());
        assert_eq!(key.as_bytes(), &[1, 2, 3, 4]);
        assert!(key.validate().is_ok());

        let empty_key = KeyMaterial::new(vec![], AlgoId::Ed25519);
        assert!(empty_key.validate().is_err());
    }

    #[test]
    fn test_signature() {
        let sig = Signature::new(vec![1, 2, 3, 4], AlgoId::Ed25519);
        assert_eq!(sig.len(), 4);
        assert!(!sig.is_empty());
        assert_eq!(sig.as_bytes(), &[1, 2, 3, 4]);
        assert!(sig.validate().is_ok());

        let empty_sig = Signature::new(vec![], AlgoId::Ed25519);
        assert!(empty_sig.validate().is_err());
    }

    #[test]
    fn test_mock_signer() {
        let signer = MockSigner;
        assert_eq!(signer.algorithm_id(), AlgoId::Ed25519);
        assert_eq!(signer.security_level(), SecurityLevel::Level1);
        assert!(!signer.is_post_quantum());

        let (public_key, private_key) = signer.keypair().unwrap();
        assert_eq!(public_key.len(), 32);
        assert_eq!(private_key.len(), 32);

        let signature = signer.sign(b"test", &private_key).unwrap();
        assert_eq!(signature.len(), 64);

        assert!(signer.verify(b"test", &signature, &public_key).unwrap());
    }

    #[test]
    fn test_signer_wrapper() {
        let signer = MockSigner;
        let wrapper = SignerWrapper::new(signer);
        
        assert_eq!(wrapper.algorithm_id(), AlgoId::Ed25519);
        assert_eq!(wrapper.security_level(), SecurityLevel::Level1);
        assert_eq!(wrapper.operation_type(), CryptoOperation::Signature);
        assert!(!wrapper.is_post_quantum());
    }

    #[test]
    fn test_crypto_operation() {
        assert!(CryptoOperation::Signature.supports_signing());
        assert!(!CryptoOperation::Signature.supports_kem());

        assert!(!CryptoOperation::KeyEncapsulation.supports_signing());
        assert!(CryptoOperation::KeyEncapsulation.supports_kem());

        assert!(CryptoOperation::Hybrid.supports_signing());
        assert!(CryptoOperation::Hybrid.supports_kem());
    }

    #[test]
    fn test_key_validation() {
        let signer = MockSigner;
        
        let valid_public_key = PublicKey::new(vec![1; 32], AlgoId::Ed25519);
        assert!(signer.validate_public_key(&valid_public_key).is_ok());

        let invalid_size_key = PublicKey::new(vec![1; 16], AlgoId::Ed25519);
        assert!(signer.validate_public_key(&invalid_size_key).is_err());

        let wrong_algorithm_key = PublicKey::new(vec![1; 32], AlgoId::Dilithium2);
        assert!(signer.validate_public_key(&wrong_algorithm_key).is_err());
    }
}
