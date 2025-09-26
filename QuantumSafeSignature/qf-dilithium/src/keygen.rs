use crate::constants::{ParameterSet, common};
use crate::errors::{DilithiumError, DilithiumResult};
use crate::serialize::{DilithiumKeypair, DilithiumPublicKey, DilithiumSecretKey};
use hkdf::Hkdf;
use pqcrypto_dilithium::*;
use rand::{CryptoRng, RngCore};
use sha2::Sha256;
use zeroize::Zeroize;

#[derive(Debug, Clone)]
pub struct KeygenContext {
    pub parameter_set: ParameterSet,
    pub deterministic: bool,
    pub seed: Option<Vec<u8>>,
}

impl KeygenContext {
    pub fn new(parameter_set: ParameterSet) -> Self {
        Self {
            parameter_set,
            deterministic: false,
            seed: None,
        }
    }
    
    pub fn from_seed(parameter_set: ParameterSet, seed: Vec<u8>) -> DilithiumResult<Self> {
        if seed.len() != common::SEED_SIZE {
            return Err(DilithiumError::InvalidSeed {
                expected: common::SEED_SIZE,
                actual: seed.len(),
            });
        }
        
        Ok(Self {
            parameter_set,
            deterministic: true,
            seed: Some(seed),
        })
    }
    
    pub fn with_deterministic(mut self, seed: Vec<u8>) -> DilithiumResult<Self> {
        if seed.len() != common::SEED_SIZE {
            return Err(DilithiumError::InvalidSeed {
                expected: common::SEED_SIZE,
                actual: seed.len(),
            });
        }
        
        self.deterministic = true;
        self.seed = Some(seed);
        Ok(self)
    }
    
    pub fn generate_keypair(&self) -> DilithiumResult<DilithiumKeypair> {
        if self.deterministic {
            if let Some(ref seed) = self.seed {
                generate_keypair_from_seed(self.parameter_set, seed)
            } else {
                Err(DilithiumError::key_generation_error(
                    "Deterministic mode enabled but no seed provided"
                ))
            }
        } else {
            generate_keypair_random(self.parameter_set)
        }
    }
}

pub fn generate_keypair_random(parameter_set: ParameterSet) -> DilithiumResult<DilithiumKeypair> {
    let mut rng = rand::rngs::OsRng;
    generate_keypair_with_rng(parameter_set, &mut rng)
}

pub fn generate_keypair_with_rng<R: CryptoRng + RngCore>(
    parameter_set: ParameterSet,
    rng: &mut R,
) -> DilithiumResult<DilithiumKeypair> {
    match parameter_set {
        ParameterSet::Dilithium2 => {
            #[cfg(feature = "dilithium2")]
            {
                generate_dilithium2_keypair_with_rng(rng)
            }
            #[cfg(not(feature = "dilithium2"))]
            {
                Err(DilithiumError::FeatureNotEnabled {
                    feature: "dilithium2".to_string(),
                })
            }
        }
        ParameterSet::Dilithium3 => {
            #[cfg(feature = "dilithium3")]
            {
                generate_dilithium3_keypair_with_rng(rng)
            }
            #[cfg(not(feature = "dilithium3"))]
            {
                Err(DilithiumError::FeatureNotEnabled {
                    feature: "dilithium3".to_string(),
                })
            }
        }
        ParameterSet::Dilithium5 => {
            #[cfg(feature = "dilithium5")]
            {
                generate_dilithium5_keypair_with_rng(rng)
            }
            #[cfg(not(feature = "dilithium5"))]
            {
                Err(DilithiumError::FeatureNotEnabled {
                    feature: "dilithium5".to_string(),
                })
            }
        }
    }
}

#[cfg(feature = "dilithium2")]
fn generate_dilithium2_keypair_with_rng<R: CryptoRng + RngCore>(
    rng: &mut R,
) -> DilithiumResult<DilithiumKeypair> {
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    
    let (pk, sk) = pqcrypto_dilithium::dilithium2::keypair_seeded(&seed);
    
    let result = create_keypair_from_raw(ParameterSet::Dilithium2, pk.as_bytes(), sk.as_bytes());
    
    seed.zeroize();
    
    result
}

#[cfg(feature = "dilithium3")]
fn generate_dilithium3_keypair_with_rng<R: CryptoRng + RngCore>(
    rng: &mut R,
) -> DilithiumResult<DilithiumKeypair> {
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    
    let (pk, sk) = pqcrypto_dilithium::dilithium3::keypair_seeded(&seed);
    
    let result = create_keypair_from_raw(ParameterSet::Dilithium3, pk.as_bytes(), sk.as_bytes());
    
    seed.zeroize();
    
    result
}

#[cfg(feature = "dilithium5")]
fn generate_dilithium5_keypair_with_rng<R: CryptoRng + RngCore>(
    rng: &mut R,
) -> DilithiumResult<DilithiumKeypair> {
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    
    let (pk, sk) = pqcrypto_dilithium::dilithium5::keypair_seeded(&seed);
    
    let result = create_keypair_from_raw(ParameterSet::Dilithium5, pk.as_bytes(), sk.as_bytes());
    
    seed.zeroize();
    
    result
}

pub fn generate_keypair_from_seed(
    parameter_set: ParameterSet,
    seed: &[u8],
) -> DilithiumResult<DilithiumKeypair> {
    if seed.len() != common::SEED_SIZE {
        return Err(DilithiumError::InvalidSeed {
            expected: common::SEED_SIZE,
            actual: seed.len(),
        });
    }
    

    let hk = Hkdf::<Sha256>::new(None, seed);
    let mut derived_seed = vec![0u8; 64];
    hk.expand(b"DILITHIUM_KEYGEN", &mut derived_seed)
        .map_err(|e| DilithiumError::key_derivation_error(format!("HKDF expansion failed: {}", e)))?;
    

    let mut rng = create_deterministic_rng(&derived_seed)?;
    

    let result = generate_keypair_with_rng(parameter_set, &mut rng);
    

    derived_seed.zeroize();
    
    result
}

pub fn generate_multiple_keypairs(
    parameter_set: ParameterSet,
    count: usize,
) -> DilithiumResult<Vec<DilithiumKeypair>> {
    let mut keypairs = Vec::with_capacity(count);
    
    for _ in 0..count {
        keypairs.push(generate_keypair_random(parameter_set)?);
    }
    
    Ok(keypairs)
}

pub fn generate_keypairs_from_seeds(
    parameter_set: ParameterSet,
    seeds: &[Vec<u8>],
) -> DilithiumResult<Vec<DilithiumKeypair>> {
    let mut keypairs = Vec::with_capacity(seeds.len());
    
    for seed in seeds {
        keypairs.push(generate_keypair_from_seed(parameter_set, seed)?);
    }
    
    Ok(keypairs)
}

pub fn derive_keypair(
    parameter_set: ParameterSet,
    parent_seed: &[u8],
    derivation_path: &[u32],
) -> DilithiumResult<DilithiumKeypair> {
    if parent_seed.len() != common::SEED_SIZE {
        return Err(DilithiumError::InvalidSeed {
            expected: common::SEED_SIZE,
            actual: parent_seed.len(),
        });
    }
    
    let mut current_seed = parent_seed.to_vec();
    

    for &index in derivation_path {
        let hk = Hkdf::<Sha256>::new(None, &current_seed);
        let info = format!("DILITHIUM_DERIVE_{}", index);
        let mut new_seed = vec![0u8; common::SEED_SIZE];
        
        hk.expand(info.as_bytes(), &mut new_seed)
            .map_err(|e| DilithiumError::key_derivation_error(format!("HKDF expansion failed: {}", e)))?;
        
        current_seed.zeroize();
        current_seed = new_seed;
    }
    
    let result = generate_keypair_from_seed(parameter_set, &current_seed);
    current_seed.zeroize();
    result
}

pub fn validate_keypair(keypair: &DilithiumKeypair) -> DilithiumResult<()> {
    keypair.validate()?;
    




    
    Ok(())
}

fn create_keypair_from_raw(
    parameter_set: ParameterSet,
    public_key_bytes: &[u8],
    secret_key_bytes: &[u8],
) -> DilithiumResult<DilithiumKeypair> {
    let public_key = DilithiumPublicKey::from_bytes(parameter_set, public_key_bytes)?;
    let secret_key = DilithiumSecretKey::from_bytes(parameter_set, secret_key_bytes)?;
    DilithiumKeypair::new(public_key, secret_key)
}

fn create_deterministic_rng(seed: &[u8]) -> DilithiumResult<impl CryptoRng + RngCore> {
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    
    if seed.len() < 32 {
        return Err(DilithiumError::randomness_error(
            "Seed too short for deterministic RNG"
        ));
    }
    
    let mut seed_array = [0u8; 32];
    seed_array.copy_from_slice(&seed[..32]);
    
    Ok(ChaCha20Rng::from_seed(seed_array))
}

pub mod utils {
    use super::*;
    
    pub fn generate_random_seed() -> Vec<u8> {
        let mut seed = vec![0u8; common::SEED_SIZE];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        seed
    }
    
    pub fn mnemonic_to_seed(mnemonic: &str, passphrase: &str) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        
        let mut hasher = Sha256::new();
        hasher.update(mnemonic.as_bytes());
        hasher.update(passphrase.as_bytes());
        hasher.finalize().to_vec()
    }
    
    pub fn estimate_keygen_time(parameter_set: ParameterSet) -> std::time::Duration {
        use crate::constants::tradeoffs::get_performance_profile;
        
        let profile = get_performance_profile(parameter_set);

        std::time::Duration::from_nanos(profile.keygen_cycles)
    }
    
    pub fn recommended_parameter_set(use_case: &str) -> ParameterSet {
        crate::constants::tradeoffs::recommended_for_use_case(use_case)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::ParameterSet;
    
    #[test]
    fn test_random_keypair_generation() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        
        assert_eq!(keypair.parameter_set(), param_set);
        assert!(validate_keypair(&keypair).is_ok());
    }
    
    #[test]
    fn test_deterministic_keypair_generation() {
        let param_set = ParameterSet::Dilithium3;
        let seed = vec![42u8; common::SEED_SIZE];
        
        let keypair1 = generate_keypair_from_seed(param_set, &seed).unwrap();
        let keypair2 = generate_keypair_from_seed(param_set, &seed).unwrap();
        

        assert_eq!(keypair1.public_key, keypair2.public_key);
        assert_eq!(keypair1.secret_key.parameter_set, keypair2.secret_key.parameter_set);
    }
    
    #[test]
    fn test_keygen_context() {
        let param_set = ParameterSet::Dilithium2;
        let seed = vec![1u8; common::SEED_SIZE];
        
        let context = KeygenContext::from_seed(param_set, seed).unwrap();
        let keypair = context.generate_keypair().unwrap();
        
        assert_eq!(keypair.parameter_set(), param_set);
        assert!(validate_keypair(&keypair).is_ok());
    }
    
    #[test]
    fn test_multiple_keypair_generation() {
        let param_set = ParameterSet::Dilithium2;
        let count = 3;
        
        let keypairs = generate_multiple_keypairs(param_set, count).unwrap();
        assert_eq!(keypairs.len(), count);
        
        for keypair in &keypairs {
            assert_eq!(keypair.parameter_set(), param_set);
            assert!(validate_keypair(keypair).is_ok());
        }
    }
    
    #[test]
    fn test_key_derivation() {
        let param_set = ParameterSet::Dilithium2;
        let parent_seed = vec![123u8; common::SEED_SIZE];
        let derivation_path = [0, 1, 2];
        
        let keypair1 = derive_keypair(param_set, &parent_seed, &derivation_path).unwrap();
        let keypair2 = derive_keypair(param_set, &parent_seed, &derivation_path).unwrap();
        

        assert_eq!(keypair1.public_key, keypair2.public_key);
        

        let different_path = [0, 1, 3];
        let keypair3 = derive_keypair(param_set, &parent_seed, &different_path).unwrap();
        assert_ne!(keypair1.public_key, keypair3.public_key);
    }
    
    #[test]
    fn test_invalid_seed_size() {
        let param_set = ParameterSet::Dilithium2;
        let invalid_seed = vec![0u8; 16];
        
        let result = generate_keypair_from_seed(param_set, &invalid_seed);
        assert!(result.is_err());
        
        match result.unwrap_err() {
            DilithiumError::InvalidSeed { expected, actual } => {
                assert_eq!(expected, common::SEED_SIZE);
                assert_eq!(actual, 16);
            }
            _ => panic!("Expected InvalidSeed error"),
        }
    }
    
    #[test]
    fn test_utils() {
        let seed = utils::generate_random_seed();
        assert_eq!(seed.len(), common::SEED_SIZE);
        
        let mnemonic_seed = utils::mnemonic_to_seed("test mnemonic", "passphrase");
        assert_eq!(mnemonic_seed.len(), 32);
        
        let param_set = utils::recommended_parameter_set("wallet");
        assert_eq!(param_set, ParameterSet::Dilithium3);
    }
}