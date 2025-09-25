use crate::{ClientError, ClientResult, DilithiumInstruction};
use qf_dilithium::{
    ParameterSet, DilithiumKeypair, DilithiumSignature, 
    generate_keypair_random, generate_keypair_from_seed, sign_hash
};
use solana_sdk::{
    signature::Keypair,
    pubkey::Pubkey,
    transaction::Transaction,
    instruction::Instruction,
};
use std::collections::HashMap;

pub trait WalletAdapter {
    fn sign_transaction(&self, transaction: &mut Transaction) -> ClientResult<()>;
    fn get_public_key(&self) -> Pubkey;
    fn is_connected(&self) -> bool;
}

pub struct DilithiumWallet {
    ed25519_keypair: Keypair,
    dilithium_keypairs: HashMap<ParameterSet, DilithiumKeypair>,
    default_parameter_set: ParameterSet,
}

impl DilithiumWallet {
    pub fn new(ed25519_keypair: Keypair, default_parameter_set: ParameterSet) -> ClientResult<Self> {
        let mut wallet = Self {
            ed25519_keypair,
            dilithium_keypairs: HashMap::new(),
            default_parameter_set,
        };
        
        wallet.generate_dilithium_keypair(default_parameter_set)?;
        Ok(wallet)
    }
    
    pub fn from_seed(
        ed25519_keypair: Keypair,
        seed: &[u8],
        parameter_sets: Vec<ParameterSet>,
    ) -> ClientResult<Self> {
        let mut dilithium_keypairs = HashMap::new();
        
        for param_set in &parameter_sets {
            let keypair = generate_keypair_from_seed(*param_set, seed)?;
            dilithium_keypairs.insert(*param_set, keypair);
        }
        
        let default_parameter_set = parameter_sets.first()
            .copied()
            .unwrap_or(ParameterSet::Dilithium3);
        
        Ok(Self {
            ed25519_keypair,
            dilithium_keypairs,
            default_parameter_set,
        })
    }
    
    pub fn generate_dilithium_keypair(&mut self, parameter_set: ParameterSet) -> ClientResult<()> {
        let keypair = generate_keypair_random(parameter_set)?;
        self.dilithium_keypairs.insert(parameter_set, keypair);
        Ok(())
    }
    
    pub fn get_dilithium_keypair(&self, parameter_set: ParameterSet) -> Option<&DilithiumKeypair> {
        self.dilithium_keypairs.get(&parameter_set)
    }
    
    pub fn get_default_dilithium_keypair(&self) -> Option<&DilithiumKeypair> {
        self.dilithium_keypairs.get(&self.default_parameter_set)
    }
    
    pub fn sign_message_hash(
        &self,
        message_hash: &[u8; 32],
        parameter_set: Option<ParameterSet>,
    ) -> ClientResult<DilithiumSignature> {
        let param_set = parameter_set.unwrap_or(self.default_parameter_set);
        let keypair = self.dilithium_keypairs.get(&param_set)
            .ok_or_else(|| ClientError::wallet_error(
                format!("No keypair found for parameter set {:?}", param_set)
            ))?;
        
        let signature = sign_hash(&keypair.secret_key, message_hash)?;
        Ok(signature)
    }
    
    pub fn create_dilithium_instruction(
        &self,
        program_id: Pubkey,
        message_hash: &[u8; 32],
        accounts: Vec<solana_sdk::instruction::AccountMeta>,
        parameter_set: Option<ParameterSet>,
    ) -> ClientResult<Instruction> {
        let param_set = parameter_set.unwrap_or(self.default_parameter_set);
        let keypair = self.dilithium_keypairs.get(&param_set)
            .ok_or_else(|| ClientError::wallet_error(
                format!("No keypair found for parameter set {:?}", param_set)
            ))?;
        
        let signature = self.sign_message_hash(message_hash, Some(param_set))?;
        
        let instruction_data = DilithiumInstruction {
            parameter_set: param_set,
            public_key: keypair.public_key.key_bytes.clone(),
            message_hash: *message_hash,
            signature: signature.signature_bytes,
        };
        
        let data = borsh::to_vec(&instruction_data)?;
        
        Ok(Instruction {
            program_id,
            accounts,
            data,
        })
    }
    
    pub fn get_supported_parameter_sets(&self) -> Vec<ParameterSet> {
        self.dilithium_keypairs.keys().copied().collect()
    }
    
    pub fn set_default_parameter_set(&mut self, parameter_set: ParameterSet) -> ClientResult<()> {
        if !self.dilithium_keypairs.contains_key(&parameter_set) {
            return Err(ClientError::wallet_error(
                format!("Parameter set {:?} not available in wallet", parameter_set)
            ));
        }
        self.default_parameter_set = parameter_set;
        Ok(())
    }
    
    pub fn export_dilithium_public_keys(&self) -> HashMap<ParameterSet, Vec<u8>> {
        self.dilithium_keypairs.iter()
            .map(|(param_set, keypair)| (*param_set, keypair.public_key.key_bytes.clone()))
            .collect()
    }
    
    pub fn has_parameter_set(&self, parameter_set: ParameterSet) -> bool {
        self.dilithium_keypairs.contains_key(&parameter_set)
    }
}

impl WalletAdapter for DilithiumWallet {
    fn sign_transaction(&self, transaction: &mut Transaction) -> ClientResult<()> {
        transaction.sign(&[&self.ed25519_keypair], transaction.message.recent_blockhash);
        Ok(())
    }
    
    fn get_public_key(&self) -> Pubkey {
        self.ed25519_keypair.pubkey()
    }
    
    fn is_connected(&self) -> bool {
        true
    }
}

pub struct PhantomWalletAdapter {
    public_key: Option<Pubkey>,
    connected: bool,
}

impl PhantomWalletAdapter {
    pub fn new() -> Self {
        Self {
            public_key: None,
            connected: false,
        }
    }
    
    pub async fn connect(&mut self) -> ClientResult<()> {
        self.connected = true;
        self.public_key = Some(Pubkey::new_unique());
        Ok(())
    }
    
    pub fn disconnect(&mut self) {
        self.connected = false;
        self.public_key = None;
    }
}

impl Default for PhantomWalletAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl WalletAdapter for PhantomWalletAdapter {
    fn sign_transaction(&self, _transaction: &mut Transaction) -> ClientResult<()> {
        if !self.connected {
            return Err(ClientError::wallet_error("Wallet not connected"));
        }
        Ok(())
    }
    
    fn get_public_key(&self) -> Pubkey {
        self.public_key.unwrap_or_default()
    }
    
    fn is_connected(&self) -> bool {
        self.connected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_sdk::signature::Keypair;
    
    #[test]
    fn test_dilithium_wallet_creation() {
        let ed25519_keypair = Keypair::new();
        let wallet = DilithiumWallet::new(ed25519_keypair, ParameterSet::Dilithium2).unwrap();
        
        assert!(wallet.has_parameter_set(ParameterSet::Dilithium2));
        assert_eq!(wallet.default_parameter_set, ParameterSet::Dilithium2);
    }
    
    #[test]
    fn test_wallet_signing() {
        let ed25519_keypair = Keypair::new();
        let wallet = DilithiumWallet::new(ed25519_keypair, ParameterSet::Dilithium3).unwrap();
        
        let message_hash = [42u8; 32];
        let signature = wallet.sign_message_hash(&message_hash, None).unwrap();
        
        assert_eq!(signature.parameter_set, ParameterSet::Dilithium3);
    }
    
    #[test]
    fn test_multiple_parameter_sets() {
        let ed25519_keypair = Keypair::new();
        let seed = [1u8; 32];
        let parameter_sets = vec![ParameterSet::Dilithium2, ParameterSet::Dilithium3];
        
        let wallet = DilithiumWallet::from_seed(ed25519_keypair, &seed, parameter_sets).unwrap();
        
        assert!(wallet.has_parameter_set(ParameterSet::Dilithium2));
        assert!(wallet.has_parameter_set(ParameterSet::Dilithium3));
        assert!(!wallet.has_parameter_set(ParameterSet::Dilithium5));
    }
    
    #[tokio::test]
    async fn test_phantom_adapter() {
        let mut adapter = PhantomWalletAdapter::new();
        assert!(!adapter.is_connected());
        
        adapter.connect().await.unwrap();
        assert!(adapter.is_connected());
        
        adapter.disconnect();
        assert!(!adapter.is_connected());
    }
}
