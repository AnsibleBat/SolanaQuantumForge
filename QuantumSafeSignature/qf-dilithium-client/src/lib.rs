#![deny(missing_docs)]
#![warn(clippy::all)]

pub mod serialize;
pub mod wallet;
pub mod transaction;
pub mod error;

pub use error::{ClientError, ClientResult};
pub use serialize::DilithiumInstruction;
pub use transaction::{DilithiumTransactionBuilder, submit_dilithium_transaction};
pub use wallet::{DilithiumWallet, WalletAdapter};

use qf_dilithium::{ParameterSet, DilithiumPublicKey, DilithiumSignature};
use solana_client::rpc_client::RpcClient;
use solana_sdk::{
    instruction::Instruction,
    pubkey::Pubkey,
    signature::Keypair,
    transaction::Transaction,
};

pub fn build_dilithium_instruction(
    program_id: Pubkey,
    dilithium_pk: &DilithiumPublicKey,
    message_hash: &[u8; 32],
    dilithium_sig: &DilithiumSignature,
    accounts: Vec<solana_sdk::instruction::AccountMeta>,
) -> ClientResult<Instruction> {
    let instruction_data = DilithiumInstruction {
        parameter_set: dilithium_pk.parameter_set,
        public_key: dilithium_pk.key_bytes.clone(),
        message_hash: *message_hash,
        signature: dilithium_sig.signature_bytes.clone(),
    };
    
    let data = borsh::to_vec(&instruction_data)?;
    
    Ok(Instruction {
        program_id,
        accounts,
        data,
    })
}

pub async fn submit_dilithium_tx(
    rpc_client: &RpcClient,
    instruction: Instruction,
    ed25519_signer: &Keypair,
    recent_blockhash: solana_sdk::hash::Hash,
) -> ClientResult<solana_sdk::signature::Signature> {
    let transaction = Transaction::new_signed_with_payer(
        &[instruction],
        Some(&ed25519_signer.pubkey()),
        &[ed25519_signer],
        recent_blockhash,
    );
    
    let signature = rpc_client
        .send_and_confirm_transaction(&transaction)
        .await?;
    
    Ok(signature)
}

pub struct DilithiumRpcClient {
    rpc_client: RpcClient,
    program_id: Pubkey,
}

impl DilithiumRpcClient {
    pub fn new(rpc_url: String, program_id: Pubkey) -> Self {
        Self {
            rpc_client: RpcClient::new(rpc_url),
            program_id,
        }
    }
    
    pub async fn verify_signature_on_chain(
        &self,
        dilithium_pk: &DilithiumPublicKey,
        message_hash: &[u8; 32],
        dilithium_sig: &DilithiumSignature,
        ed25519_signer: &Keypair,
        accounts: Vec<solana_sdk::instruction::AccountMeta>,
    ) -> ClientResult<solana_sdk::signature::Signature> {
        let instruction = build_dilithium_instruction(
            self.program_id,
            dilithium_pk,
            message_hash,
            dilithium_sig,
            accounts,
        )?;
        
        let recent_blockhash = self.rpc_client.get_latest_blockhash().await?;
        
        submit_dilithium_tx(
            &self.rpc_client,
            instruction,
            ed25519_signer,
            recent_blockhash,
        ).await
    }
    
    pub async fn batch_verify_signatures(
        &self,
        verifications: Vec<(DilithiumPublicKey, [u8; 32], DilithiumSignature)>,
        ed25519_signer: &Keypair,
        accounts: Vec<solana_sdk::instruction::AccountMeta>,
    ) -> ClientResult<Vec<solana_sdk::signature::Signature>> {
        let mut signatures = Vec::new();
        
        for (pk, hash, sig) in verifications {
            let signature = self.verify_signature_on_chain(
                &pk,
                &hash,
                &sig,
                ed25519_signer,
                accounts.clone(),
            ).await?;
            signatures.push(signature);
        }
        
        Ok(signatures)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_dilithium::{generate_keypair_random, sign_hash};
    
    #[tokio::test]
    async fn test_build_instruction() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message_hash = [1u8; 32];
        let signature = sign_hash(&keypair.secret_key, &message_hash).unwrap();
        
        let program_id = Pubkey::new_unique();
        let accounts = vec![];
        
        let instruction = build_dilithium_instruction(
            program_id,
            &keypair.public_key,
            &message_hash,
            &signature,
            accounts,
        ).unwrap();
        
        assert_eq!(instruction.program_id, program_id);
        assert!(!instruction.data.is_empty());
    }
}
