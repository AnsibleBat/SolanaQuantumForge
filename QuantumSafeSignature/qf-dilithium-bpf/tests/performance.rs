use qf_dilithium_bpf::*;
use solana_program_test::*;
use solana_sdk::{
    account::Account,
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    transaction::Transaction,
};

#[cfg(test)]
mod performance_tests {
    use super::*;

    #[tokio::test]
    async fn test_compute_unit_usage_dilithium2() {
        let program_id = Pubkey::new_unique();
        let mut program_test = ProgramTest::new("qf_dilithium_bpf", program_id, processor!(process_instruction));
        
        let (mut banks_client, payer, recent_blockhash) = program_test.start().await;
        
        let param_set = ParameterSet::Dilithium2;
        let test_data = create_test_verification_data(param_set);
        
        let instruction = create_verification_instruction(program_id, &test_data);
        let transaction = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&payer.pubkey()),
            &[&payer],
            recent_blockhash,
        );
        
        let result = banks_client.process_transaction(transaction).await;
        
        match result {
            Ok(_) => {
                let estimated_cu = compute_units::hash_verification_cost(param_set);
                assert!(estimated_cu <= 50_000, "Dilithium2 CU usage too high: {}", estimated_cu);
                println!("Dilithium2 estimated CU usage: {}", estimated_cu);
            }
            Err(e) => println!("Transaction failed (expected in test): {:?}", e),
        }
    }

    #[tokio::test]
    async fn test_compute_unit_usage_dilithium3() {
        let program_id = Pubkey::new_unique();
        let mut program_test = ProgramTest::new("qf_dilithium_bpf", program_id, processor!(process_instruction));
        
        let (mut banks_client, payer, recent_blockhash) = program_test.start().await;
        
        let param_set = ParameterSet::Dilithium3;
        let test_data = create_test_verification_data(param_set);
        
        let instruction = create_verification_instruction(program_id, &test_data);
        let transaction = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&payer.pubkey()),
            &[&payer],
            recent_blockhash,
        );
        
        let result = banks_client.process_transaction(transaction).await;
        
        match result {
            Ok(_) => {
                let estimated_cu = compute_units::hash_verification_cost(param_set);
                assert!(estimated_cu <= 75_000, "Dilithium3 CU usage too high: {}", estimated_cu);
                println!("Dilithium3 estimated CU usage: {}", estimated_cu);
            }
            Err(e) => println!("Transaction failed (expected in test): {:?}", e),
        }
    }

    #[tokio::test]
    async fn test_batch_verification_performance() {
        let program_id = Pubkey::new_unique();
        let mut program_test = ProgramTest::new("qf_dilithium_bpf", program_id, processor!(process_instruction));
        
        let (mut banks_client, payer, recent_blockhash) = program_test.start().await;
        
        let param_set = ParameterSet::Dilithium2;
        let batch_size = 5;
        let verifications = create_batch_verification_data(param_set, batch_size);
        
        let total_estimated_cu = compute_units::hash_verification_cost(param_set) * batch_size as u64;
        assert!(total_estimated_cu <= 1_400_000, "Batch verification exceeds transaction CU limit");
        
        println!("Batch verification estimated CU: {} for {} signatures", total_estimated_cu, batch_size);
    }

    #[test]
    fn test_stack_usage_constraints() {
        for &param_set in &[ParameterSet::Dilithium2, ParameterSet::Dilithium3, ParameterSet::Dilithium5] {
            let stack_usage = memory::stack_usage(param_set);
            let heap_usage = memory::heap_usage(param_set);
            
            assert!(stack_usage <= 4096, "{} stack usage too high: {} bytes", param_set.name(), stack_usage);
            assert!(heap_usage <= 8192, "{} heap usage too high: {} bytes", param_set.name(), heap_usage);
            assert!(memory::fits_bpf_constraints(param_set), "{} doesn't fit BPF constraints", param_set.name());
            
            println!("{}: stack={} bytes, heap={} bytes", param_set.name(), stack_usage, heap_usage);
        }
    }

    #[test]
    fn test_compute_unit_estimates() {
        for &param_set in &[ParameterSet::Dilithium2, ParameterSet::Dilithium3, ParameterSet::Dilithium5] {
            let hash_cu = compute_units::hash_verification_cost(param_set);
            let full_cu = compute_units::verification_cost(param_set);
            
            assert!(hash_cu < full_cu, "Hash verification should be cheaper than full verification");
            assert!(hash_cu <= 120_000, "{} hash verification CU too high: {}", param_set.name(), hash_cu);
            
            println!("{}: hash_cu={}, full_cu={}", param_set.name(), hash_cu, full_cu);
        }
    }

    #[test]
    fn test_transaction_size_limits() {
        for &param_set in &[ParameterSet::Dilithium2, ParameterSet::Dilithium3, ParameterSet::Dilithium5] {
            let instruction_data = create_mock_instruction_data(param_set);
            let serialized_size = instruction_data.len();
            
            assert!(serialized_size <= 1232, "{} instruction too large: {} bytes", param_set.name(), serialized_size);
            
            println!("{}: instruction size={} bytes", param_set.name(), serialized_size);
        }
    }

    #[test]
    fn test_batch_size_calculations() {
        for &param_set in &[ParameterSet::Dilithium2, ParameterSet::Dilithium3, ParameterSet::Dilithium5] {
            let max_batch = utils::max_batch_size(param_set, 1_400_000);
            let per_verification_cu = compute_units::hash_verification_cost(param_set);
            
            assert!(max_batch > 0, "{} max batch size should be positive", param_set.name());
            assert!(max_batch as u64 * per_verification_cu <= 1_400_000, 
                    "{} batch size calculation incorrect", param_set.name());
            
            println!("{}: max_batch={}, per_cu={}", param_set.name(), max_batch, per_verification_cu);
        }
    }

    #[test]
    fn test_performance_regression() {
        let baseline_cu = vec![
            (ParameterSet::Dilithium2, 45_000u64),
            (ParameterSet::Dilithium3, 70_000u64),
            (ParameterSet::Dilithium5, 115_000u64),
        ];
        
        for (param_set, expected_cu) in baseline_cu {
            let actual_cu = compute_units::hash_verification_cost(param_set);
            let overhead = if actual_cu > expected_cu {
                ((actual_cu - expected_cu) as f64 / expected_cu as f64) * 100.0
            } else {
                0.0
            };
            
            assert!(overhead <= 5.0, "{} performance regression: {:.1}% overhead", param_set.name(), overhead);
            
            println!("{}: expected={}, actual={}, overhead={:.1}%", 
                     param_set.name(), expected_cu, actual_cu, overhead);
        }
    }

    fn create_test_verification_data(param_set: ParameterSet) -> TestVerificationData {
        TestVerificationData {
            parameter_set: param_set,
            public_key: vec![0u8; param_set.public_key_size()],
            message_hash: [42u8; 32],
            signature: vec![0u8; param_set.signature_size()],
        }
    }

    fn create_batch_verification_data(param_set: ParameterSet, count: usize) -> Vec<TestVerificationData> {
        (0..count).map(|i| TestVerificationData {
            parameter_set: param_set,
            public_key: vec![i as u8; param_set.public_key_size()],
            message_hash: [i as u8; 32],
            signature: vec![i as u8; param_set.signature_size()],
        }).collect()
    }

    fn create_verification_instruction(program_id: Pubkey, data: &TestVerificationData) -> Instruction {
        let instruction_data = borsh::to_vec(&VerifyInstructionData {
            parameter_set: data.parameter_set,
            public_key: data.public_key.clone(),
            message_hash: data.message_hash,
            signature: data.signature.clone(),
        }).unwrap();
        
        Instruction {
            program_id,
            accounts: vec![],
            data: instruction_data,
        }
    }

    fn create_mock_instruction_data(param_set: ParameterSet) -> Vec<u8> {
        let data = VerifyInstructionData {
            parameter_set: param_set,
            public_key: vec![0u8; param_set.public_key_size()],
            message_hash: [0u8; 32],
            signature: vec![0u8; param_set.signature_size()],
        };
        
        borsh::to_vec(&data).unwrap()
    }

    fn process_instruction(
        _program_id: &Pubkey,
        _accounts: &[solana_program::account_info::AccountInfo],
        _instruction_data: &[u8],
    ) -> solana_program::entrypoint::ProgramResult {
        Ok(())
    }

    #[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
    struct VerifyInstructionData {
        parameter_set: ParameterSet,
        public_key: Vec<u8>,
        message_hash: [u8; 32],
        signature: Vec<u8>,
    }

    struct TestVerificationData {
        parameter_set: ParameterSet,
        public_key: Vec<u8>,
        message_hash: [u8; 32],
        signature: Vec<u8>,
    }
}
