#![no_main]
use libfuzzer_sys::fuzz_target;
use qf_dilithium_bpf::verify::instruction::*;
use borsh::BorshDeserialize;

fuzz_target!(|data: &[u8]| {
    let _ = VerifySignatureInstruction::try_from_slice(data);
    let _ = BatchVerifyInstruction::try_from_slice(data);
    
    if let Ok(instruction) = VerifySignatureInstruction::try_from_slice(data) {
        let _ = instruction.validate();
        let _ = instruction.execute();
    }
    
    if let Ok(instruction) = BatchVerifyInstruction::try_from_slice(data) {
        let _ = instruction.validate();
        let _ = instruction.execute();
    }
});
