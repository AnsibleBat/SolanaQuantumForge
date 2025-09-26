#![no_main]
use libfuzzer_sys::fuzz_target;
use qf_dilithium_bpf::*;

fuzz_target!(|data: &[u8]| {
    if data.len() < 200 {
        return;
    }
    
    let batch_size = (data[0] % 5) + 1;
    let mut verifications = Vec::new();
    let mut offset = 1;
    
    for i in 0..batch_size {
        if offset + 100 > data.len() {
            break;
        }
        
        let param_set_byte = data[offset] % 3;
        let param_set = match param_set_byte {
            0 => ParameterSet::Dilithium2,
            1 => ParameterSet::Dilithium3,
            _ => ParameterSet::Dilithium5,
        };
        
        let pk_size = param_set.public_key_size();
        let sig_size = param_set.signature_size();
        
        if offset + 1 + pk_size + sig_size + 32 > data.len() {
            break;
        }
        
        let pk_bytes = &data[offset + 1..offset + 1 + pk_size];
        let sig_bytes = &data[offset + 1 + pk_size..offset + 1 + pk_size + sig_size];
        let message_hash = &data[offset + 1 + pk_size + sig_size..offset + 1 + pk_size + sig_size + 32];
        
        verifications.push((param_set, pk_bytes, message_hash, sig_bytes));
        offset += 1 + pk_size + sig_size + 32;
    }
    
    if !verifications.is_empty() {
        let _ = batch_verify_signatures(&verifications, 1_400_000);
    }
});
