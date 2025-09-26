#![no_main]
use libfuzzer_sys::fuzz_target;
use qf_dilithium_bpf::*;

fuzz_target!(|data: &[u8]| {
    if data.len() < 100 {
        return;
    }
    
    let param_set_byte = data[0] % 3;
    let param_set = match param_set_byte {
        0 => ParameterSet::Dilithium2,
        1 => ParameterSet::Dilithium3,
        _ => ParameterSet::Dilithium5,
    };
    
    let pk_size = param_set.public_key_size();
    let sig_size = param_set.signature_size();
    
    if data.len() < 1 + pk_size + sig_size + 32 {
        return;
    }
    
    let pk_bytes = &data[1..1 + pk_size];
    let sig_bytes = &data[1 + pk_size..1 + pk_size + sig_size];
    let message_hash = &data[1 + pk_size + sig_size..1 + pk_size + sig_size + 32];
    
    let _ = verify_signature_hash(pk_bytes, message_hash, sig_bytes, param_set);
});
