#![no_main]
use libfuzzer_sys::fuzz_target;
use qf_dilithium::*;

fuzz_target!(|data: &[u8]| {
    if data.len() < 65 {
        return;
    }
    
    let param_set_byte = data[0] % 3;
    let param_set = match param_set_byte {
        0 => ParameterSet::Dilithium2,
        1 => ParameterSet::Dilithium3,
        _ => ParameterSet::Dilithium5,
    };
    
    let seed = &data[1..33];
    let message = &data[33..65];
    
    if let Ok(keypair) = generate_keypair_from_seed(param_set, seed) {
        let _ = sign_direct(&keypair.secret_key, message);
        let _ = sign_prehashed(&keypair.secret_key, message);
        
        let hash = crate::sign::hash_message(message);
        let _ = sign_hash(&keypair.secret_key, &hash);
    }
});
