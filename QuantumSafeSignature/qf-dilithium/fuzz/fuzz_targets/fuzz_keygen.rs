#![no_main]
use libfuzzer_sys::fuzz_target;
use qf_dilithium::*;

fuzz_target!(|data: &[u8]| {
    if data.len() < 33 {
        return;
    }
    
    let param_set_byte = data[0] % 3;
    let param_set = match param_set_byte {
        0 => ParameterSet::Dilithium2,
        1 => ParameterSet::Dilithium3,
        _ => ParameterSet::Dilithium5,
    };
    
    let seed = &data[1..33];
    
    let _ = generate_keypair_from_seed(param_set, seed);
    
    if data.len() >= 37 {
        let path = [
            u32::from_le_bytes([data[33], data[34], data[35], data[36]]),
        ];
        let _ = derive_keypair(param_set, seed, &path);
    }
});
