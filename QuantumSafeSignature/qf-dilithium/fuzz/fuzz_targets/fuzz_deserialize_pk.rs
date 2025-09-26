#![no_main]
use libfuzzer_sys::fuzz_target;
use qf_dilithium::*;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    
    let param_set_byte = data[0] % 3;
    let param_set = match param_set_byte {
        0 => ParameterSet::Dilithium2,
        1 => ParameterSet::Dilithium3,
        _ => ParameterSet::Dilithium5,
    };
    
    let key_data = &data[1..];
    
    let _ = DilithiumPublicKey::from_bytes(param_set, key_data);
    
    if key_data.len() >= 2 {
        let _ = DilithiumPublicKey::from_hex(param_set, &hex::encode(key_data));
        let _ = DilithiumPublicKey::from_base64(param_set, &base64::encode(key_data));
    }
    
    let _ = DilithiumPublicKey::from_borsh(key_data);
});
