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
    
    let sig_data = &data[1..];
    
    let _ = DilithiumSignature::from_bytes(param_set, sig_data);
    
    if sig_data.len() >= 2 {
        let _ = DilithiumSignature::from_hex(param_set, &hex::encode(sig_data));
        let _ = DilithiumSignature::from_base64(param_set, &base64::encode(sig_data));
    }
    
    let _ = DilithiumSignature::from_borsh(sig_data);
});
