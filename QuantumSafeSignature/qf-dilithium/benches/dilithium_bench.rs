use criterion::{black_box, criterion_group, criterion_main, Criterion};
use qf_dilithium::*;

fn benchmark_keygen(c: &mut Criterion) {
    c.bench_function("keygen_dilithium2", |b| {
        b.iter(|| {
            let keypair = generate_keypair_random(black_box(ParameterSet::Dilithium2)).unwrap();
            black_box(keypair);
        })
    });
    
    c.bench_function("keygen_dilithium3", |b| {
        b.iter(|| {
            let keypair = generate_keypair_random(black_box(ParameterSet::Dilithium3)).unwrap();
            black_box(keypair);
        })
    });
}

fn benchmark_signing(c: &mut Criterion) {
    let keypair2 = generate_keypair_random(ParameterSet::Dilithium2).unwrap();
    let keypair3 = generate_keypair_random(ParameterSet::Dilithium3).unwrap();
    let message = b"benchmark message";
    
    c.bench_function("sign_dilithium2", |b| {
        b.iter(|| {
            let sig = sign_direct(&keypair2.secret_key, black_box(message)).unwrap();
            black_box(sig);
        })
    });
    
    c.bench_function("sign_dilithium3", |b| {
        b.iter(|| {
            let sig = sign_direct(&keypair3.secret_key, black_box(message)).unwrap();
            black_box(sig);
        })
    });
}

fn benchmark_verification(c: &mut Criterion) {
    let keypair2 = generate_keypair_random(ParameterSet::Dilithium2).unwrap();
    let keypair3 = generate_keypair_random(ParameterSet::Dilithium3).unwrap();
    let message = b"benchmark message";
    let sig2 = sign_direct(&keypair2.secret_key, message).unwrap();
    let sig3 = sign_direct(&keypair3.secret_key, message).unwrap();
    
    c.bench_function("verify_dilithium2", |b| {
        b.iter(|| {
            let result = verify_direct(&keypair2.public_key, black_box(message), &sig2).unwrap();
            black_box(result);
        })
    });
    
    c.bench_function("verify_dilithium3", |b| {
        b.iter(|| {
            let result = verify_direct(&keypair3.public_key, black_box(message), &sig3).unwrap();
            black_box(result);
        })
    });
}

criterion_group!(benches, benchmark_keygen, benchmark_signing, benchmark_verification);
criterion_main!(benches);
