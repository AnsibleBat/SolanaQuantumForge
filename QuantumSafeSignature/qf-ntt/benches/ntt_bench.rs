use criterion::{black_box, criterion_group, criterion_main, Criterion};
use qf_ntt::*;

fn benchmark_ntt(c: &mut Criterion) {
    let mut poly = [1i32; 256];
    
    c.bench_function("ntt", |b| {
        b.iter(|| {
            let mut p = black_box(poly);
            ntt(&mut p);
            black_box(p);
        })
    });
}

fn benchmark_inv_ntt(c: &mut Criterion) {
    let mut poly = [1i32; 256];
    ntt(&mut poly);
    
    c.bench_function("inv_ntt", |b| {
        b.iter(|| {
            let mut p = black_box(poly);
            inv_ntt(&mut p);
            black_box(p);
        })
    });
}

fn benchmark_poly_operations(c: &mut Criterion) {
    let a = [1i32; 256];
    let b = [2i32; 256];
    let mut result = [0i32; 256];
    
    c.bench_function("poly_add", |b| {
        b.iter(|| {
            poly_add(&black_box(a), &black_box(b), &mut result);
            black_box(result);
        })
    });
    
    c.bench_function("poly_sub", |b| {
        b.iter(|| {
            poly_sub(&black_box(a), &black_box(b), &mut result);
            black_box(result);
        })
    });
}

criterion_group!(benches, benchmark_ntt, benchmark_inv_ntt, benchmark_poly_operations);
criterion_main!(benches);
