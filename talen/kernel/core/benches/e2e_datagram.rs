//! SecureDatagramSession per-packet seal/open cost, the AEAD core shared by
//! the legacy network-key mode and the `require_e2e` data plane.
//!
//! Measures `encrypt_payload` (seal) and `decrypt_payload` (open) at two
//! payload sizes. Packet setup (plaintext template, sealing for open cases)
//! runs in the harness preparation phase and is excluded from the timed
//! region. End-to-end throughput matrices (legacy vs E2E over real NICs)
//! stay in the manual benchmark plan; this bench only pins the per-packet
//! crypto cost that both modes pay.

use std::hint::black_box;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use talen_core::packet::{PacketType, ZCPacket};
use talen_core::tunnel::{SecureDatagramDirection, SecureDatagramSession};

const PAYLOAD_SIZES: [usize; 2] = [1280, 1500];
// SecureDatagramSession cipher strings (EncryptionAlgorithm::from_str):
// "aes-gcm" is the AES-128-GCM family row, "aes-256-gcm" the AES-256 row.
// Legacy network-key mode and the E2E data plane pay identical AEAD cost;
// only the failure-handling options differ.
const ALGORITHMS: [(&str, &str); 2] = [("aes128", "aes-gcm"), ("aes256", "aes-256-gcm")];

fn plaintext_template(len: usize) -> ZCPacket {
    let mut packet = ZCPacket::new_with_payload(&vec![0xa5u8; len]);
    packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    packet
}

fn seal_session(algorithm: &str) -> SecureDatagramSession {
    SecureDatagramSession::new_e2e([0x42u8; 32], 1, 0, algorithm.to_owned())
}

fn bench_seal(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("e2e_datagram_seal");
    for len in PAYLOAD_SIZES {
        group.throughput(Throughput::Bytes(len as u64));
        for (case, algorithm) in ALGORITHMS {
            let session = seal_session(algorithm);
            let template = plaintext_template(len);
            group.bench_function(format!("{case}_{len}b"), |b| {
                b.iter_batched(
                    || template.clone(),
                    |mut packet| {
                        black_box(
                            session
                                .encrypt_payload(SecureDatagramDirection::AToB, &mut packet)
                                .is_ok(),
                        );
                    },
                    BatchSize::LargeInput,
                )
            });
        }
    }
    group.finish();
}

fn bench_open(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("e2e_datagram_open");
    for len in PAYLOAD_SIZES {
        group.throughput(Throughput::Bytes(len as u64));
        for (case, algorithm) in ALGORITHMS {
            let session = seal_session(algorithm);
            let template = plaintext_template(len);
            group.bench_function(format!("{case}_{len}b"), |b| {
                b.iter_batched(
                    || {
                        let mut packet = template.clone();
                        session
                            .encrypt_payload(SecureDatagramDirection::AToB, &mut packet)
                            .expect("setup seal must succeed");
                        packet
                    },
                    |mut packet| {
                        black_box(
                            session
                                .decrypt_payload(SecureDatagramDirection::AToB, &mut packet)
                                .is_ok(),
                        );
                    },
                    BatchSize::LargeInput,
                )
            });
        }
    }
    group.finish();
}

criterion_group!(benches, bench_seal, bench_open);
criterion_main!(benches);
