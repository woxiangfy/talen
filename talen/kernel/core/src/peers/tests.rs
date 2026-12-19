use std::{
    pin::Pin,
    sync::{Arc, Mutex},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use futures::{SinkExt as _, StreamExt as _};
use hmac::Hmac;
use sha2::Sha256;
use talen_proto::common::{Flags, SecureModeConfig};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::foundation::time::{Duration, timeout};

use crate::{
    config::PeerId,
    foundation::token_bucket::{ArcByteLimiter, ByteLimiter},
    packet::{PacketType, ZCPacket},
    peers::{
        PeerConnectionOrigin, PeerPacketIngress,
        conn::{
            peer_conn::{PeerConn, PeerConnId},
            peer_map::PeerMap,
            peer_session::{PeerSession, PeerSessionStore},
        },
        context::{NetworkIdentity, NetworkSecretDigest, PeerContext},
        create_packet_recv_chan,
        error::Error,
        recv_packet_envelope_from_chan,
        test_support::NoopPeerContext,
    },
    proto::common::TunnelInfo,
    proto::peer_rpc::{
        PeerConnNoiseMsg1Pb, PeerConnNoiseMsg2Pb, PeerConnNoiseMsg3Pb, PeerConnSessionActionPb,
        PeerIdentityType, SecureAuthLevel,
    },
    tunnel::{
        SplitTunnel, Tunnel, TunnelError, ZCPacketSink, ZCPacketStream,
        ring::create_ring_tunnel_pair,
    },
};

struct RejectingRecvLimiter;

impl ByteLimiter for RejectingRecvLimiter {
    fn try_consume(&self, _bytes: u64) -> bool {
        false
    }
}

struct LimitedPeerContext {
    limiter: ArcByteLimiter,
}

impl PeerContext for LimitedPeerContext {
    fn network_identity(&self) -> NetworkIdentity {
        NetworkIdentity::default()
    }

    fn recv_limiter(
        &self,
        _network_name: &str,
        _is_foreign_network: bool,
    ) -> Option<ArcByteLimiter> {
        Some(self.limiter.clone())
    }
}

impl PeerConn {
    #[tracing::instrument]
    async fn do_handshake_as_server(&mut self) -> Result<(), Error> {
        self.do_handshake_as_server_ext(|_, _| Ok(())).await
    }
}

fn secure_mode_config(peer_key: u8) -> crate::proto::common::SecureModeConfig {
    let private = StaticSecret::from([peer_key; 32]);
    let public = PublicKey::from(&private);
    crate::proto::common::SecureModeConfig {
        enabled: true,
        local_private_key: Some(BASE64_STANDARD.encode(private.as_bytes())),
        local_public_key: Some(BASE64_STANDARD.encode(public.as_bytes())),
        strict: false,
    }
}

#[tokio::test]
async fn peer_conn_handshake_over_memory_tunnel() {
    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let client_ctx = Arc::new(NoopPeerContext::default());
    let server_ctx = Arc::new(NoopPeerContext::default());

    let mut client = PeerConn::new(1, client_ctx, client_tunnel, peer_session_store.clone());
    let mut server = PeerConn::new(2, server_ctx, server_tunnel, peer_session_store);

    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );

    client_ret.unwrap();
    server_ret.unwrap();
    assert_eq!(client.get_peer_id(), 2);
    assert_eq!(server.get_peer_id(), 1);
    assert_eq!(
        client.get_conn_info().features,
        ["liveness-echo-v1", "access-card-v1"]
    );
    assert_eq!(
        server.get_conn_info().features,
        ["liveness-echo-v1", "access-card-v1"]
    );
}

#[tokio::test(start_paused = true)]
async fn peer_conn_pingpong_continues_while_a_secure_relay_batch_drains() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures::{SinkExt, StreamExt};

    use crate::tunnel::{Tunnel, TunnelError, wrapper::TunnelWrapper};

    let wrap = |tunnel: Box<dyn Tunnel>, slow: bool, pongs: Arc<AtomicUsize>| {
        let info = tunnel.info();
        let (stream, sink) = tunnel.split();
        let stream = stream.inspect(move |packet| {
            if packet.as_ref().is_ok_and(|packet| {
                packet
                    .peer_manager_header()
                    .is_some_and(|header| header.packet_type == PacketType::Pong as u8)
            }) {
                pongs.fetch_add(1, Ordering::Relaxed);
            }
        });
        let sink = sink.with(move |packet: ZCPacket| async move {
            if slow
                && packet
                    .peer_manager_header()
                    .is_some_and(|header| header.packet_type == PacketType::RpcReq as u8)
            {
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
            Ok::<_, TunnelError>(packet)
        });
        Box::new(TunnelWrapper::new(stream, sink, info)) as Box<dyn Tunnel>
    };
    let pongs = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let mut client = PeerConn::new(
        1,
        Arc::new(NoopPeerContext::default()),
        wrap(client_tunnel, true, pongs[0].clone()),
        Arc::new(PeerSessionStore::new()),
    );
    let mut server = PeerConn::new(
        2,
        Arc::new(NoopPeerContext::default()),
        wrap(server_tunnel, false, pongs[1].clone()),
        Arc::new(PeerSessionStore::new()),
    );
    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );
    client_ret.unwrap();
    server_ret.unwrap();
    let (client_tx, _client_rx) = create_packet_recv_chan();
    let (server_tx, mut server_rx) = create_packet_recv_chan();
    client.start_recv_loop(client_tx).await;
    server.start_recv_loop(server_tx).await;
    client.start_pingpong();
    server.start_pingpong();
    let session = Arc::new(PeerSession::new(
        3,
        [7; 32],
        0,
        0,
        "aes-gcm".to_owned(),
        "aes-gcm".to_owned(),
        None,
    ));
    let endpoint = PeerSession::new(
        1,
        [7; 32],
        0,
        0,
        "aes-gcm".to_owned(),
        "aes-gcm".to_owned(),
        None,
    );
    let destination = 3;
    let packets = (0..207u32)
        .map(|sequence| {
            let mut packet = ZCPacket::new_with_payload(&vec![sequence as u8; 1200]);
            packet.mut_payload()[..4].copy_from_slice(&sequence.to_le_bytes());
            packet.fill_peer_manager_hdr(1, destination, PacketType::RpcReq as u8);
            packet.peer_session = Some(session.clone());
            packet
        })
        .collect();
    client.send_msg(ZCPacket::batch(packets)).await.unwrap();
    timeout(Duration::from_secs(100), async {
        for sequence in 0..207u32 {
            let mut packet = server_rx.recv().await.unwrap();
            assert_eq!(
                packet.peer_manager_header().unwrap().packet_type,
                PacketType::RpcReq as u8
            );
            assert!(packet.peer_manager_header().unwrap().is_encrypted());
            endpoint
                .decrypt_payload(1, destination, &mut packet)
                .unwrap();
            assert_eq!(packet.payload()[..4], sequence.to_le_bytes());
            assert_eq!(packet.payload()[4..], vec![sequence as u8; 1196]);
            if sequence == 100 {
                // Actual native Pongs were received before half of the batch
                // finished; business-packet liveness echoes cannot satisfy this.
                for received in &pongs {
                    assert!(received.load(Ordering::Relaxed) > 0);
                }
            }
            assert!(!client.is_closed());
            assert!(!server.is_closed());
        }
    })
    .await
    .expect("slow RPC batch did not drain while native pingpong was running");
}

#[tokio::test]
async fn peer_conn_handshake_anonymizes_foreign_network_names() {
    for (client_secure, server_secure) in [(false, false), (false, true), (true, true)] {
        for (client_name, expected_reply) in
            [("", "fg-"), ("foreign", "fg-foreign"), ("net", "net")]
        {
            let client_identity = if client_name == "net" {
                NetworkIdentity::new(client_name.to_owned(), "secret".to_owned())
            } else {
                // No name or secret is required to send a valid plaintext request:
                // the client sends a 32-byte all-zero digest without a secret.
                NetworkIdentity::new_credential(client_name.to_owned())
            };
            let mut client_ctx = NoopPeerContext::new(client_identity);
            let mut server_ctx =
                NoopPeerContext::new(NetworkIdentity::new("net".to_owned(), "secret".to_owned()));
            if client_secure {
                client_ctx = client_ctx.with_secure_mode(secure_mode_config(1));
            }
            if server_secure {
                server_ctx = server_ctx.with_secure_mode(secure_mode_config(2));
            }

            let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
            let mut client = PeerConn::new(
                1,
                Arc::new(client_ctx),
                client_tunnel,
                Arc::new(PeerSessionStore::new()),
            );
            let mut server = PeerConn::new(
                2,
                Arc::new(server_ctx),
                server_tunnel,
                Arc::new(PeerSessionStore::new()),
            );
            let (client_ret, server_ret) = timeout(Duration::from_secs(1), async {
                tokio::join!(
                    client.do_handshake_as_client(),
                    server.do_handshake_as_server()
                )
            })
            .await
            .expect("memory tunnel handshake should complete");

            client_ret.unwrap();
            server_ret.unwrap();
            assert_eq!(
                client.get_network_identity().network_name,
                expected_reply,
                "client_name={client_name:?}, client_secure={client_secure}, server_secure={server_secure}",
            );
            assert_eq!(server.get_network_identity().network_name, client_name);
            assert_eq!(
                !client.get_conn_info().noise_remote_static_pubkey.is_empty(),
                client_secure,
            );
        }
    }
}

#[tokio::test]
async fn peer_recv_limit_drops_excess_data_without_blocking_ping() {
    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let client_ctx = Arc::new(NoopPeerContext::default());
    let server_ctx = Arc::new(LimitedPeerContext {
        limiter: Arc::new(RejectingRecvLimiter),
    });

    let mut client = PeerConn::new(1, client_ctx, client_tunnel, peer_session_store.clone());
    let mut server = PeerConn::new(2, server_ctx, server_tunnel, peer_session_store);

    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );
    client_ret.unwrap();
    server_ret.unwrap();

    let (client_tx, _client_rx) = create_packet_recv_chan();
    let (server_tx, mut server_rx) = create_packet_recv_chan();
    client.start_recv_loop(client_tx).await;
    server.start_recv_loop(server_tx).await;

    let client_rx_packets = client.get_stats().rx_packets;

    let mut data = ZCPacket::new_with_payload(b"over limit");
    data.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    client.send_msg(data).await.unwrap();

    let mut ping = ZCPacket::new_with_payload(&[]);
    ping.fill_peer_manager_hdr(1, 2, PacketType::Ping as u8);
    client.send_msg(ping).await.unwrap();

    timeout(Duration::from_secs(1), async {
        while client.get_stats().rx_packets == client_rx_packets {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("receive limiting must not block the following pong");

    assert!(
        timeout(Duration::from_millis(50), server_rx.recv())
            .await
            .is_err(),
        "over-limit data packet should be dropped"
    );
}

#[tokio::test]
async fn peer_conn_noise_handshake_advertises_liveness_echo() {
    fn context(peer_key: u8) -> Arc<NoopPeerContext> {
        Arc::new(
            NoopPeerContext::new(NetworkIdentity {
                network_name: "net".to_owned(),
                network_secret: Some("secret".to_owned()),
                network_secret_digest: None,
            })
            .with_secure_mode(secure_mode_config(peer_key)),
        )
    }

    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let mut client = PeerConn::new(
        1,
        context(1),
        client_tunnel,
        Arc::new(PeerSessionStore::new()),
    );
    let mut server = PeerConn::new(
        2,
        context(2),
        server_tunnel,
        Arc::new(PeerSessionStore::new()),
    );

    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );

    client_ret.unwrap();
    server_ret.unwrap();
    assert_eq!(
        client.get_conn_info().features,
        ["liveness-echo-v1", "access-card-v1", "secure-mode"]
    );
    assert_eq!(
        server.get_conn_info().features,
        ["liveness-echo-v1", "access-card-v1", "secure-mode"]
    );
}

fn network_key_flags() -> Flags {
    Flags {
        enable_encryption: true,
        encryption_algorithm: "aes-gcm".to_owned(),
        ..Default::default()
    }
}

fn secure_fallback_context(peer_key: u8, strict: bool) -> Arc<NoopPeerContext> {
    let mut secure_mode = secure_mode_config(peer_key);
    secure_mode.strict = strict;
    Arc::new(
        NoopPeerContext::new(NetworkIdentity::new("net".to_owned(), "secret".to_owned()))
            .with_flags(network_key_flags())
            .with_secure_mode(secure_mode),
    )
}

fn legacy_fallback_context() -> Arc<NoopPeerContext> {
    Arc::new(
        NoopPeerContext::new(NetworkIdentity::new("net".to_owned(), "secret".to_owned()))
            .with_flags(network_key_flags()),
    )
}

#[tokio::test]
async fn peer_conn_secure_client_falls_back_to_network_key_with_legacy_server() {
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let mut client = PeerConn::new(
        1,
        secure_fallback_context(1, false),
        client_tunnel,
        Arc::new(PeerSessionStore::new()),
    );
    let mut server = PeerConn::new(
        2,
        legacy_fallback_context(),
        server_tunnel,
        Arc::new(PeerSessionStore::new()),
    );

    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );
    client_ret.unwrap();
    server_ret.unwrap();

    assert!(client.get_conn_info().noise_remote_static_pubkey.is_empty());
    assert!(client.is_legacy_fallback_enabled());
    assert!(!server.is_legacy_fallback_enabled());
}

#[tokio::test]
async fn peer_conn_secure_server_falls_back_to_network_key_with_legacy_client() {
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let mut client = PeerConn::new(
        1,
        legacy_fallback_context(),
        client_tunnel,
        Arc::new(PeerSessionStore::new()),
    );
    let mut server = PeerConn::new(
        2,
        secure_fallback_context(2, false),
        server_tunnel,
        Arc::new(PeerSessionStore::new()),
    );

    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );
    client_ret.unwrap();
    server_ret.unwrap();

    assert!(server.get_conn_info().noise_remote_static_pubkey.is_empty());
    assert!(server.is_legacy_fallback_enabled());
    assert!(!client.is_legacy_fallback_enabled());
}

#[tokio::test]
async fn peer_conn_credential_secure_client_does_not_fall_back() {
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let mut client = PeerConn::new(
        1,
        Arc::new(
            NoopPeerContext::new(NetworkIdentity::new_credential("net".to_owned()))
                .with_flags(network_key_flags())
                .with_secure_mode(secure_mode_config(1)),
        ),
        client_tunnel,
        Arc::new(PeerSessionStore::new()),
    );
    let mut server = PeerConn::new(
        2,
        legacy_fallback_context(),
        server_tunnel,
        Arc::new(PeerSessionStore::new()),
    );

    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );
    let err = client_ret.unwrap_err().to_string();
    assert!(err.contains("fallback is not allowed"), "{err}");
    server_ret.unwrap();
}

#[tokio::test]
async fn peer_conn_secure_strict_client_sends_noise_without_legacy_probe() {
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let mut client = PeerConn::new(
        1,
        secure_fallback_context(1, true),
        client_tunnel,
        Arc::new(PeerSessionStore::new()),
    );
    let mut server = PeerConn::new(
        2,
        secure_fallback_context(2, false),
        server_tunnel,
        Arc::new(PeerSessionStore::new()),
    );

    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );
    client_ret.unwrap();
    server_ret.unwrap();
    assert!(!client.get_conn_info().noise_remote_static_pubkey.is_empty());
    assert!(!client.is_legacy_fallback_enabled());
}

#[tokio::test]
async fn peer_conn_secure_strict_server_rejects_legacy_handshake() {
    use crate::proto::peer_rpc::HandshakeRequest;
    use prost::Message;

    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let (_stream, mut sink) = client_tunnel.split();
    let mut server = PeerConn::new(
        2,
        secure_fallback_context(2, true),
        server_tunnel,
        Arc::new(PeerSessionStore::new()),
    );
    let req = HandshakeRequest {
        magic: 0xd1e1a5e1,
        my_peer_id: 1,
        version: 1,
        network_name: "net".to_owned(),
        features: vec![
            "liveness-echo-v1".to_owned(),
            "access-card-v1".to_owned(),
            "secure-mode".to_owned(),
        ],
        network_secret_digest: vec![0; 32],
        ..Default::default()
    };
    let mut packet = ZCPacket::new_with_payload(&req.encode_to_vec());
    packet.fill_peer_manager_hdr(1, PeerId::default(), PacketType::HandShake as u8);
    sink.send(packet).await.unwrap();

    let ret = timeout(Duration::from_secs(1), server.do_handshake_as_server())
        .await
        .unwrap();
    assert!(
        matches!(ret, Err(Error::WaitRespError(ref msg)) if msg.contains("strict")),
        "{ret:?}"
    );
}

#[tokio::test]
async fn peer_conn_handshake_matches_plaintext_secret_identity() {
    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let client_ctx = Arc::new(NoopPeerContext::new(NetworkIdentity {
        network_name: "net".to_string(),
        network_secret: Some("secret".to_string()),
        network_secret_digest: None,
    }));
    let server_ctx = Arc::new(NoopPeerContext::new(NetworkIdentity {
        network_name: "net".to_string(),
        network_secret: Some("secret".to_string()),
        network_secret_digest: None,
    }));

    let mut client = PeerConn::new(1, client_ctx, client_tunnel, peer_session_store.clone());
    let mut server = PeerConn::new(2, server_ctx, server_tunnel, peer_session_store);

    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );

    client_ret.unwrap();
    server_ret.unwrap();
    assert!(client.matches_local_network_secret());
    assert!(server.matches_local_network_secret());
}

/// Supplies the secret digest an initiator puts into Noise msg3, such as the
/// empty digest produced by HMAC digest mode without a network secret.
struct SecretDigestPeerContext {
    inner: NoopPeerContext,
    secret_digest: Vec<u8>,
}

impl PeerContext for SecretDigestPeerContext {
    fn network_identity(&self) -> NetworkIdentity {
        self.inner.network_identity()
    }

    fn flags(&self) -> Flags {
        self.inner.flags()
    }

    fn secure_mode(&self) -> Option<SecureModeConfig> {
        self.inner.secure_mode()
    }

    fn secret_proof(&self, challenge: &[u8]) -> Option<Hmac<Sha256>> {
        self.inner.secret_proof(challenge)
    }

    fn secret_digest(&self, _network_identity: &NetworkIdentity) -> Vec<u8> {
        self.secret_digest.clone()
    }
}

/// Test-only Noise endpoint that speaks the PeerConn handshake over one end of
/// a memory tunnel. It lets tests send msg3 fields a current PeerConn never
/// sends, and read the msg3 a real PeerConn puts on the wire.
struct NoiseTestPeer {
    peer_id: PeerId,
    hs: snow::HandshakeState,
    stream: Pin<Box<dyn ZCPacketStream>>,
    sink: Pin<Box<dyn ZCPacketSink>>,
}

impl NoiseTestPeer {
    fn new(peer_id: PeerId, tunnel: Box<dyn Tunnel>, initiator: bool) -> Self {
        let builder = snow::Builder::new("Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap())
            .prologue(b"easytier-peerconn-noise")
            .unwrap()
            .local_private_key(&[0x11; 32])
            .unwrap();
        let hs = if initiator {
            builder.build_initiator()
        } else {
            builder.build_responder()
        }
        .unwrap();
        let (stream, sink) = tunnel.split();
        Self {
            peer_id,
            hs,
            stream,
            sink,
        }
    }

    async fn send(&mut self, msg: impl prost::Message, packet_type: PacketType, dst: PeerId) {
        let mut noise_msg = vec![0u8; 4096];
        let len = self
            .hs
            .write_message(&msg.encode_to_vec(), &mut noise_msg)
            .unwrap();
        let mut packet = ZCPacket::new_with_payload(&noise_msg[..len]);
        packet.fill_peer_manager_hdr(self.peer_id, dst, packet_type as u8);
        self.sink.send(packet).await.unwrap();
    }

    /// Returns the decoded message and the sender's peer ID.
    async fn recv<Msg: prost::Message + Default>(
        &mut self,
        packet_type: PacketType,
    ) -> (Msg, PeerId) {
        let packet = self.stream.next().await.unwrap().unwrap();
        assert_eq!(
            packet.peer_manager_header().unwrap().packet_type,
            packet_type as u8
        );
        let mut payload = vec![0u8; 4096];
        let len = self
            .hs
            .read_message(packet.payload(), &mut payload)
            .unwrap();
        (
            Msg::decode(&payload[..len]).unwrap(),
            packet.get_src_peer_id().unwrap(),
        )
    }
}

/// Sends msg1 and a msg3 that carries `secret_digest` and no secret proof to a
/// responder in network "net", then returns the responder and its result.
async fn noise_handshake_with_msg3_secret_digest(
    client_network_name: &str,
    secret_digest: Vec<u8>,
) -> (PeerConn, Result<(), Error>) {
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let mut client = NoiseTestPeer::new(1, client_tunnel, true);
    let mut server = PeerConn::new(
        2,
        Arc::new(
            NoopPeerContext::new(NetworkIdentity::new("net".to_owned(), "secret".to_owned()))
                .with_secure_mode(secure_mode_config(2)),
        ),
        server_tunnel,
        Arc::new(PeerSessionStore::new()),
    );

    let a_conn_id = uuid::Uuid::new_v4();
    let initiator = async {
        let msg1 = PeerConnNoiseMsg1Pb {
            version: 1,
            a_network_name: client_network_name.to_owned(),
            a_conn_id: Some(a_conn_id.into()),
            client_encryption_algorithm: "aes-gcm".to_owned(),
            ..Default::default()
        };
        client
            .send(msg1, PacketType::NoiseHandshakeMsg1, PeerId::default())
            .await;
        let (msg2, server_peer_id) = client
            .recv::<PeerConnNoiseMsg2Pb>(PacketType::NoiseHandshakeMsg2)
            .await;
        let msg3 = PeerConnNoiseMsg3Pb {
            a_conn_id_echo: Some(a_conn_id.into()),
            b_conn_id_echo: msg2.b_conn_id,
            secret_proof_32: None,
            secret_digest,
        };
        client
            .send(msg3, PacketType::NoiseHandshakeMsg3, server_peer_id)
            .await;
    };
    let ((), server_ret) = timeout(Duration::from_secs(1), async {
        tokio::join!(initiator, server.do_handshake_as_server())
    })
    .await
    .expect("memory tunnel handshake should complete");

    (server, server_ret)
}

#[tokio::test]
async fn peer_conn_noise_responder_checks_msg3_secret_digest_length() {
    let cases = [
        // Released initiators send an empty digest in HMAC digest mode without
        // a network secret. It keeps the existing "no digest" meaning.
        (Vec::new(), Some(NetworkSecretDigest::default())),
        (vec![7; 32], Some([7; 32])),
        (vec![7; 31], None),
        (vec![7; 33], None),
    ];

    for (msg3_secret_digest, expected_digest) in cases {
        let digest_len = msg3_secret_digest.len();
        let (server, server_ret) =
            noise_handshake_with_msg3_secret_digest("foreign", msg3_secret_digest).await;

        let Some(expected_digest) = expected_digest else {
            let Err(Error::WaitRespError(message)) = server_ret else {
                panic!("responder should reject a {digest_len}-byte digest: {server_ret:?}");
            };
            assert!(
                message.contains("invalid network secret digest length"),
                "unexpected responder error: {message}"
            );
            continue;
        };

        server_ret.unwrap();
        let server_view = server.get_network_identity();
        assert_eq!(server_view.network_name, "foreign");
        assert_eq!(server_view.network_secret_digest, Some(expected_digest));
        assert!(!server.matches_local_network_secret());
        assert_eq!(
            server.get_conn_info().secure_auth_level,
            SecureAuthLevel::EncryptedUnauthenticated as i32
        );
        assert_eq!(
            server.get_peer_identity_type(),
            PeerIdentityType::Credential
        );
    }
}

#[tokio::test]
async fn peer_conn_noise_empty_secret_digest_does_not_bypass_authentication() {
    // Same network, no secret proof and an untrusted static key.
    let (_server, server_ret) = noise_handshake_with_msg3_secret_digest("net", Vec::new()).await;

    let Err(Error::WaitRespError(message)) = server_ret else {
        panic!("responder should reject an unauthenticated peer: {server_ret:?}");
    };
    assert!(
        message.contains("authentication failed"),
        "unexpected responder error: {message}"
    );
}

#[tokio::test]
async fn peer_conn_noise_initiator_sends_zero_digest_without_secret_digest() {
    // HMAC digest mode without a network secret produces an empty digest.
    let mut client_secure_mode = secure_mode_config(1);
    client_secure_mode.strict = true;
    let client_ctx = SecretDigestPeerContext {
        inner: NoopPeerContext::new(NetworkIdentity::new_credential("foreign".to_owned()))
            .with_secure_mode(client_secure_mode),
        secret_digest: Vec::new(),
    };
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let mut client = PeerConn::new(
        1,
        Arc::new(client_ctx),
        client_tunnel,
        Arc::new(PeerSessionStore::new()),
    );
    let mut server = NoiseTestPeer::new(2, server_tunnel, false);

    let responder = async {
        let (msg1, client_peer_id) = server
            .recv::<PeerConnNoiseMsg1Pb>(PacketType::NoiseHandshakeMsg1)
            .await;
        let msg2 = PeerConnNoiseMsg2Pb {
            b_network_name: format!("fg-{}", msg1.a_network_name),
            role_hint: 2,
            action: PeerConnSessionActionPb::Create as i32,
            root_key_32: Some(vec![9; 32]),
            b_conn_id: Some(uuid::Uuid::new_v4().into()),
            a_conn_id_echo: msg1.a_conn_id,
            server_encryption_algorithm: "aes-gcm".to_owned(),
            ..Default::default()
        };
        server
            .send(msg2, PacketType::NoiseHandshakeMsg2, client_peer_id)
            .await;
        server
            .recv::<PeerConnNoiseMsg3Pb>(PacketType::NoiseHandshakeMsg3)
            .await
            .0
    };
    let (client_ret, msg3) = timeout(Duration::from_secs(1), async {
        tokio::join!(client.do_handshake_as_client(), responder)
    })
    .await
    .expect("memory tunnel handshake should complete");

    client_ret.unwrap();
    assert_eq!(msg3.secret_digest, vec![0; 32]);
    assert_eq!(
        client.get_network_identity().network_secret_digest,
        Some(NetworkSecretDigest::default())
    );
}

#[tokio::test]
async fn local_packet_channel_injection_has_no_attached_privilege() {
    let (sender, mut receiver) = create_packet_recv_chan();
    let mut packet = ZCPacket::new_with_payload(b"local");
    packet.fill_peer_manager_hdr(77, 3, PacketType::Data as u8);

    sender.send(packet).await.unwrap();

    let envelope = recv_packet_envelope_from_chan(&mut receiver).await.unwrap();
    let (_, ingress) = envelope.into_parts();
    assert_eq!(ingress, PeerPacketIngress::Local);
    assert!(!ingress.is_attached());
}

#[tokio::test]
async fn peer_map_forwards_packet_over_memory_tunnel() {
    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let client_ctx = Arc::new(NoopPeerContext::default());
    let server_ctx = Arc::new(NoopPeerContext::default());

    let mut client_conn = PeerConn::new(
        1,
        client_ctx.clone(),
        client_tunnel,
        peer_session_store.clone(),
    );
    let mut server_conn = PeerConn::new(2, server_ctx.clone(), server_tunnel, peer_session_store);

    let (client_ret, server_ret) = tokio::join!(
        client_conn.do_handshake_as_client(),
        server_conn.do_handshake_as_server()
    );
    client_ret.unwrap();
    server_ret.unwrap();

    let (client_tx, _client_rx) = create_packet_recv_chan();
    let (server_tx, mut server_rx) = create_packet_recv_chan();
    let client_map = PeerMap::new(client_tx, client_ctx, 1);
    let server_map = PeerMap::new(server_tx, server_ctx, 2);

    client_map.add_new_peer_conn(client_conn).await.unwrap();
    server_map.add_new_peer_conn(server_conn).await.unwrap();

    let mut packet = ZCPacket::new_with_payload(b"hello");
    packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    client_map.send_msg_directly(packet, 2).await.unwrap();

    let received = timeout(Duration::from_secs(1), server_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.payload(), b"hello");
}

#[tokio::test]
async fn peer_channel_uses_admission_origin_instead_of_packet_header() {
    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let client_ctx = Arc::new(NoopPeerContext::default());
    let server_ctx = Arc::new(NoopPeerContext::default());

    let mut client_conn = PeerConn::new(
        1,
        client_ctx.clone(),
        client_tunnel,
        peer_session_store.clone(),
    );
    let mut server_conn = PeerConn::new_with_peer_id_hint_and_origin(
        2,
        server_ctx.clone(),
        server_tunnel,
        None,
        peer_session_store,
        PeerConnectionOrigin::Attached,
    );
    let (client_ret, server_ret) = tokio::join!(
        client_conn.do_handshake_as_client(),
        server_conn.do_handshake_as_server()
    );
    client_ret.unwrap();
    server_ret.unwrap();
    let server_conn_id = server_conn.get_conn_id();

    let (client_tx, _client_rx) = create_packet_recv_chan();
    let (server_tx, mut server_rx) = create_packet_recv_chan();
    let client_map = PeerMap::new(client_tx, client_ctx, 1);
    let server_map = PeerMap::new(server_tx, server_ctx, 2);
    client_map.add_new_peer_conn(client_conn).await.unwrap();
    server_map.add_new_peer_conn(server_conn).await.unwrap();
    assert!(server_map.has_direct_attached_peer(1));

    let mut packet = ZCPacket::new_with_payload(b"forged source");
    packet.fill_peer_manager_hdr(77, 3, PacketType::Data as u8);
    client_map.send_msg_directly(packet, 2).await.unwrap();

    let envelope = timeout(
        Duration::from_secs(1),
        recv_packet_envelope_from_chan(&mut server_rx),
    )
    .await
    .unwrap()
    .unwrap();
    let (received, ingress) = envelope.into_parts();
    assert_eq!(
        received.peer_manager_header().unwrap().from_peer_id.get(),
        77
    );
    assert_eq!(
        ingress,
        PeerPacketIngress::Peer {
            peer_id: 1,
            conn_id: server_conn_id,
            origin: PeerConnectionOrigin::Attached,
        }
    );
}

#[tokio::test]
async fn peer_map_reselects_cached_connection_after_close() {
    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel_a, server_tunnel_a) = create_ring_tunnel_pair();
    let (client_tunnel_b, server_tunnel_b) = create_ring_tunnel_pair();
    let client_ctx = Arc::new(NoopPeerContext::default());
    let server_ctx = Arc::new(NoopPeerContext::default());

    let mut client_conn_a = PeerConn::new(
        1,
        client_ctx.clone(),
        client_tunnel_a,
        peer_session_store.clone(),
    );
    let mut server_conn_a = PeerConn::new(
        2,
        server_ctx.clone(),
        server_tunnel_a,
        peer_session_store.clone(),
    );
    let mut client_conn_b = PeerConn::new(
        1,
        client_ctx.clone(),
        client_tunnel_b,
        peer_session_store.clone(),
    );
    let mut server_conn_b =
        PeerConn::new(2, server_ctx.clone(), server_tunnel_b, peer_session_store);

    let (client_a_ret, server_a_ret, client_b_ret, server_b_ret) = tokio::join!(
        client_conn_a.do_handshake_as_client(),
        server_conn_a.do_handshake_as_server(),
        client_conn_b.do_handshake_as_client(),
        server_conn_b.do_handshake_as_server(),
    );
    client_a_ret.unwrap();
    server_a_ret.unwrap();
    client_b_ret.unwrap();
    server_b_ret.unwrap();

    let (client_tx, _client_rx) = create_packet_recv_chan();
    let (server_tx, mut server_rx) = create_packet_recv_chan();
    let client_map = PeerMap::new(client_tx, client_ctx, 1);
    let server_map = PeerMap::new(server_tx, server_ctx, 2);

    client_map.add_new_peer_conn(client_conn_a).await.unwrap();
    client_map.add_new_peer_conn(client_conn_b).await.unwrap();
    server_map.add_new_peer_conn(server_conn_a).await.unwrap();
    server_map.add_new_peer_conn(server_conn_b).await.unwrap();

    let mut first_packet = ZCPacket::new_with_payload(b"first");
    first_packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    client_map.send_msg_directly(first_packet, 2).await.unwrap();
    let first_received = timeout(Duration::from_secs(1), server_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first_received.payload(), b"first");

    let first_conn_id = client_map.get_peer_default_conn_id(2).await.unwrap();
    assert_ne!(first_conn_id, PeerConnId::default());
    client_map.close_peer_conn(2, &first_conn_id).await.unwrap();
    timeout(Duration::from_secs(1), async {
        while client_map.get_peer_default_conn_id(2).await == Some(first_conn_id) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let mut second_packet = ZCPacket::new_with_payload(b"second");
    second_packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    client_map
        .send_msg_directly(second_packet, 2)
        .await
        .unwrap();
    let second_received = timeout(Duration::from_secs(1), server_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second_received.payload(), b"second");
    assert_ne!(
        client_map.get_peer_default_conn_id(2).await,
        Some(first_conn_id)
    );
}

// ==================== access-card authentication ====================

use crate::config::AccessControlConfig;
use crate::foundation::stats::{CounterHandle, LabelSet, LabelType, MetricName, StatsManager};
use crate::peers::access_card_manager::{
    AccessCardManager, AccessCardStorage, REASON_NO_CARD, encode_card_token,
};

struct TestCardStorage(std::sync::Mutex<Option<String>>);

impl TestCardStorage {
    fn new() -> Arc<Self> {
        Arc::new(Self(std::sync::Mutex::new(None)))
    }
}

impl AccessCardStorage for TestCardStorage {
    fn load(&self) -> anyhow::Result<Option<String>> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn store(&self, serialized: &str) -> anyhow::Result<()> {
        *self.0.lock().unwrap() = Some(serialized.to_owned());
        Ok(())
    }
}

struct CardAuthTestContext {
    policy: Option<AccessControlConfig>,
    manager: Option<Arc<AccessCardManager>>,
    stats: StatsManager,
    /// Every rejection reason passed to `card_auth_reject_counter`, in order.
    reject_reasons: Arc<Mutex<Vec<&'static str>>>,
}

impl Default for CardAuthTestContext {
    fn default() -> Self {
        Self {
            policy: None,
            manager: None,
            stats: StatsManager::new(),
            reject_reasons: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl PeerContext for CardAuthTestContext {
    fn network_identity(&self) -> NetworkIdentity {
        NetworkIdentity::default()
    }

    fn access_control(&self) -> Option<AccessControlConfig> {
        self.policy.clone()
    }

    fn access_card_manager(&self) -> Option<Arc<AccessCardManager>> {
        self.manager.clone()
    }

    fn card_auth_reject_counter(&self, reason: &'static str) -> Option<CounterHandle> {
        self.reject_reasons.lock().unwrap().push(reason);
        Some(self.stats.get_counter(
            MetricName::PeerCardAuthReject,
            LabelSet::new().with_label_type(LabelType::RejectReason(reason)),
        ))
    }
}

fn card_test_manager() -> Arc<AccessCardManager> {
    Arc::new(AccessCardManager::from_storage(TestCardStorage::new()))
}

async fn card_auth_handshake_pair(
    client_ctx: CardAuthTestContext,
    server_ctx: CardAuthTestContext,
) -> (PeerConn, PeerConn) {
    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let mut client = PeerConn::new(
        1,
        Arc::new(client_ctx),
        client_tunnel,
        peer_session_store.clone(),
    );
    let mut server = PeerConn::new(2, Arc::new(server_ctx), server_tunnel, peer_session_store);
    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );
    client_ret.unwrap();
    server_ret.unwrap();
    (client, server)
}

#[tokio::test]
async fn card_auth_succeeds_when_server_requires_card() {
    let server_manager = card_test_manager();
    let client_manager = card_test_manager();
    let token = server_manager.issue_card("device-a", None).unwrap();
    client_manager
        .import_outbound_card(&token.token, None)
        .unwrap();

    let server_ctx = CardAuthTestContext {
        policy: Some(AccessControlConfig {
            require_card: true,
            verify_card_on_outbound: false,
            card_store_file: None,
        }),
        manager: Some(server_manager.clone()),
        ..Default::default()
    };
    let client_ctx = CardAuthTestContext {
        policy: Some(AccessControlConfig::default()),
        manager: Some(client_manager),
        ..Default::default()
    };

    let server_rejects = server_ctx.reject_reasons.clone();
    let (mut client, mut server) = card_auth_handshake_pair(client_ctx, server_ctx).await;
    let (client_ret, server_ret) = tokio::join!(client.run_card_auth(), server.run_card_auth());
    assert_eq!(client_ret.unwrap(), None);
    assert_eq!(server_ret.unwrap().unwrap(), token.card_id);
    // A successful auth records no rejections.
    assert!(server_rejects.lock().unwrap().is_empty());
}

#[tokio::test]
async fn card_auth_mutual_challenge_succeeds() {
    let server_manager = card_test_manager();
    let client_manager = card_test_manager();
    let server_token = server_manager.issue_card("server-issued", None).unwrap();
    let client_token = client_manager.issue_card("client-issued", None).unwrap();
    client_manager
        .import_outbound_card(&server_token.token, None)
        .unwrap();
    server_manager
        .import_outbound_card(&client_token.token, None)
        .unwrap();

    let mutual_policy = || AccessControlConfig {
        require_card: true,
        verify_card_on_outbound: true,
        card_store_file: None,
    };
    let server_ctx = CardAuthTestContext {
        policy: Some(mutual_policy()),
        manager: Some(server_manager.clone()),
        ..Default::default()
    };
    let client_ctx = CardAuthTestContext {
        policy: Some(mutual_policy()),
        manager: Some(client_manager.clone()),
        ..Default::default()
    };

    let (mut client, mut server) = card_auth_handshake_pair(client_ctx, server_ctx).await;
    let (client_ret, server_ret) = tokio::join!(client.run_card_auth(), server.run_card_auth());
    // Each side verified the card issued by the other side.
    assert_eq!(client_ret.unwrap().unwrap(), client_token.card_id);
    assert_eq!(server_ret.unwrap().unwrap(), server_token.card_id);
}

#[tokio::test]
async fn card_auth_rejects_holder_without_card() {
    let server_manager = card_test_manager();
    let _unused = server_manager.issue_card("nobody-holds", None).unwrap();

    let server_ctx = CardAuthTestContext {
        policy: Some(AccessControlConfig {
            require_card: true,
            verify_card_on_outbound: false,
            card_store_file: None,
        }),
        manager: Some(server_manager),
        ..Default::default()
    };
    // Client has policy but no manager: holder side cannot answer at all.
    let client_ctx = CardAuthTestContext {
        policy: Some(AccessControlConfig::default()),
        manager: None,
        ..Default::default()
    };

    let (mut client, mut server) = card_auth_handshake_pair(client_ctx, server_ctx).await;
    // In production the failed conn is closed by admission, which surfaces as
    // a conn-closed error on the server; emulate that by dropping the client.
    let client_ret = client.run_card_auth().await;
    drop(client);
    let server_ret = timeout(Duration::from_secs(3), server.run_card_auth())
        .await
        .unwrap();
    let client_err = client_ret.unwrap_err().to_string();
    let server_err = server_ret.unwrap_err().to_string();
    assert!(
        client_err.contains("card store is not configured"),
        "client error: {client_err}"
    );
    assert!(
        server_err.contains("conn closed during card auth") || server_err.contains(REASON_NO_CARD),
        "server error: {server_err}"
    );
}

#[tokio::test]
async fn card_auth_fails_fast_when_policy_unset_but_server_requires_card() {
    let server_manager = card_test_manager();
    let _token = server_manager.issue_card("nobody-holds", None).unwrap();
    let server_ctx = CardAuthTestContext {
        policy: Some(AccessControlConfig {
            require_card: true,
            verify_card_on_outbound: false,
            card_store_file: None,
        }),
        manager: Some(server_manager),
        ..Default::default()
    };
    // No local `[access_control]` policy and no card store, as on a node that
    // never configured cards connecting to a card-requiring peer.
    let client_ctx = CardAuthTestContext::default();

    let (mut client, mut server) = card_auth_handshake_pair(client_ctx, server_ctx).await;
    let client_ret = client.run_card_auth().await;
    drop(client);
    let server_ret = timeout(Duration::from_secs(3), server.run_card_auth())
        .await
        .unwrap();
    let client_err = client_ret.unwrap_err().to_string();
    assert!(
        client_err.contains("card store is not configured"),
        "client error: {client_err}"
    );
    assert!(
        server_ret.is_err(),
        "server should reject the closed connection"
    );
}

#[tokio::test]
async fn card_auth_skipped_without_policy() {
    let (mut client, mut server) = card_auth_handshake_pair(
        CardAuthTestContext::default(),
        CardAuthTestContext::default(),
    )
    .await;
    let (client_ret, server_ret) = tokio::join!(client.run_card_auth(), server.run_card_auth());
    assert_eq!(client_ret.unwrap(), None);
    assert_eq!(server_ret.unwrap(), None);
}

// ---- lossy-link simulation: transform the holder's card-auth responses in
// flight to exercise the challenger's retry and echo-discard paths ----

use std::sync::atomic::{AtomicUsize, Ordering};

use prost::Message as _;

use crate::proto::peer_rpc::CardAuthResponsePb;

struct TransformCardResponseTunnel {
    info: Option<TunnelInfo>,
    split: std::sync::Mutex<Option<SplitTunnel>>,
}

impl Tunnel for TransformCardResponseTunnel {
    fn split(&self) -> SplitTunnel {
        self.split
            .lock()
            .unwrap()
            .take()
            .expect("split can only be called once")
    }

    fn info(&self) -> Option<TunnelInfo> {
        self.info.clone()
    }
}

struct MpscForwardSink {
    sender: tokio::sync::mpsc::Sender<ZCPacket>,
}

impl futures::Sink<ZCPacket> for MpscForwardSink {
    type Error = TunnelError;

    fn poll_ready(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, item: ZCPacket) -> Result<(), Self::Error> {
        self.get_mut()
            .sender
            .try_send(item)
            .map_err(|_| TunnelError::InternalError("transform tunnel channel closed".to_owned()))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_close(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }
}

fn is_card_auth_response(pkt: &ZCPacket) -> bool {
    pkt.peer_manager_header()
        .is_some_and(|hdr| hdr.packet_type == PacketType::CardAuthResponse as u8)
}

/// Wraps a tunnel so every outgoing `CardAuthResponse` packet passes through
/// `transform`; a `None` return drops the packet. Handshake, challenge and
/// result traffic stays immediate.
fn wrap_transform_card_response(
    tunnel: Box<dyn Tunnel>,
    transform: Arc<dyn Fn(ZCPacket) -> Option<ZCPacket> + Send + Sync>,
) -> Box<dyn Tunnel> {
    let info = tunnel.info();
    let (stream, mut inner_sink) = tunnel.split();
    let (sender, mut receiver) = tokio::sync::mpsc::channel::<ZCPacket>(64);
    tokio::spawn(async move {
        while let Some(pkt) = receiver.recv().await {
            let Some(pkt) = transform(pkt) else {
                continue;
            };
            if inner_sink.feed(pkt).await.is_err() || inner_sink.flush().await.is_err() {
                break;
            }
        }
    });
    Box::new(TransformCardResponseTunnel {
        info,
        split: std::sync::Mutex::new(Some((
            stream,
            Box::pin(MpscForwardSink { sender }) as Pin<Box<dyn ZCPacketSink>>,
        ))),
    })
}

/// The holder's first response is lost and the challenge TTL fires before the
/// challenger gives up: the holder must re-offer the SAME card on the retry
/// (a timeout does not disqualify a card), otherwise a single-card holder
/// answers every retry with an empty response and is rejected.
#[tokio::test]
async fn card_auth_survives_lost_response_with_challenge_retry() {
    let server_manager = card_test_manager();
    let client_manager = card_test_manager();
    let token = server_manager.issue_card("device-a", None).unwrap();
    client_manager
        .import_outbound_card(&token.token, None)
        .unwrap();

    let server_ctx = CardAuthTestContext {
        policy: Some(AccessControlConfig {
            require_card: true,
            verify_card_on_outbound: false,
            card_store_file: None,
        }),
        manager: Some(server_manager.clone()),
        ..Default::default()
    };
    let client_ctx = CardAuthTestContext {
        policy: Some(AccessControlConfig::default()),
        manager: Some(client_manager),
        ..Default::default()
    };

    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let dropped = Arc::new(AtomicUsize::new(0));
    let dropped_for_transform = dropped.clone();
    let client_tunnel = wrap_transform_card_response(
        client_tunnel,
        Arc::new(move |pkt| {
            if is_card_auth_response(&pkt)
                && dropped_for_transform.fetch_add(1, Ordering::SeqCst) == 0
            {
                return None;
            }
            Some(pkt)
        }),
    );
    let server_rejects = server_ctx.reject_reasons.clone();
    let mut client = PeerConn::new(
        1,
        Arc::new(client_ctx),
        client_tunnel,
        peer_session_store.clone(),
    );
    let mut server = PeerConn::new(2, Arc::new(server_ctx), server_tunnel, peer_session_store);
    let (client_hs, server_hs) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );
    client_hs.unwrap();
    server_hs.unwrap();
    server.set_card_challenge_ttl_for_test(Duration::from_millis(200));

    let (client_auth, server_auth) = tokio::join!(client.run_card_auth(), server.run_card_auth());
    assert_eq!(client_auth.unwrap(), None);
    assert_eq!(server_auth.unwrap().unwrap(), token.card_id);
    // First response dropped, the retry response passed through.
    assert_eq!(dropped.load(Ordering::SeqCst), 2);
    // The lost response is counted as one challenger-side timeout rejection.
    assert_eq!(*server_rejects.lock().unwrap(), ["timeout"]);
}

/// A response whose challenge echo does not match the outstanding challenge
/// is discarded without burning an attempt or failing the handshake.
#[tokio::test]
async fn card_auth_discards_response_with_mismatched_challenge_echo() {
    let server_manager = card_test_manager();
    let client_manager = card_test_manager();
    let token = server_manager.issue_card("device-a", None).unwrap();
    client_manager
        .import_outbound_card(&token.token, None)
        .unwrap();

    let server_ctx = CardAuthTestContext {
        policy: Some(AccessControlConfig {
            require_card: true,
            verify_card_on_outbound: false,
            card_store_file: None,
        }),
        manager: Some(server_manager.clone()),
        ..Default::default()
    };
    let client_ctx = CardAuthTestContext {
        policy: Some(AccessControlConfig::default()),
        manager: Some(client_manager),
        ..Default::default()
    };

    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let corrupted = Arc::new(AtomicUsize::new(0));
    let corrupted_for_transform = corrupted.clone();
    let client_tunnel = wrap_transform_card_response(
        client_tunnel,
        Arc::new(move |mut pkt| {
            if is_card_auth_response(&pkt)
                && corrupted_for_transform.fetch_add(1, Ordering::SeqCst) == 0
            {
                let (from_peer_id, to_peer_id, packet_type) = {
                    let hdr = pkt.peer_manager_header().unwrap();
                    (
                        hdr.from_peer_id.get(),
                        hdr.to_peer_id.get(),
                        hdr.packet_type,
                    )
                };
                let mut response = CardAuthResponsePb::decode(pkt.payload()).unwrap();
                response.challenge_echo = vec![0u8; 32];
                pkt = ZCPacket::new_with_payload(&response.encode_to_vec());
                pkt.fill_peer_manager_hdr(from_peer_id, to_peer_id, packet_type);
            }
            Some(pkt)
        }),
    );
    let server_rejects = server_ctx.reject_reasons.clone();
    let mut client = PeerConn::new(
        1,
        Arc::new(client_ctx),
        client_tunnel,
        peer_session_store.clone(),
    );
    let mut server = PeerConn::new(2, Arc::new(server_ctx), server_tunnel, peer_session_store);
    let (client_hs, server_hs) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );
    client_hs.unwrap();
    server_hs.unwrap();
    server.set_card_challenge_ttl_for_test(Duration::from_millis(200));

    // The corrupted-echo response is discarded, the challenger TTL-retries,
    // and the holder's second response (correct echo) completes the auth.
    let (client_auth, server_auth) = tokio::join!(client.run_card_auth(), server.run_card_auth());
    assert_eq!(client_auth.unwrap(), None);
    assert_eq!(server_auth.unwrap().unwrap(), token.card_id);
    // First response corrupted, the retry response passed through untouched.
    assert_eq!(corrupted.load(Ordering::SeqCst), 2);
    // The discarded stale response burns no attempt; only the TTL retry is
    // counted as a timeout rejection.
    assert_eq!(*server_rejects.lock().unwrap(), ["timeout"]);
}

/// A card rejected for its content (`invalid_proof`) advances the holder to
/// the next card, unlike timeout retries which re-offer the same card.
#[tokio::test]
async fn card_auth_invalid_proof_advances_to_next_card() {
    let server_manager = card_test_manager();
    let client_manager = card_test_manager();
    let issuer_id = server_manager.issuer_id();
    let now = crate::peers::access_card_manager::current_unix_timestamp();
    let wrong_card = server_manager
        .issue_card("wrong-secret", Some(now + 200))
        .unwrap();
    let good_card = server_manager.issue_card("good", Some(now + 100)).unwrap();
    // Prefer the wrong card first by giving it a later expiry hint; import
    // timestamps have one-second precision and cannot order imports reliably.
    client_manager
        .import_outbound_card(&good_card.token, None)
        .unwrap();
    client_manager
        .import_outbound_card(
            &encode_card_token(issuer_id, wrong_card.card_id, &[9u8; 32], Some(now + 200)),
            None,
        )
        .unwrap();

    let server_ctx = CardAuthTestContext {
        policy: Some(AccessControlConfig {
            require_card: true,
            verify_card_on_outbound: false,
            card_store_file: None,
        }),
        manager: Some(server_manager.clone()),
        ..Default::default()
    };
    let client_ctx = CardAuthTestContext {
        policy: Some(AccessControlConfig::default()),
        manager: Some(client_manager),
        ..Default::default()
    };

    let server_rejects = server_ctx.reject_reasons.clone();
    let (mut client, mut server) = card_auth_handshake_pair(client_ctx, server_ctx).await;
    let (client_ret, server_ret) = tokio::join!(client.run_card_auth(), server.run_card_auth());
    assert_eq!(client_ret.unwrap(), None);
    assert_eq!(server_ret.unwrap().unwrap(), good_card.card_id);
    // The wrong card produced exactly one invalid_proof rejection.
    assert_eq!(*server_rejects.lock().unwrap(), ["invalid_proof"]);
}
