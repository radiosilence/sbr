//! VLESS Vision refuses QUIC Initials on UDP/443 at the engine, through a
//! selector, and carries other UDP/443 such as OpenVPN.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use sbr_engine::sbr_config::Options;
use sbr_engine::sbr_core::Destination;
use sbr_engine::udp::{UdpPacket, UdpWriteBack};
use sbr_engine::{Engine, Settings};
use serde_json::json;
use tokio::sync::mpsc;

struct Back(mpsc::UnboundedSender<SocketAddr>);

impl UdpWriteBack for Back {
    fn write_back(&self, _: &[u8], _: &Destination, _: SocketAddr) -> std::io::Result<()> {
        Ok(())
    }
    fn unreachable(&self, _: &Destination, to: SocketAddr) {
        let _ = self.0.send(to);
    }
}

#[tokio::test]
async fn vision_refuses_only_quic_on_443() {
    // A server that accepts and never answers: a carried session waits in the
    // TLS handshake, a refused one is answered unreachable at once.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = silent.accept().await {
            held.push(s);
        }
    });
    let opts = Options::from_value(json!({
        "outbounds": [
            {"type": "selector", "tag": "sel", "outbounds": ["vision"]},
            {
                "type": "vless", "tag": "vision", "server": "127.0.0.1", "server_port": port,
                "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "flow": "xtls-rprx-vision",
                "tls": {"enabled": true, "server_name": "example.com"},
            },
        ],
    }))
    .unwrap();
    let engine = Arc::new(Engine::new(&opts, &Settings::default()).unwrap());
    let (tx, mut rx) = mpsc::unbounded_channel();
    let back: Arc<dyn UdpWriteBack> = Arc::new(Back(tx));
    let inbound: Arc<str> = "tun".into();
    let dest = Destination::from("192.0.2.1:443".parse::<SocketAddr>().unwrap());
    let send = |source: &str, payload: Vec<u8>| {
        let source = source.parse().unwrap();
        engine.handle_udp(
            &inbound,
            "tun",
            UdpPacket {
                source,
                destination: dest.clone(),
                payload: Bytes::from(payload),
            },
            back.clone(),
        );
        source
    };

    let mut openvpn = vec![0x38];
    openvpn.resize(1200, 0x42);
    send("10.0.0.2:40001", openvpn);
    assert!(
        tokio::time::timeout(Duration::from_millis(500), rx.recv())
            .await
            .is_err(),
        "OpenVPN on UDP/443 was refused"
    );

    let mut initial = vec![0xc3, 0, 0, 0, 1];
    initial.resize(1200, 0);
    let quic = send("10.0.0.2:40002", initial);
    let refused = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await;
    assert_eq!(refused.ok().flatten(), Some(quic), "QUIC on UDP/443 was carried");
}
