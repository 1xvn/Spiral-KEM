// Compare the existing loopback handshakes and identical bounded DATA work.
use serde_json::json;
use spiral_protocol::{
    admission::Admission,
    handshake::{self, frodo, Established, Pin},
    identity::ServerIdentity,
    transport::{self, Transport},
    worker::KemPool,
    Result,
};
use std::{net::Ipv4Addr, path::{Path, PathBuf}, sync::Arc, time::{Duration, Instant}};
use tokio::net::{TcpListener, TcpStream};

const NAME: &str = "spiral-lab.example";
const SERVICE: &str = "spiral-research";
const WARMUP: usize = 30;
const SAMPLES: usize = 300;

struct Config {
    folder: PathBuf,
    pin: Pin,
    identity: Arc<ServerIdentity>,
    pool: KemPool,
}

impl Config {
    async fn opt2(&self, a: TcpStream, b: TcpStream, peer: std::net::IpAddr)
        -> Result<(Established, Established)>
    {
        let admission = Admission::default();
        let lease = admission.acquire(peer)?;
        let client = async {
            let io = Transport::connect(a, transport::client_config(&self.folder.join("ca.pem"))?, NAME).await?;
            handshake::client(io, NAME, SERVICE, self.pin.clone(), &self.pool).await
        };
        let server = async {
            let tls = transport::server_config(&self.folder.join("cert.pem"), &self.folder.join("key.pem"))?;
            let io = Transport::accept(b, tls, NAME).await?;
            handshake::server(io, NAME, SERVICE, self.identity.clone(), &self.pool, lease).await
        };
        tokio::try_join!(client, server)
    }

    async fn frodo(&self, a: TcpStream, b: TcpStream) -> Result<(Established, Established)> {
        let ca = self.folder.join("ca.pem");
        let cert = self.folder.join("cert.pem");
        let key = self.folder.join("key.pem");
        tokio::try_join!(
            frodo::client(a, &ca, NAME, SERVICE, self.pin.clone()),
            frodo::server(b, &cert, &key, NAME, SERVICE, self.identity.clone()),
        )
    }
}

async fn exchange(config: &Config, round: usize, pos: usize, use_frodo: bool) -> Result<()> {
    let label = if use_frodo { "frodo1344-shake" } else { "opt2" };
    println!("{}", json!({"bench":"start","round":round,"impl":label,"position":pos}));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let start = Instant::now();
    let (a, (b, peer)) = tokio::try_join!(TcpStream::connect(listener.local_addr()?), listener.accept())?;
    let tcp = start.elapsed().as_nanos();
    let handshake = Instant::now();
    let (client, server) = if use_frodo { config.frodo(a, b).await? } else { config.opt2(a, b, peer.ip()).await? };
    let tls_spiral = handshake.elapsed().as_nanos();
    let left = client.info();
    let right = server.info();
    assert_eq!(left.transcript, right.transcript);
    assert_eq!(left.binding_hash, right.binding_hash);
    assert_eq!(left.sid, right.sid);
    let mut client = client.start()?;
    let mut server = server.start()?;
    let mut payload = [0x62; 64];
    payload[..8].copy_from_slice(&(round as u64).to_be_bytes());
    let send = Instant::now();
    tokio::try_join!(
        async {
            client.send(&payload).await?;
            let reply = client.receive().await?;
            assert_eq!(reply.as_bytes(), payload);
            Ok::<(), spiral_protocol::Error>(())
        },
        async {
            let received = server.receive().await?;
            assert_eq!(received.as_bytes(), payload);
            server.send(received.as_bytes()).await
        },
    )?;
    let roundtrip = send.elapsed().as_nanos();
    let close = Instant::now();
    tokio::try_join!(client.close(), server.close())?;
    let close_ns = close.elapsed().as_nanos();
    assert_eq!(config.pool.metrics().live_keys, 0);
    println!("{}", json!({
        "bench":"result", "phase":if round < WARMUP {"warmup"} else {"sample"},
        "impl":label, "round":round, "position":pos, "payload_bytes":payload.len(),
        "tcp_ns":tcp, "tls_spiral_ns":tls_spiral, "roundtrip_ns":roundtrip,
        "close_ns":close_ns, "data_matched":true, "authenticated_close":true
    }));
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [fixtures] = args.as_slice() else { return Err(spiral_protocol::Error::Input) };
    let folder = Path::new(fixtures);
    let config = Config {
        folder: folder.to_owned(),
        pin: handshake::load_pin(&folder.join("pin.json"), NAME, SERVICE)?,
        identity: handshake::load_signing_key(&folder.join("auth.bin"))?,
        pool: KemPool::new(1)?,
    };
    for round in 0..(WARMUP + SAMPLES) {
        for pos in 0..2 {
            tokio::time::timeout(Duration::from_secs(10), exchange(&config, round, pos, (round+pos)%2 == 1)).await??;
        }
    }
    config.pool.shutdown().await?;
    config.identity.close()?;
    println!("{}", json!({"bench":"done","warmup":WARMUP,"samples":SAMPLES}));
    Ok(())
}
