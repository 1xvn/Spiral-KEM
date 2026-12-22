//! One diagnostic ELF with two loopback paths. Not a production target.
#![forbid(unsafe_code)]
use spiral_protocol::{
    admission::Admission,
    handshake,
    transport::{self, Transport},
    worker::KemPool,
    Result,
};
use std::{io::Write, path::PathBuf};
use tokio::net::TcpListener;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<()> {
    let dir = PathBuf::from(std::env::args_os().nth(1).unwrap());
    let mode = std::env::args().nth(2).unwrap();
    assert!(mode == "tls" || mode == "spiral");
    let cfg = transport::server_config(&dir.join("cert.pem"), &dir.join("key.pem"))?;
    let signing = handshake::load_signing_key(&dir.join("auth.bin"))?;
    let pool = KemPool::new(2)?;
    let gate = Admission::default();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    println!("{}", listener.local_addr()?.port());
    std::io::stdout().flush()?;
    let (socket, peer) = listener.accept().await?;
    drop(listener);
    let lease = gate.acquire(peer.ip())?;
    let identity = signing.clone();
    let workers = pool.clone();
    let spiral = mode == "spiral";
    tokio::spawn(async move {
        let name = "spiral-lab.example";
        eprintln!("PHASE TLS");
        let io = Transport::accept(socket, cfg, name).await?;
        eprintln!("PHASE setup");
        if spiral {
            let ready = handshake::server(io, name, "spiral-research", identity, &workers, lease).await?;
            let mut session = ready.start()?;
            let value = session.receive().await?;
            assert_eq!(value.as_bytes().len(), 64);
            session.send(value.as_bytes()).await?;
            session.close().await?;
        } else {
            transport::control(io).await?;
            drop(lease);
        }
        Ok::<(), spiral_protocol::Error>(())
    })
    .await
    .unwrap()?;
    eprintln!("PHASE joined");
    signing.close()?;
    pool.shutdown().await?;
    assert!(signing.is_closed()?);
    assert_eq!(gate.counts()?, (0, 0));
    assert_eq!(pool.metrics().live_keys, 0);
    assert_eq!(pool.metrics().executed != 0, spiral);
    println!("complete {mode} active=0 pending=0 live_keys=0");
    Ok(())
}
