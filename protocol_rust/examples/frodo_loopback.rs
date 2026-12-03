//! Single-connection, loopback-only exercise of the Frodo research profile.
#![forbid(unsafe_code)]
use serde_json::json;
use spiral_protocol::{
    handshake::{self, frodo},
    Error, Result,
};
use std::{io::Write, net::Ipv4Addr, path::Path, time::Duration};
use tokio::net::{TcpListener, TcpStream};

const NAME: &str = "spiral-lab.example";
const SERVICE: &str = "spiral-research";
const REQUEST: &[u8] = b"frodo loopback request\x00\xff";
const RESPONSE: &[u8] = b"frodo loopback response\x00\x01";

async fn run(args: &[String]) -> Result<()> {
    let (role, established) = match args {
        [role, cert, key, auth] if role == "server" => {
            let signing = handshake::load_signing_key(Path::new(auth))?;
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            println!(
                "{}",
                json!({"listening":listener.local_addr()?.port(),"profile":frodo::SUITE_NAME})
            );
            std::io::stdout().flush()?;
            let (tcp, _) =
                tokio::time::timeout(Duration::from_secs(10), listener.accept()).await??;
            let result = frodo::server(
                tcp,
                Path::new(cert),
                Path::new(key),
                NAME,
                SERVICE,
                signing.clone(),
            )
            .await;
            signing.close()?;
            (role, result?)
        }
        [role, port, ca, pin] if role == "client" => {
            let port: u16 = port.parse().map_err(|_| Error::Input)?;
            let pin = handshake::load_pin(Path::new(pin), NAME, SERVICE)?;
            let tcp = tokio::time::timeout(
                Duration::from_secs(5),
                TcpStream::connect((Ipv4Addr::LOCALHOST, port)),
            )
            .await??;
            (
                role,
                frodo::client(tcp, Path::new(ca), NAME, SERVICE, pin).await?,
            )
        }
        _ => return Err(Error::Input),
    };
    let info = established.info();
    println!(
        "{}",
        json!({
            "event":"established", "role":role, "profile":frodo::SUITE_NAME,
            "transcript_hash":hex::encode(info.transcript),"binding_hash":hex::encode(info.binding_hash)
        })
    );
    let mut session = established.start()?;
    let expected = if role == "client" {
        session.send(REQUEST).await?;
        RESPONSE
    } else {
        REQUEST
    };
    if session.receive().await?.as_bytes() != expected {
        return Err(Error::Authentication);
    }
    println!(
        "{}",
        json!({"event":"data_matched","role":role,"plaintext_bytes":expected.len()})
    );
    if role == "server" {
        session.send(RESPONSE).await?;
    }
    session.close().await?;
    println!(
        "{}",
        json!({"status":"passed","role":role,"profile":frodo::SUITE_NAME,"authenticated_close":true})
    );
    Ok(())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let result = run(&args).await;
    if let Err(error) = result {
        println!(
            "{}",
            json!({"status":"failed","role":args.first(),"profile":frodo::SUITE_NAME,"error":format!("{error:?}")})
        );
    }
    result
}
