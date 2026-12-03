//! Loopback-only authenticated handshake for the opt-in single Frodo profile.
use super::{equal, random, v32, validate_identity, Established, Pin, SessionId};
use crate::{
    frodo_provider::FrodoProvider,
    identity::ServerIdentity,
    schedule::{self, Schedule},
    transport::{FrameIo, Transport, FRODO_ALPN},
    wire::{frodo as wire, RecordProfile, HEADER},
    Error, Result,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::json;
use std::{
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpStream;

const PROFILE: RecordProfile = RecordProfile::Frodo;
pub const SUITE_NAME: &str = "0xF103";

fn report(direction: &str, message: &str, raw: &[u8], validation: &str) {
    println!(
        "{}",
        json!({
            "event":"handshake_frame", "profile":SUITE_NAME, "direction":direction,
            "message":message, "frame_bytes":raw.len(), "payload_bytes":raw.len() - HEADER,
            "validation":validation,
        })
    );
}

fn tls_report(io: &Transport, side: &str) {
    println!(
        "{}",
        json!({
            "event":"tls", "role":side, "version":"TLS1.3",
            "alpn":std::str::from_utf8(FRODO_ALPN).expect("ASCII ALPN"),
            "name":io.name(), "binding_hash":hex::encode(io.binding_hash()),
            "name_validation":if side == "client" {"WebPKI_and_exact_DNS_SAN"} else {"SNI_match"},
        "ca_verified":(side == "client").then_some(true),
        })
    );
}

fn ensure_loopback(stream: &TcpStream) -> Result<()> {
    if !stream.local_addr()?.ip().is_loopback() || !stream.peer_addr()?.ip().is_loopback() {
        return Err(Error::Input);
    }
    Ok(())
}

fn hello_body(name: &str, service: &str, binding: &[u8; 32], nonce: [u8; 32]) -> Result<Vec<u8>> {
    validate_identity(name, service)?;
    let mut body = nonce.to_vec();
    body.extend_from_slice(binding);
    body.push(1);
    body.extend_from_slice(&wire::PROFILE);
    body.extend_from_slice(&(name.len() as u16).to_be_bytes());
    body.extend_from_slice(name.as_bytes());
    body.push(service.len() as u8);
    body.extend_from_slice(service.as_bytes());
    Ok(body)
}

fn signature_input(ch: &[u8], prefix: &[u8]) -> Vec<u8> {
    let mut input = schedule::domain_for(PROFILE, b"server-signature");
    input.extend_from_slice(&v32(ch));
    input.extend_from_slice(&v32(prefix));
    input
}

fn derive(
    ch: &[u8],
    sh: &[u8],
    ck_prefix: &[u8],
    ss: crate::secret::Secret<32>,
) -> Result<Schedule> {
    schedule::schedule_for(
        PROFILE,
        ch,
        sh,
        &ck_prefix[..HEADER],
        &ck_prefix[HEADER..],
        ss,
    )
}

fn server_finished(stage: &Schedule, ch: &[u8], sh: &[u8], ck: &[u8], header: &[u8]) -> [u8; 32] {
    let h1 = schedule::hash_parts(&[ch, sh, ck, header]);
    schedule::mac(
        stage.sf.bytes(),
        &[&schedule::domain_for(PROFILE, b"server-finished"), &h1],
    )
}

/// Opens a research connection using a locally configured CA, DNS identity and pin.
pub async fn client(
    stream: TcpStream,
    ca: &Path,
    name: &str,
    service: &str,
    pin: Pin,
) -> Result<Established> {
    ensure_loopback(&stream)?;
    validate_identity(name, service)?;
    let io = Transport::connect_frodo(stream, ca, name).await?;
    tls_report(&io, "client");
    let service = service.to_owned();
    let rt = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        FrodoProvider::run(move |provider| rt.block_on(client_inner(io, &service, &pin, provider)))
    })
    .await
    .map_err(|_| Error::Internal)?
}

/// Accepts a single research connection on loopback.
pub async fn server(
    stream: TcpStream,
    cert: &Path,
    key: &Path,
    name: &str,
    service: &str,
    signing: Arc<ServerIdentity>,
) -> Result<Established> {
    ensure_loopback(&stream)?;
    validate_identity(name, service)?;
    let io = Transport::accept_frodo(stream, cert, key, name).await?;
    tls_report(&io, "server");
    let service = service.to_owned();
    let rt = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        FrodoProvider::run(move |provider| {
            rt.block_on(server_inner(io, &service, &signing, provider))
        })
    })
    .await
    .map_err(|_| Error::Internal)?
}

async fn client_inner(
    mut io: Transport,
    service: &str,
    pin: &Pin,
    provider: &FrodoProvider,
) -> Result<Established> {
    let end = io.deadline();
    let body = hello_body(io.name(), service, &io.binding(), random()?)?;
    let mut ch = wire::encode_control_header(1, [0; 16], body.len())?.to_vec();
    ch.extend_from_slice(&body);
    io.send_frame(&ch, end).await?;
    report("tx", "ClientHello", &ch, "exporter_included");

    let sh = io
        .receive_frame(end, |raw| {
            wire::Message::ServerHello.parse_header(raw, None)
        })
        .await?;
    let hello = wire::parse_server_hello(&sh)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Internal)?
        .as_secs();
    if pin.revoked
        || !(pin.not_before <= now && now < pin.not_after)
        || !equal(hello.auth_key_id, &schedule::digest(&pin.public_key))
    {
        return Err(Error::Authentication);
    }
    let key = VerifyingKey::from_bytes(&pin.public_key).map_err(|_| Error::Authentication)?;
    key.verify_strict(
        &signature_input(&ch, hello.signed_prefix),
        &Signature::from_bytes(hello.signature),
    )
    .map_err(|_| Error::Authentication)?;
    report("rx", "ServerHello", &sh, "profile_and_signature_verified");

    let (ct, ss) = provider.encapsulate(hello.public_key)?;
    let mut stage = None;
    let ck = wire::encode_client_key(hello.sid, ct.as_slice(), |prefix| {
        let next = derive(&ch, &sh, prefix, ss)?;
        let cf = next.cf;
        stage = Some(next);
        Ok(cf)
    })?;
    let stage = stage.ok_or(Error::Internal)?;
    io.send_frame(&ck, end).await?;
    report("tx", "ClientKey", &ck, "finished_generated");

    let sf = io
        .receive_frame(end, |raw| wire::control_header(raw, 4, hello.sid))
        .await?;
    if !equal(
        &server_finished(&stage, &ch, &sh, &ck, &sf[..HEADER]),
        &sf[HEADER..],
    ) {
        return Err(Error::Authentication);
    }
    report("rx", "ServerFinished", &sf, "finished_verified");
    let keys = schedule::finish(stage, hello.sid, &ch, &sh, &ck, &sf)?;
    Ok(Established {
        io,
        keys,
        role: 0,
        lease: None,
        id: None,
    })
}

async fn server_inner(
    mut io: Transport,
    service: &str,
    signing: &ServerIdentity,
    provider: &FrodoProvider,
) -> Result<Established> {
    let end = io.deadline();
    let ch = io
        .receive_frame(end, |raw| wire::control_header(raw, 1, [0; 16]))
        .await?;
    let expected = hello_body(io.name(), service, &io.binding(), [0; 32])?;
    if ch[HEADER..].len() != expected.len() || ch[HEADER + 64..HEADER + 71] != expected[64..71] {
        return Err(Error::Input);
    }
    if !equal(&ch[HEADER + 32..], &expected[32..]) {
        return Err(Error::Authentication);
    }
    report("rx", "ClientHello", &ch, "profile_and_exporter_verified");

    let id = SessionId::reserve()?;
    let (pk, key) = provider.generate()?;
    let sh = wire::encode_server_hello(
        id.0,
        &random()?,
        &schedule::digest(&signing.public_key()),
        pk.as_slice(),
        |prefix| Ok(signing.sign(&signature_input(&ch, prefix))?.to_bytes()),
    )?;
    io.send_frame(&sh, end).await?;
    report("tx", "ServerHello", &sh, "profile_selected_and_signed");

    let ck = io
        .receive_frame(end, |raw| {
            wire::Message::ClientKey.parse_header(raw, Some(id.0))
        })
        .await?;
    let client = wire::parse_client_key(&ck, id.0)?;
    let ss = key.decapsulate_once(client.ciphertext)?;
    let stage = derive(&ch, &sh, client.finished_prefix, ss)?;
    if !equal(&stage.cf, client.finished) {
        return Err(Error::Authentication);
    }
    report("rx", "ClientKey", &ck, "finished_verified");

    let head = wire::encode_control_header(4, id.0, 32)?;
    let mut sf = head.to_vec();
    sf.extend_from_slice(&server_finished(&stage, &ch, &sh, &ck, &head));
    io.send_frame(&sf, end).await?;
    report("tx", "ServerFinished", &sf, "finished_generated");
    let keys = schedule::finish(stage, id.0, &ch, &sh, &ck, &sf)?;
    Ok(Established {
        io,
        keys,
        role: 1,
        lease: None,
        id: Some(id),
    })
}
