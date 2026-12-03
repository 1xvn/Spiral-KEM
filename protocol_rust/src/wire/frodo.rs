//! Local SPK2 research codec for one explicitly selected Frodo profile.
//! Decoding verifies structure. The enclosing handshake must authenticate it.
use super::{Header, HEADER};
use crate::{
    frodo_provider::{CIPHERTEXT_BYTES, PUBLIC_KEY_BYTES},
    Error, Result,
};

pub const VERSION: u16 = 2;
pub const SUITE: u16 = 0xf103;
pub const KEM_ID: u16 = 3;
pub const KEM_REVISION: u16 = 1;

const MAGIC: &[u8; 4] = b"SPK2";
pub const PROFILE: [u8; 6] = {
    let [s0, s1] = SUITE.to_be_bytes();
    let [k0, k1] = KEM_ID.to_be_bytes();
    let [r0, r1] = KEM_REVISION.to_be_bytes();
    [s0, s1, k0, k1, r0, r1]
};
const SIGNATURE_BYTES: usize = 64;
const FINISHED_BYTES: usize = 32;
const IDENTITY_BYTES: usize = 32;
const LENGTH_BYTES: usize = 4;
const SH_CHOICE_BYTES: usize = 2 + 1 + 2 * PROFILE.len();
const SH_KEM_OFFSET: usize = SH_CHOICE_BYTES + 2 * IDENTITY_BYTES + LENGTH_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    ServerHello,
    ClientKey,
}

impl Message {
    /// Exact payload length for the configured profile and expected message.
    pub const fn payload_len(self) -> usize {
        match self {
            Self::ServerHello => SH_KEM_OFFSET + PUBLIC_KEY_BYTES + SIGNATURE_BYTES,
            Self::ClientKey => LENGTH_BYTES + CIPHERTEXT_BYTES + FINISHED_BYTES,
        }
    }

    fn position(self) -> (u8, u8, u64) {
        match self {
            Self::ServerHello => (2, 1, 0),
            Self::ClientKey => (3, 0, 1),
        }
    }

    /// Check the fixed header before using the length to read or allocate a body.
    pub fn parse_header(self, raw: &[u8], expected_sid: Option<[u8; 16]>) -> Result<Header> {
        let h = Header::parse_fields(raw, MAGIC, VERSION)?;
        let (kind, role, sequence) = self.position();
        h.expect(Some(kind), role, expected_sid, sequence)?;
        if h.sid == [0; 16] || raw[8..10] != SUITE.to_be_bytes() || h.length != self.payload_len() {
            return Err(Error::Input);
        }
        Ok(h)
    }

    fn start(self, sid: [u8; 16]) -> Result<Vec<u8>> {
        let (kind, role, sequence) = self.position();
        let h = Header {
            kind,
            role,
            sid,
            sequence,
            length: self.payload_len(),
        };
        let raw = h.encode_fields(MAGIC, VERSION, SUITE)?;
        self.parse_header(&raw, Some(sid))?;
        let mut frame = Vec::with_capacity(HEADER + self.payload_len());
        frame.extend_from_slice(&raw);
        Ok(frame)
    }

    fn parse(self, raw: &[u8], sid: Option<[u8; 16]>) -> Result<(Header, &[u8])> {
        let h = self.parse_header(raw.get(..HEADER).ok_or(Error::Input)?, sid)?;
        if raw.len() != HEADER + h.length {
            return Err(Error::Input);
        }
        Ok((h, &raw[HEADER..]))
    }
}

#[derive(Debug)]
pub struct ServerHello<'a> {
    pub sid: [u8; 16],
    pub server_random: &'a [u8; IDENTITY_BYTES],
    pub auth_key_id: &'a [u8; IDENTITY_BYTES],
    pub public_key: &'a [u8; PUBLIC_KEY_BYTES],
    pub signature: &'a [u8; SIGNATURE_BYTES],
    /// Original header (with full payload length) and body before the signature.
    pub signed_prefix: &'a [u8],
}

#[derive(Debug)]
pub struct ClientKey<'a> {
    pub sid: [u8; 16],
    pub ciphertext: &'a [u8; CIPHERTEXT_BYTES],
    pub finished: &'a [u8; FINISHED_BYTES],
    /// Original header and V32(ciphertext), before Finished.
    pub finished_prefix: &'a [u8],
}

pub fn encode_server_hello(
    sid: [u8; 16],
    server_random: &[u8; IDENTITY_BYTES],
    auth_key_id: &[u8; IDENTITY_BYTES],
    pk: &[u8],
    sign: impl FnOnce(&[u8]) -> Result<[u8; SIGNATURE_BYTES]>,
) -> Result<Vec<u8>> {
    if pk.len() != PUBLIC_KEY_BYTES {
        return Err(Error::Input);
    }
    let mut out = Message::ServerHello.start(sid)?;
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.push(1);
    out.extend_from_slice(&PROFILE);
    out.extend_from_slice(&PROFILE);
    out.extend_from_slice(server_random);
    out.extend_from_slice(auth_key_id);
    out.extend_from_slice(&(PUBLIC_KEY_BYTES as u32).to_be_bytes());
    out.extend_from_slice(pk);
    let signature = sign(&out)?;
    out.extend_from_slice(&signature);
    Ok(out)
}

pub fn parse_server_hello(raw: &[u8]) -> Result<ServerHello<'_>> {
    let (h, body) = Message::ServerHello.parse(raw, None)?;
    if body[..2] != VERSION.to_be_bytes()
        || body[2] != 1
        || body[3..9] != PROFILE
        || body[9..SH_CHOICE_BYTES] != PROFILE
        || body[SH_KEM_OFFSET - LENGTH_BYTES..SH_KEM_OFFSET]
            != (PUBLIC_KEY_BYTES as u32).to_be_bytes()
    {
        return Err(Error::Input);
    }
    let (metadata, key_and_signature) = body.split_at(SH_KEM_OFFSET);
    let (pk, signature) = key_and_signature.split_at(PUBLIC_KEY_BYTES);
    Ok(ServerHello {
        sid: h.sid,
        server_random: metadata[SH_CHOICE_BYTES..SH_CHOICE_BYTES + IDENTITY_BYTES]
            .try_into()
            .unwrap(),
        auth_key_id: metadata[SH_CHOICE_BYTES + IDENTITY_BYTES..SH_KEM_OFFSET - LENGTH_BYTES]
            .try_into()
            .unwrap(),
        public_key: pk.try_into().unwrap(),
        signature: signature.try_into().unwrap(),
        signed_prefix: &raw[..raw.len() - SIGNATURE_BYTES],
    })
}

pub fn encode_client_key(
    sid: [u8; 16],
    ct: &[u8],
    finish: impl FnOnce(&[u8]) -> Result<[u8; FINISHED_BYTES]>,
) -> Result<Vec<u8>> {
    if ct.len() != CIPHERTEXT_BYTES {
        return Err(Error::Input);
    }
    let mut out = Message::ClientKey.start(sid)?;
    out.extend_from_slice(&(CIPHERTEXT_BYTES as u32).to_be_bytes());
    out.extend_from_slice(ct);
    let finished = finish(&out)?;
    out.extend_from_slice(&finished);
    Ok(out)
}

pub fn parse_client_key(raw: &[u8], expected_sid: [u8; 16]) -> Result<ClientKey<'_>> {
    let (h, body) = Message::ClientKey.parse(raw, Some(expected_sid))?;
    let (length, rest) = body.split_at(LENGTH_BYTES);
    if length != (CIPHERTEXT_BYTES as u32).to_be_bytes() {
        return Err(Error::Input);
    }
    let (ct, finished) = rest.split_at(CIPHERTEXT_BYTES);
    Ok(ClientKey {
        sid: h.sid,
        ciphertext: ct.try_into().unwrap(),
        finished: finished.try_into().unwrap(),
        finished_prefix: &raw[..raw.len() - FINISHED_BYTES],
    })
}

#[cfg(test)]
mod tests;

/// ClientHello has a single six-byte proposal. ServerFinished has one MAC.
pub(crate) fn control_header(raw: &[u8], kind: u8, sid: [u8; 16]) -> Result<Header> {
    let h = Header::parse_fields(raw, MAGIC, VERSION)?;
    let (role, sequence, suite, lengths) = match kind {
        1 => (0, 0, 0u16, 76..=391),
        4 => (1, 1, SUITE, FINISHED_BYTES..=FINISHED_BYTES),
        _ => return Err(Error::Input),
    };
    h.expect(Some(kind), role, Some(sid), sequence)?;
    if (kind == 1) != (sid == [0; 16])
        || raw[8..10] != suite.to_be_bytes()
        || !lengths.contains(&h.length)
    {
        return Err(Error::Input);
    }
    Ok(h)
}

pub(crate) fn encode_control_header(
    kind: u8,
    sid: [u8; 16],
    length: usize,
) -> Result<[u8; HEADER]> {
    let (role, sequence, suite) = if kind == 1 { (0, 0, 0) } else { (1, 1, SUITE) };
    let raw = Header {
        kind,
        role,
        sid,
        sequence,
        length,
    }
    .encode_fields(MAGIC, VERSION, suite)?;
    control_header(&raw, kind, sid)?;
    Ok(raw)
}
