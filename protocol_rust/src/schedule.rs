#![forbid(unsafe_code)]
use crate::{secret::Secret, wire::RecordProfile, Error, Result};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

// Borrow the original returned PRK slot, avoiding an extra output-array copy.
// The source array remains alive until this guard has wiped it, including unwind.
struct PrkWipe<'a>(&'a mut [u8]);
impl Drop for PrkWipe<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
// Keep the selected hash-state cleanup contract in ordinary release builds too.
// This covers owned hash state/buffers, not output arrays or historical copies.
const _: fn() = || {
    fn require_cleanup<T: zeroize::ZeroizeOnDrop>() {}
    require_cleanup::<Sha256>();
    require_cleanup::<sha2::Sha512>();
};
pub const PID: &[u8] = b"SpiralOPT2-Proto-v0.1";
pub fn digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
pub fn hash_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
fn profile_pid(profile: RecordProfile) -> &'static [u8] {
    match profile {
        RecordProfile::Opt2 => PID,
        #[cfg(feature = "frodo1344-research")]
        RecordProfile::Frodo => b"SpiralKEM-Proto-v2-lab",
    }
}

pub fn domain(label: &[u8]) -> Vec<u8> {
    domain_for(RecordProfile::Opt2, label)
}

pub(crate) fn domain_for(profile: RecordProfile, label: &[u8]) -> Vec<u8> {
    let mut v = profile_pid(profile).to_vec();
    v.push(0);
    v.extend_from_slice(&(label.len() as u16).to_be_bytes());
    v.extend_from_slice(label);
    v
}
pub fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}
#[cfg(test)]
pub fn expand<const N: usize>(root: &[u8], label: &[u8], h: &[u8; 32]) -> Result<Secret<N>> {
    expand_for(RecordProfile::Opt2, root, label, h)
}

fn expand_for<const N: usize>(
    profile: RecordProfile,
    root: &[u8],
    label: &[u8],
    h: &[u8; 32],
) -> Result<Secret<N>> {
    if N == 0 || N > 32 || label.len() > u16::MAX as usize {
        return Err(Error::Input);
    }
    let mut info = Vec::new();
    let pid = profile_pid(profile);
    let (_, version, suite) = profile.parameters();
    info.extend_from_slice(&(pid.len() as u16).to_be_bytes());
    info.extend_from_slice(pid);
    info.extend_from_slice(&version.to_be_bytes());
    info.extend_from_slice(&suite.to_be_bytes());
    info.extend_from_slice(&(label.len() as u16).to_be_bytes());
    info.extend_from_slice(label);
    info.extend_from_slice(&(N as u16).to_be_bytes());
    info.extend_from_slice(h);
    let mut out = Secret::zeros();
    hkdf::Hkdf::<Sha256>::from_prk(root)
        .map_err(|_| Error::Crypto)?
        .expand(&info, out.bytes_mut())
        .map_err(|_| Error::Crypto)?;
    Ok(out)
}
pub struct Schedule {
    profile: RecordProfile,
    pub(crate) prk: Secret<32>,
    pub(crate) sf: Secret<32>,
    pub cf: [u8; 32],
}
pub fn schedule(
    ch: &[u8],
    sh: &[u8],
    ck_header: &[u8],
    ct: &[u8],
    ss: Secret<32>,
) -> Result<Schedule> {
    schedule_for(RecordProfile::Opt2, ch, sh, ck_header, ct, ss)
}

pub(crate) fn schedule_for(
    profile: RecordProfile,
    ch: &[u8],
    sh: &[u8],
    ck_header: &[u8],
    ct: &[u8],
    ss: Secret<32>,
) -> Result<Schedule> {
    let h = hash_parts(&[ch, sh, ck_header, ct]);
    let (mut raw, _) = hkdf::Hkdf::<Sha256>::extract(Some(&h), ss.bytes());
    // Own the returned PRK before any further fallible work; this guard covers
    // this caller slot, while the dependency guards own its private scratch.
    let raw = PrkWipe(raw.as_mut_slice());
    let mut prk = Secret::zeros();
    prk.bytes_mut().copy_from_slice(raw.0);
    drop(raw);
    drop(ss);
    let cf_key = expand_for::<32>(profile, prk.bytes(), b"client-finished", &h)?;
    let sf = expand_for::<32>(profile, prk.bytes(), b"server-finished", &h)?;
    let cf = mac(
        cf_key.bytes(),
        &[&domain_for(profile, b"client-finished"), &h],
    );
    Ok(Schedule {
        profile,
        prk,
        sf,
        cf,
    })
}
pub struct SessionKeys {
    pub sid: [u8; 16],
    pub(crate) c: Secret<32>,
    pub(crate) s: Secret<32>,
    pub(crate) cp: Secret<4>,
    pub(crate) sp: Secret<4>,
    pub transcript: [u8; 32],
}
pub fn finish(
    s: Schedule,
    sid: [u8; 16],
    ch: &[u8],
    sh: &[u8],
    ck: &[u8],
    sf: &[u8],
) -> Result<SessionKeys> {
    let h = hash_parts(&[ch, sh, ck, sf]);
    let master = expand_for::<32>(s.profile, s.prk.bytes(), b"application-master", &h)?;
    let c = expand_for::<32>(s.profile, master.bytes(), b"client-data-key", &h)?;
    let sk = expand_for::<32>(s.profile, master.bytes(), b"server-data-key", &h)?;
    let cp = expand_for::<4>(s.profile, master.bytes(), b"client-nonce-prefix", &h)?;
    let sp = expand_for::<4>(s.profile, master.bytes(), b"server-nonce-prefix", &h)?;
    Ok(SessionKeys {
        sid,
        c,
        s: sk,
        cp,
        sp,
        transcript: h,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn original_key_schedule_vector() {
        // Observe the original live PRK slot on success, Result error and unwind.
        fn exit_with_prk(bytes: &mut [u8], fail: bool) -> Result<()> {
            let _guard = PrkWipe(bytes);
            if fail {
                return Err(Error::Crypto);
            }
            Ok(())
        }
        for fail in [false, true] {
            let mut bytes = [0xa5; 32];
            assert_eq!(exit_with_prk(&mut bytes, fail).is_err(), fail);
            assert_eq!(bytes, [0; 32]);
        }
        let mut bytes = [0xa5; 32];
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = PrkWipe(&mut bytes);
            panic!("injected PRK scope unwind");
        }));
        assert!(unwind.is_err());
        assert_eq!(bytes, [0; 32]);

        // The app's bounded helper is intentionally narrower than generic HKDF.
        assert!(matches!(
            expand::<0>(&[7; 32], b"x", &[0; 32]),
            Err(Error::Input)
        ));
        assert!(matches!(
            expand::<33>(&[7; 32], b"x", &[0; 32]),
            Err(Error::Input)
        ));
        assert!(matches!(
            expand::<32>(&[7; 32], &vec![0; 65536], &[0; 32]),
            Err(Error::Input)
        ));

        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../protocol_v01/tests/fixtures/test_vectors_v0.1.json"
        ))
        .unwrap();
        let f = |n: &str| hex::decode(v["frames"][n].as_str().unwrap()).unwrap();
        let e = |n: &str| hex::decode(v["expected"][n].as_str().unwrap()).unwrap();
        let (ch, sh, ck, sf) = (
            f("client_hello"),
            f("server_hello"),
            f("client_key"),
            f("server_finished"),
        );
        let mut ss = Secret::zeros();
        ss.bytes_mut().copy_from_slice(&e("shared_secret"));
        let s = schedule(&ch, &sh, &ck[..40], &ck[40..1200], ss).unwrap();
        assert_eq!(s.prk.bytes().as_slice(), e("handshake_prk"));
        assert_eq!(s.sf.bytes().as_slice(), e("server_finished_key"));
        assert_eq!(s.cf.as_slice(), e("client_finished"));
        let h0 = hash_parts(&[&ch, &sh, &ck[..1200]]);
        assert_eq!(h0.as_slice(), e("h0"));
        assert_eq!(
            expand_for::<32>(s.profile, s.prk.bytes(), b"client-finished", &h0)
                .unwrap()
                .bytes()
                .as_slice(),
            e("client_finished_key")
        );
        let h1 = hash_parts(&[&ch, &sh, &ck, &sf[..40]]);
        assert_eq!(h1.as_slice(), e("h1"));
        assert_eq!(
            mac(s.sf.bytes(), &[&domain(b"server-finished"), &h1]).as_slice(),
            e("server_finished")
        );
        let sid = hex::decode(v["public"]["session_id"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let k = finish(s, sid, &ch, &sh, &ck, &sf).unwrap();
        assert_eq!(k.c.bytes().as_slice(), e("client_data_key"));
        assert_eq!(k.s.bytes().as_slice(), e("server_data_key"));
        assert_eq!(k.cp.bytes().as_slice(), e("client_nonce_prefix"));
        assert_eq!(k.sp.bytes().as_slice(), e("server_nonce_prefix"));
        assert_eq!(k.transcript.as_slice(), e("h2"));
    }
}
