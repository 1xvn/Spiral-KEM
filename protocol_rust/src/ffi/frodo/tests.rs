use super::*;
use aes::{
    cipher::{Block, BlockEncrypt, KeyInit},
    Aes256,
};
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};
use zeroize::Zeroizing;

const VECTOR_SHA256: &str = "05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd";

static_assertions::assert_not_impl_any!(FrodoKey: Clone, Copy, Send, Sync);

thread_local! {
    static CALLS: Cell<usize> = const { Cell::new(0) };
    static RANDOM: RefCell<Option<TestRandom>> = const { RefCell::new(None) };
}

enum TestRandom {
    Kat(KatDrbg),
    Fail,
}

// AES-256 CTR_DRBG as used by the upstream KAT runner in tests/rng.c.
// This state and the selector exist only in the Rust unit test binary.
struct KatDrbg {
    key: Zeroizing<[u8; 32]>,
    counter: u128,
}

impl Drop for KatDrbg {
    fn drop(&mut self) {
        self.counter.zeroize();
    }
}

impl KatDrbg {
    fn new(seed: &[u8; 48]) -> Self {
        let mut drbg = Self {
            key: Zeroizing::new([0; 32]),
            counter: 0,
        };
        drbg.update(Some(seed));
        drbg
    }

    fn blocks(&mut self, output: &mut [u8]) {
        let cipher = Aes256::new((&*self.key).into());
        for chunk in output.chunks_mut(16) {
            self.counter = self.counter.wrapping_add(1);
            let mut block: Block<Aes256> = self.counter.to_be_bytes().into();
            cipher.encrypt_block(&mut block);
            chunk.copy_from_slice(&block[..chunk.len()]);
            block.as_mut_slice().zeroize();
        }
    }

    fn update(&mut self, seed: Option<&[u8; 48]>) {
        let mut state = Zeroizing::new([0; 48]);
        self.blocks(&mut *state);
        if let Some(seed) = seed {
            for (out, byte) in state.iter_mut().zip(seed) {
                *out ^= byte;
            }
        }
        self.key.copy_from_slice(&state[..32]);
        self.counter = u128::from_be_bytes(state[32..].try_into().unwrap());
    }

    fn fill(&mut self, output: &mut [u8]) {
        self.blocks(output);
        self.update(None);
    }
}

pub(super) fn call_count() -> usize {
    CALLS.get()
}

pub(super) fn record_call() {
    CALLS.set(CALLS.get() + 1);
}

pub(super) fn random_override(output: &mut [u8]) -> Option<c_int> {
    RANDOM.with_borrow_mut(|state| match state.as_mut() {
        Some(TestRandom::Kat(drbg)) => {
            drbg.fill(output);
            Some(0)
        }
        Some(TestRandom::Fail) => Some(1),
        None => None,
    })
}

struct Vector {
    seed: Zeroizing<[u8; 48]>,
    pk: Vec<u8>,
    sk: Zeroizing<Vec<u8>>,
    ct: Vec<u8>,
    ss: Zeroizing<[u8; 32]>,
}

fn vectors() -> Vec<Vector> {
    let path =
        PathBuf::from(std::env::var_os("SPIRAL_FRODO_SOURCE").expect("set SPIRAL_FRODO_SOURCE"))
            .join("FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp");
    let source = Zeroizing::new(std::fs::read_to_string(path).expect("read official KAT vector"));
    assert_eq!(
        hex::encode(Sha256::digest(source.as_bytes())),
        VECTOR_SHA256
    );
    let mut lines = source.lines().filter(|line| !line.trim().is_empty());
    assert_eq!(lines.next(), Some("# FrodoKEM-1344-SHAKE"));
    let mut vectors = Vec::new();
    for count in 0..100 {
        assert_eq!(lines.next(), Some(format!("count = {count}").as_str()));
        let mut field = |name: &str, length| {
            let value = lines
                .next()
                .and_then(|line| line.strip_prefix(name))
                .expect("KAT field");
            assert_eq!(value.len(), 2 * length, "count={count}, field={name}");
            hex::decode(value).expect("valid KAT hex")
        };
        vectors.push(Vector {
            seed: Zeroizing::new(field("seed = ", 48).try_into().unwrap()),
            pk: field("pk = ", PUBLIC_KEY_BYTES),
            sk: Zeroizing::new(field("sk = ", SECRET_KEY_BYTES)),
            ct: field("ct = ", CIPHERTEXT_BYTES),
            ss: Zeroizing::new(field("ss = ", SHARED_SECRET_BYTES).try_into().unwrap()),
        });
    }
    assert!(lines.next().is_none(), "extra KAT data");
    vectors
}

fn compare_record(provider: &FrodoProvider, v: Vector) -> std::result::Result<(), &'static str> {
    RANDOM.set(Some(TestRandom::Kat(KatDrbg::new(&v.seed))));
    let (pk, mut key) = provider.generate().map_err(|_| "keygen")?;
    if pk.as_slice() != v.pk {
        return Err("keygen.pk");
    }
    if key.bytes.bytes().as_slice() != v.sk.as_slice() {
        return Err("keygen.sk");
    }
    let (ct, ss) = provider.encapsulate(pk.as_slice()).map_err(|_| "encaps")?;
    if ct.as_slice() != v.ct {
        return Err("encaps.ct");
    }
    if ss.bytes() != &*v.ss {
        return Err("encaps.ss");
    }
    let witness = Arc::new(AtomicUsize::new(0));
    key.bytes.watch_wipe(witness.clone());
    let ss = key.decapsulate_once(ct.as_slice()).map_err(|_| "decaps")?;
    if ss.bytes() != &*v.ss {
        return Err("decaps.ss");
    }
    if witness.load(Ordering::SeqCst) != 1 {
        return Err("decaps.wipe");
    }
    Ok(())
}

#[test]
fn official_kat() {
    let vectors = vectors();
    let failures = FrodoProvider::run(move |provider| {
        let mut failures = 0;
        for (count, vector) in vectors.into_iter().enumerate() {
            match compare_record(provider, vector) {
                Ok(()) => println!(r#"{{"count":{count},"match":true,"failure_stage":null}}"#),
                Err(stage) => {
                    println!(r#"{{"count":{count},"match":false,"failure_stage":"{stage}"}}"#);
                    failures += 1;
                }
            }
        }
        Ok(failures)
    })
    .unwrap();
    assert_eq!(failures, 0, "official KAT mismatches");
}

#[test]
fn rejects_wrong_lengths_before_c_and_wipes_consumed_key() {
    FrodoProvider::run(|provider| {
        for length in [0, PUBLIC_KEY_BYTES - 1, PUBLIC_KEY_BYTES + 1] {
            let calls = CALLS.get();
            assert!(matches!(
                provider.encapsulate(&vec![0; length]),
                Err(Error::Input)
            ));
            assert_eq!(CALLS.get(), calls);
        }
        for length in [0, CIPHERTEXT_BYTES - 1, CIPHERTEXT_BYTES + 1] {
            let (_, mut key) = provider.generate()?;
            let witness = Arc::new(AtomicUsize::new(0));
            key.bytes.watch_wipe(witness.clone());
            let calls = CALLS.get();
            assert!(matches!(
                key.decapsulate_once(&vec![0; length]),
                Err(Error::Input)
            ));
            assert_eq!(CALLS.get(), calls);
            assert_eq!(witness.load(Ordering::SeqCst), 1);
        }
        Ok(())
    })
    .unwrap();
}

#[test]
fn os_entropy_roundtrip_and_entropy_failure() {
    FrodoProvider::run(|provider| {
        let (pk, key) = provider.generate()?;
        let (ct, ss) = provider.encapsulate(pk.as_slice())?;
        assert!(key.decapsulate_once(ct.as_slice())?.bytes() == ss.bytes());
        RANDOM.set(Some(TestRandom::Fail));
        assert!(matches!(provider.generate(), Err(Error::Crypto)));
        assert!(matches!(
            provider.encapsulate(pk.as_slice()),
            Err(Error::Crypto)
        ));
        Ok(())
    })
    .unwrap();
}
