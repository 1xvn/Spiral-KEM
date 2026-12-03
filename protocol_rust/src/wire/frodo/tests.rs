use super::*;
use crate::frodo_provider::{self, FrodoProvider};
use sha2::{Digest, Sha256};
use std::{cell::Cell, path::PathBuf};

const SID: [u8; 16] = [0x17; 16];
const SERVER_RANDOM: [u8; 32] = [0x31; 32];
const AUTH_KEY_ID: [u8; 32] = [0x42; 32];
const SIG: [u8; 64] = [0x53; 64];
const CF: [u8; 32] = [0x64; 32];

fn official_objects() -> (Vec<u8>, Vec<u8>) {
    let upstream =
        PathBuf::from(std::env::var_os("SPIRAL_FRODO_SOURCE").expect("set upstream path"));
    let source =
        std::fs::read(upstream.join("FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp")).expect("public KAT");
    assert_eq!(
        hex::encode(Sha256::digest(&source)),
        "05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd"
    );
    let source = std::str::from_utf8(&source).unwrap();
    let mut lines = source.lines().skip_while(|line| *line != "count = 0");
    assert_eq!(lines.next(), Some("count = 0"));
    let lines: Vec<_> = lines.take_while(|line| !line.is_empty()).collect();
    let field = |name| {
        hex::decode(
            lines
                .iter()
                .find_map(|line| line.strip_prefix(name))
                .unwrap(),
        )
        .unwrap()
    };
    (field("pk = "), field("ct = "))
}

// Independent byte layout for the two positive fixtures.
fn expected_header(kind: u8, role: u8, sequence: u64, body_len: u32) -> Vec<u8> {
    let mut out = b"SPK2\x00\x02".to_vec();
    out.extend([kind, role, 0xf1, 0x03, 0, 0]);
    out.extend(SID);
    out.extend(sequence.to_be_bytes());
    out.extend(body_len.to_be_bytes());
    assert_eq!(out.len(), 40);
    out
}

#[test]
fn public_kat_objects_roundtrip_both_directions() {
    let (pk, ct) = official_objects();

    let mut expected_sh = expected_header(2, 1, 0, 21_667);
    expected_sh.extend([0, 2, 1, 0xf1, 3, 0, 3, 0, 1, 0xf1, 3, 0, 3, 0, 1]);
    expected_sh.extend(SERVER_RANDOM);
    expected_sh.extend(AUTH_KEY_ID);
    expected_sh.extend(21_520u32.to_be_bytes());
    expected_sh.extend(&pk);
    let sh = encode_server_hello(SID, &SERVER_RANDOM, &AUTH_KEY_ID, &pk, |prefix| {
        assert_eq!(prefix, expected_sh);
        Ok(SIG)
    })
    .unwrap();
    expected_sh.extend(SIG);
    assert_eq!(sh, expected_sh);
    let received = parse_server_hello(&sh).unwrap();
    assert_eq!(received.public_key.as_slice(), pk);
    assert_eq!(received.sid, SID);
    assert_eq!(received.server_random, &SERVER_RANDOM);
    assert_eq!(received.auth_key_id, &AUTH_KEY_ID);
    assert_eq!(received.signature, &SIG);
    assert_eq!(received.signed_prefix.len(), 21_643);
    assert_eq!(received.signed_prefix, &sh[..21_643]);
    assert_eq!(sh.len(), 21_707);
    assert_eq!(
        encode_server_hello(
            received.sid,
            received.server_random,
            received.auth_key_id,
            received.public_key,
            |_| Ok(*received.signature)
        )
        .unwrap(),
        sh
    );
    println!("roundtrip ServerHello direction=S->C payload=21667 frame=21707 prefix=21643");

    let mut expected_ck = expected_header(3, 0, 1, 21_732);
    expected_ck.extend(21_696u32.to_be_bytes());
    expected_ck.extend(&ct);
    let ck = encode_client_key(SID, &ct, |prefix| {
        assert_eq!(prefix, expected_ck);
        Ok(CF)
    })
    .unwrap();
    expected_ck.extend(CF);
    assert_eq!(ck, expected_ck);
    let received = parse_client_key(&ck, SID).unwrap();
    assert_eq!(received.ciphertext.as_slice(), ct);
    assert_eq!(received.sid, SID);
    assert_eq!(received.finished, &CF);
    assert_eq!(received.finished_prefix.len(), 21_740);
    assert_eq!(received.finished_prefix, &ck[..21_740]);
    assert_eq!(ck.len(), 21_772);
    assert_eq!(
        encode_client_key(
            received.sid,
            received.ciphertext,
            |_| Ok(*received.finished)
        )
        .unwrap(),
        ck
    );
    println!("roundtrip ClientKey direction=C->S payload=21732 frame=21772 prefix=21740");
}

#[test]
fn encoder_rejects_wrong_kem_lengths_without_auth_callbacks() {
    let calls = Cell::new(0);
    for (message, size) in [
        (Message::ServerHello, PUBLIC_KEY_BYTES),
        (Message::ClientKey, CIPHERTEXT_BYTES),
    ] {
        for n in [size - 1, size + 1] {
            let result = match message {
                Message::ServerHello => {
                    encode_server_hello(SID, &SERVER_RANDOM, &AUTH_KEY_ID, &vec![0; n], |_| {
                        calls.set(calls.get() + 1);
                        Ok(SIG)
                    })
                }
                Message::ClientKey => encode_client_key(SID, &vec![0; n], |_| {
                    calls.set(calls.get() + 1);
                    Ok(CF)
                }),
            };
            assert_eq!(result, Err(Error::Input));
            assert_eq!(calls.get(), 0);
            println!(
                "encoder {message:?} kem_bytes={n} expected=Input observed=Input auth_calls=0"
            );
        }
    }
}

fn rejected_frames(raw: &[u8], format: Message) -> Vec<(&'static str, Vec<u8>)> {
    let mut frames = Vec::new();
    let mut patch = |label, offset: usize, bytes: &[u8]| {
        let mut bad = raw.to_vec();
        bad[offset..offset + bytes.len()].copy_from_slice(bytes);
        frames.push((label, bad));
    };
    let n = format.payload_len() as u32;
    patch("header_length_short", 36, &(n - 1).to_be_bytes());
    patch("header_length_long", 36, &(n + 1).to_be_bytes());
    patch("header_length_u32_max", 36, &u32::MAX.to_be_bytes());
    patch("unregistered_suite", 8, &[0xff, 0xff]);
    patch("legacy_suite", 8, &[0xf0, 1]);
    patch("version_mismatch", 4, &[0, 1]);
    patch("legacy_magic", 0, b"SPK1");
    patch("flags", 10, &[0, 1]);
    patch("type", 6, &[4]);
    patch("wrong_direction", 7, &[raw[7] ^ 1]);
    patch("wrong_sequence", 35, &[2]);
    patch("zero_sid", 12, &[0; 16]);
    let (offset, n) = match format {
        Message::ServerHello => {
            patch("body_version", 40, &[0, 1]);
            patch("non_singleton_offer_count", 42, &[2]);
            patch("unregistered_offer", 43, &[0xff, 0xff]);
            patch("unregistered_selection", 49, &[0xff, 0xff]);
            patch("unregistered_kem", 51, &[0xff, 0xff]);
            patch("kem_revision", 53, &[0, 2]);
            (119, 21_520u32)
        }
        Message::ClientKey => {
            patch("wrong_sid", 12, &[9; 16]);
            (40, 21_696u32)
        }
    };
    patch("inner_length_short", offset, &(n - 1).to_be_bytes());
    patch("inner_length_long", offset, &(n + 1).to_be_bytes());
    patch("inner_length_u32_max", offset, &u32::MAX.to_be_bytes());
    frames.push(("header_cut", raw[..39].to_vec()));
    frames.push(("body_missing", raw[..40].to_vec()));
    frames.push(("body_cut", raw[..raw.len() / 2].to_vec()));
    frames.push(("last_byte_missing", raw[..raw.len() - 1].to_vec()));
    frames.push(("trailing_byte", [raw, &[0]].concat()));
    frames
}

#[test]
fn local_receive_rejects_at_decode_before_actual_kem() {
    FrodoProvider::run(|provider| {
        let baseline = frodo_provider::test_call_count();
        let (pk, key) = provider.generate()?;
        let sh = encode_server_hello(SID, &SERVER_RANDOM, &AUTH_KEY_ID, pk.as_slice(), |_| {
            Ok(SIG)
        })?;
        let encaps = |raw: &[u8]| provider.encapsulate(parse_server_hello(raw)?.public_key);
        let (ct, client_secret) = encaps(&sh)?;
        assert_eq!(frodo_provider::test_call_count(), baseline + 2);
        let ck = encode_client_key(SID, ct.as_slice(), |_| Ok(CF))?;
        let mut key = Some(key);
        let mut decaps = |raw: &[u8]| {
            let parsed = parse_client_key(raw, SID)?;
            key.take()
                .ok_or(Error::UsedKey)?
                .decapsulate_once(parsed.ciphertext)
        };
        for (message, raw) in [(Message::ServerHello, &sh), (Message::ClientKey, &ck)] {
            for (case, bad) in rejected_frames(raw, message) {
                let calls = frodo_provider::test_call_count();
                let error = match message {
                    Message::ServerHello => encaps(&bad).err(),
                    Message::ClientKey => decaps(&bad).err(),
                };
                assert_eq!(error, Some(Error::Input), "{message:?}/{case}");
                assert_eq!(
                    frodo_provider::test_call_count(),
                    calls,
                    "{message:?}/{case}"
                );
                if case.starts_with("header_length") || case == "unregistered_suite" {
                    assert_eq!(
                        message.parse_header(&bad[..HEADER], None),
                        Err(Error::Input)
                    );
                }
                println!("decoder {message:?} {case} expected=Input observed=Input c_calls=0");
            }
        }
        let calls = frodo_provider::test_call_count();
        let server_secret = decaps(&ck)?;
        assert_eq!(frodo_provider::test_call_count(), calls + 1);
        assert!(server_secret.bytes() == client_secret.bytes());
        assert!(key.is_none());
        assert_eq!(frodo_provider::test_call_count(), baseline + 3);
        println!("provider_positive ServerHello+ClientKey c_calls=3 shared_secret_match=true");
        Ok(())
    })
    .unwrap();
}
