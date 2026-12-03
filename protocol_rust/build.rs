use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf};

fn main() {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let source = root.join("../native_research/spiral_native.c");
    let header = root.join("../native_research/spiral_native.h");
    for (path, expected) in [
        (
            &source,
            "ccb29fe8b1f428c25a93c8cb967f1090eea619ad36dcba7d53dc9bfaedc1cd0f",
        ),
        (
            &header,
            "85f0454ee626cc0c38cdd6b60b12453f90276b6681dd91ab634d48c20bb1597b",
        ),
    ] {
        println!("cargo:rerun-if-changed={}", path.display());
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(path).unwrap())),
            expected,
            "native profile differs from the reviewed source"
        );
    }
    cc::Build::new()
        .file(source)
        .include(header.parent().unwrap())
        .flag_if_supported("-std=c11")
        .flag_if_supported("-fvisibility=hidden")
        .warnings(true)
        .warnings_into_errors(true)
        .opt_level(2)
        .compile("spiral_native");
    println!("cargo:rustc-link-lib=crypto");
    if env::var_os("CARGO_FEATURE_FRODO1344_RESEARCH").is_some() {
        build_frodo1344();
    }
}

// The experimental provider is built from caller-supplied, pinned upstream bytes.
fn build_frodo1344() {
    assert_eq!(env::var("CARGO_CFG_TARGET_OS").unwrap(), "linux");
    assert_eq!(env::var("CARGO_CFG_TARGET_ARCH").unwrap(), "x86_64");
    println!("cargo:rerun-if-env-changed=SPIRAL_FRODO_SOURCE");
    println!("cargo:rerun-if-changed=frodo1344-source.sha256");
    let upstream = PathBuf::from(env::var_os("SPIRAL_FRODO_SOURCE").expect(
        "set SPIRAL_FRODO_SOURCE to PQCrypto-LWEKE e1edeb3af1fae0d5727683bd2f5465280ec2437a",
    ))
    .canonicalize()
    .expect("cannot resolve SPIRAL_FRODO_SOURCE");
    for entry in include_str!("frodo1344-source.sha256").lines() {
        let (expected, relative) = entry
            .split_once("  ")
            .expect("invalid Frodo source manifest");
        let path = upstream.join(relative);
        println!("cargo:rerun-if-changed={}", path.display());
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&path).unwrap())),
            expected,
            "Frodo source differs from pinned upstream: {relative}"
        );
    }
    cc::Build::new()
        .files([
            upstream.join("FrodoKEM/src/frodo1344.c"),
            upstream.join("FrodoKEM/src/util.c"),
            upstream.join("common/sha3/fips202.c"),
        ])
        .flag_if_supported("-std=gnu11")
        .flag_if_supported("-fvisibility=hidden")
        .define("NIX", None)
        .define("_AMD64_", None)
        .define("_REFERENCE_", None)
        .define("_SHAKE128_FOR_A_", None)
        // The reference KEM sees only this Rust RNG symbol.
        .define("randombytes", Some("spiral_frodo1344_randombytes"))
        .opt_level(3)
        .compile("spiral_frodo1344");
}
