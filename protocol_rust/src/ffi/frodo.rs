//! Opt-in research provider for standard FrodoKEM-1344-SHAKE.
#![deny(unsafe_op_in_unsafe_fn)]

use crate::{secret::Secret, Error, Result};
use std::{ffi::c_int, marker::PhantomData, rc::Rc, thread};
use zeroize::Zeroize;

pub const PUBLIC_KEY_BYTES: usize = 21_520;
const SECRET_KEY_BYTES: usize = 43_088;
pub const CIPHERTEXT_BYTES: usize = 21_696;
const SHARED_SECRET_BYTES: usize = 32;

// The upstream reference matrix routines allocate 1344² i16s on the stack.
const REFERENCE_STACK_BYTES: usize = 8 * 1024 * 1024;

unsafe extern "C" {
    fn crypto_kem_keypair_Frodo1344(pk: *mut u8, sk: *mut u8) -> c_int;
    fn crypto_kem_enc_Frodo1344(ct: *mut u8, ss: *mut u8, pk: *const u8) -> c_int;
    fn crypto_kem_dec_Frodo1344(ss: *mut u8, ct: *const u8, sk: *const u8) -> c_int;
}

fn status(code: c_int) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(Error::Crypto)
    }
}

#[no_mangle]
unsafe extern "C" fn spiral_frodo1344_randombytes(output: *mut u8, len: u64) -> c_int {
    // The pinned implementation makes one 112-byte request during KeyGen and
    // one 96-byte request during Encaps. Fail closed if that contract changes.
    if output.is_null() || !matches!(len, 112 | 96) {
        return 1;
    }
    let len = len as usize;
    // SAFETY: the pinned C call sites supply exclusive output storage of this
    // length. Initialize it before constructing a Rust slice.
    let bytes = unsafe {
        output.write_bytes(0, len);
        std::slice::from_raw_parts_mut(output, len)
    };
    #[cfg(test)]
    if let Some(result) = tests::random_override(bytes) {
        return result;
    }
    if getrandom::getrandom(bytes).is_err() {
        bytes.zeroize();
        return 1;
    }
    0
}

/// A provider scoped to a thread with enough stack for the pinned C reference.
pub struct FrodoProvider(PhantomData<Rc<()>>);

impl FrodoProvider {
    pub fn run<T: Send>(operation: impl FnOnce(&Self) -> Result<T> + Send) -> Result<T> {
        thread::scope(|scope| {
            thread::Builder::new()
                .name("spiral-frodo1344-reference".into())
                .stack_size(REFERENCE_STACK_BYTES)
                .spawn_scoped(scope, move || operation(&Self(PhantomData)))
                .map_err(|_| Error::Internal)?
                .join()
                .map_err(|_| Error::Internal)?
        })
    }

    pub fn generate(&self) -> Result<(Box<[u8; PUBLIC_KEY_BYTES]>, FrodoKey)> {
        let mut pk = Box::new([0; PUBLIC_KEY_BYTES]);
        let mut key = FrodoKey {
            bytes: Secret::zeros(),
            _local: PhantomData,
        };
        #[cfg(test)]
        tests::record_call();
        // SAFETY: distinct, live output buffers with the pinned ABI sizes.
        status(unsafe {
            crypto_kem_keypair_Frodo1344(pk.as_mut_ptr(), key.bytes.bytes_mut().as_mut_ptr())
        })?;
        Ok((pk, key))
    }

    pub fn encapsulate(
        &self,
        pk: &[u8],
    ) -> Result<(Box<[u8; CIPHERTEXT_BYTES]>, Secret<SHARED_SECRET_BYTES>)> {
        let pk: &[u8; PUBLIC_KEY_BYTES] = pk.try_into().map_err(|_| Error::Input)?;
        let mut ct = Box::new([0; CIPHERTEXT_BYTES]);
        let mut ss = Secret::<SHARED_SECRET_BYTES>::zeros();
        #[cfg(test)]
        tests::record_call();
        // SAFETY: exact pinned input and output sizes, with distinct live storage.
        status(unsafe {
            crypto_kem_enc_Frodo1344(ct.as_mut_ptr(), ss.bytes_mut().as_mut_ptr(), pk.as_ptr())
        })?;
        Ok((ct, ss))
    }
}

/// Unique thread-local key. Its Rust-owned storage is wiped by `Secret::drop`.
pub struct FrodoKey {
    bytes: Secret<SECRET_KEY_BYTES>,
    _local: PhantomData<Rc<()>>,
}

impl FrodoKey {
    /// Consumes the key on success and on error.
    ///
    /// ```compile_fail,E0382
    /// use spiral_protocol::frodo_provider::{FrodoProvider, CIPHERTEXT_BYTES};
    /// FrodoProvider::run(|provider| {
    ///     let (_, key) = provider.generate()?;
    ///     let ct = vec![0; CIPHERTEXT_BYTES];
    ///     let _ = key.decapsulate_once(&ct);
    ///     let _ = key.decapsulate_once(&ct);
    ///     Ok(())
    /// }).unwrap();
    /// ```
    pub fn decapsulate_once(self, ct: &[u8]) -> Result<Secret<SHARED_SECRET_BYTES>> {
        let ct: &[u8; CIPHERTEXT_BYTES] = ct.try_into().map_err(|_| Error::Input)?;
        let mut ss = Secret::<SHARED_SECRET_BYTES>::zeros();
        #[cfg(test)]
        tests::record_call();
        // SAFETY: the unique key owns the exact-sized input, and no pointer is retained.
        status(unsafe {
            crypto_kem_dec_Frodo1344(
                ss.bytes_mut().as_mut_ptr(),
                ct.as_ptr(),
                self.bytes.bytes().as_ptr(),
            )
        })?;
        Ok(ss)
    }
}

#[cfg(test)]
pub(crate) fn test_call_count() -> usize {
    tests::call_count()
}

#[cfg(test)]
mod tests;
