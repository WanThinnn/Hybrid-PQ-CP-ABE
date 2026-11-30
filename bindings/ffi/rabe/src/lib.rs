// SPDX-License-Identifier: Apache-2.0
//! SDK-owned, buffer-based AC17 CP-ABE bridge to the vendored MIT rabe backend.
use rabe::schemes::ac17::{self, Ac17CpCiphertext, Ac17CpSecretKey, Ac17MasterKey, Ac17PublicKey};
use rabe::utils::policy::pest::PolicyLanguage;
use serde::{de::DeserializeOwned, Serialize};
use std::{
    cell::RefCell,
    ffi::{c_char, CString},
    panic::{catch_unwind, AssertUnwindSafe},
    ptr, slice,
};
use zeroize::Zeroize;
mod limits;
mod public_cache;
use limits::*;
use zeroize::Zeroizing;

const INPUT: i32 = -1;
const KEY: i32 = -2;
const CRYPTO: i32 = -3;
const LIMIT: i32 = -5;
type Result<T> = std::result::Result<T, (i32, &'static str)>;
thread_local! { static ERROR: RefCell<CString> = RefCell::new(CString::default()); }

#[repr(C)]
#[derive(Default)]
pub struct RabeBuffer {
    pub data: *mut u8,
    pub len: usize,
}

fn boundary(f: impl FnOnce() -> Result<()>) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(f));
    let (status, message) = match result {
        Ok(Ok(())) => (0, ""),
        Ok(Err(error)) => error,
        Err(_) => (-4, "AC17 backend panicked"),
    };
    ERROR.with(|slot| *slot.borrow_mut() = CString::new(message).unwrap_or_default());
    status
}
unsafe fn output(out: *mut RabeBuffer) -> Result<()> {
    if out.is_null() {
        return Err((INPUT, "null output"));
    }
    if !(*out).data.is_null() || (*out).len != 0 {
        return Err((INPUT, "output must be empty"));
    }
    Ok(())
}
unsafe fn bytes<'a>(data: *const u8, len: usize) -> Result<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    if data.is_null() || len > isize::MAX as usize {
        return Err((INPUT, "invalid input buffer"));
    }
    Ok(slice::from_raw_parts(data, len))
}
unsafe fn text<'a>(data: *const u8, len: usize) -> Result<&'a str> {
    let value = std::str::from_utf8(bytes(data, len)?).map_err(|_| (INPUT, "invalid UTF-8"))?;
    if value.contains('\0') {
        return Err((INPUT, "embedded NUL in text"));
    }
    Ok(value)
}
unsafe fn decode<T: DeserializeOwned>(data: *const u8, len: usize) -> Result<T> {
    budget(len, MAX_CIPHERTEXT_JSON)?;
    serde_json::from_slice(bytes(data, len)?).map_err(|_| (KEY, "invalid AC17 JSON"))
}
fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut json = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *json, value)
        .map_err(|_| (CRYPTO, "AC17 JSON serialization failed"))?;
    Ok(std::mem::take(&mut *json))
}
unsafe fn store(out: *mut RabeBuffer, value: Vec<u8>) {
    if value.is_empty() {
        return;
    }
    let value = value.into_boxed_slice();
    (*out).len = value.len();
    (*out).data = Box::into_raw(value) as *mut u8;
}
fn valid_master(key: &Ac17MasterKey) -> bool {
    key.g_k.len() == 3
        && key.a.len() == 2
        && key.b.len() == 2
        && key.a.iter().all(|a| a.inverse().is_some())
}
fn valid_public(key: &Ac17PublicKey) -> bool {
    key.h_a.len() == 3 && key.e_gh_ka.len() == 2
}
fn valid_secret(key: &Ac17CpSecretKey) -> bool {
    !key.attr.is_empty()
        && key.attr.len() <= MAX_ATTRIBUTES
        && key
            .attr
            .iter()
            .all(|a| !a.is_empty() && a.len() <= MAX_ATTRIBUTE_BYTES)
        && key.sk.k.len() == key.attr.len()
        && key.sk.k_0.len() == 3
        && key.sk.k_p.len() == 3
        && key
            .sk
            .k
            .iter()
            .all(|(a, v)| a.len() <= MAX_ATTRIBUTE_BYTES && v.len() == 3)
}
fn valid_cipher(ct: &Ac17CpCiphertext) -> bool {
    ct.ct.c_0.len() == 3
        && !ct.ct.c.is_empty()
        && ct.ct.c.len() <= MAX_ATTRIBUTES
        && ct
            .ct
            .c
            .iter()
            .all(|(a, v)| a.len() <= MAX_ATTRIBUTE_BYTES + 32 && v.len() == 3)
        && ct.ct.ct.len() >= 28
        && ct.ct.ct.len() <= MAX_MESSAGE + 28
}

/// # Safety
/// See the input, output and ownership contract in include/rabe_ffi.h.
#[no_mangle]
pub unsafe extern "C" fn hcpabe_rabe_ac17_setup(pk: *mut RabeBuffer, msk: *mut RabeBuffer) -> i32 {
    boundary(|| {
        output(pk)?;
        output(msk)?;
        if pk == msk {
            return Err((INPUT, "aliased outputs"));
        }
        let (public, master) = ac17::setup();
        let mut public = Zeroizing::new(encode(&public)?);
        let mut master = Zeroizing::new(encode(&master)?);
        store(pk, std::mem::take(&mut *public));
        store(msk, std::mem::take(&mut *master));
        Ok(())
    })
}
/// # Safety
/// All buffers must follow include/rabe_ffi.h.
#[no_mangle]
pub unsafe extern "C" fn hcpabe_rabe_ac17_keygen(
    msk: *const u8,
    msk_len: usize,
    attributes: *const u8,
    attributes_len: usize,
    sk: *mut RabeBuffer,
) -> i32 {
    boundary(|| {
        output(sk)?;
        budget(msk_len, MAX_KEY_JSON)?;
        budget(attributes_len, MAX_ATTRIBUTES * (MAX_ATTRIBUTE_BYTES + 1))?;
        let attrs = limits::attributes(text(attributes, attributes_len)?)?;
        let master: Ac17MasterKey = decode(msk, msk_len)?;
        if !valid_master(&master) {
            return Err((KEY, "invalid AC17 master-key shape"));
        }
        let secret =
            ac17::cp_keygen(&master, &attrs).map_err(|_| (CRYPTO, "AC17 key generation failed"))?;
        store(sk, encode(&secret)?);
        Ok(())
    })
}
/// # Safety
/// All buffers must follow include/rabe_ffi.h.
#[no_mangle]
pub unsafe extern "C" fn hcpabe_rabe_ac17_encrypt(
    pk: *const u8,
    pk_len: usize,
    policy: *const u8,
    policy_len: usize,
    message: *const u8,
    message_len: usize,
    ciphertext: *mut RabeBuffer,
) -> i32 {
    boundary(|| {
        output(ciphertext)?;
        budget(message_len, MAX_MESSAGE)?;
        budget(policy_len, MAX_POLICY)?;
        budget(pk_len, MAX_PUBLIC_JSON)?;
        let public = public_cache::get(pk, pk_len)?;
        let policy = text(policy, policy_len)?;
        limits::policy(policy, PolicyLanguage::HumanPolicy)?;
        let message = bytes(message, message_len)?;
        let ct = ac17::cp_encrypt(&public, policy, message, PolicyLanguage::HumanPolicy)
            .map_err(|_| (CRYPTO, "AC17 encryption or policy parsing failed"))?;
        store(ciphertext, encode(&ct)?);
        Ok(())
    })
}
/// # Safety
/// All buffers must follow include/rabe_ffi.h.
#[no_mangle]
pub unsafe extern "C" fn hcpabe_rabe_ac17_decrypt(
    sk: *const u8,
    sk_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    message: *mut RabeBuffer,
) -> i32 {
    boundary(|| {
        output(message)?;
        budget(sk_len, MAX_KEY_JSON)?;
        budget(ciphertext_len, MAX_CIPHERTEXT_JSON)?;
        let secret: Ac17CpSecretKey = decode(sk, sk_len)?;
        let ct: Ac17CpCiphertext = decode(ciphertext, ciphertext_len)?;
        if !valid_secret(&secret) || !valid_cipher(&ct) {
            return Err((KEY, "invalid AC17 key/ciphertext shape"));
        }
        limits::policy(&ct.policy.0, ct.policy.1)?;
        let plaintext = ac17::cp_decrypt(&secret, &ct)
            .map_err(|_| (CRYPTO, "AC17 policy or authentication check failed"))?;
        store(message, plaintext);
        Ok(())
    })
}
/// # Safety
/// Buffer must be empty or an unmodified allocation from this bridge, with one owner.
#[no_mangle]
pub unsafe extern "C" fn hcpabe_rabe_buffer_free(buffer: *mut RabeBuffer) {
    if buffer.is_null() {
        return;
    }
    let value = ptr::replace(buffer, RabeBuffer::default());
    if !value.data.is_null() {
        let mut value = Box::from_raw(ptr::slice_from_raw_parts_mut(value.data, value.len));
        value.zeroize();
    }
}
#[no_mangle]
pub extern "C" fn hcpabe_rabe_last_error() -> *const c_char {
    ERROR.with(|slot| slot.borrow().as_ptr())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn contains_catchable_panics_and_thread_local_errors() {
        assert_eq!(boundary(|| panic!("test panic")), -4);
        assert!(
            !unsafe { std::ffi::CStr::from_ptr(hcpabe_rabe_last_error()) }
                .to_bytes()
                .is_empty()
        );
        #[cfg(not(target_family = "wasm"))]
        std::thread::spawn(|| {
            assert!(
                unsafe { std::ffi::CStr::from_ptr(hcpabe_rabe_last_error()) }
                    .to_bytes()
                    .is_empty()
            );
            assert_eq!(boundary(|| Err((INPUT, "child error"))), INPUT);
        })
        .join()
        .unwrap();
        assert_eq!(boundary(|| Ok(())), 0);
        assert!(
            unsafe { std::ffi::CStr::from_ptr(hcpabe_rabe_last_error()) }
                .to_bytes()
                .is_empty()
        );
    }
}
