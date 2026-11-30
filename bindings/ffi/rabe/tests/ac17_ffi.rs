// SPDX-License-Identifier: Apache-2.0
use rabe_ffi::*;
use serde_json::{json, Value};
use std::ptr;

#[test]
fn enforces_resource_budgets_and_rejects_degenerate_secrets() {
    unsafe {
        let fixture: Value =
            serde_json::from_str(include_str!("../../../../tests/fixtures/ac17-legacy.json"))
                .unwrap();
        let pk = serde_json::to_vec(&fixture["public_key"]).unwrap();
        let msk = serde_json::to_vec(&fixture["master_key"]).unwrap();
        let mut output = Buffer::new();
        assert_eq!(
            hcpabe_rabe_ac17_encrypt(
                ptr::null(),
                65537,
                ptr::null(),
                0,
                ptr::null(),
                0,
                &mut output.0
            ),
            -5
        );
        assert_eq!(
            hcpabe_rabe_ac17_encrypt(
                pk.as_ptr(),
                pk.len(),
                ptr::null(),
                0,
                ptr::null(),
                1048577,
                &mut output.0
            ),
            -5
        );
        let attrs = vec!["a"; 129].join(" ");
        assert_eq!(
            hcpabe_rabe_ac17_keygen(
                msk.as_ptr(),
                msk.len(),
                attrs.as_ptr(),
                attrs.len(),
                &mut output.0
            ),
            -5
        );
        for policy in [
            format!("{}\"a\"{}", "(".repeat(33), ")".repeat(33)),
            vec!["\"a\""; 129].join(" and "),
        ] {
            assert_eq!(
                hcpabe_rabe_ac17_encrypt(
                    pk.as_ptr(),
                    pk.len(),
                    policy.as_ptr(),
                    policy.len(),
                    ptr::null(),
                    0,
                    &mut output.0
                ),
                -5
            );
            assert!(output.0.data.is_null());
        }
        let mut master: rabe::schemes::ac17::Ac17MasterKey = serde_json::from_slice(&msk).unwrap();
        // A zero scalar previously reached inverse().unwrap() in the backend.
        master.a[0] = master.a[0] - master.a[0];
        let invalid = serde_json::to_vec(&master).unwrap();
        assert_eq!(
            hcpabe_rabe_ac17_keygen(
                invalid.as_ptr(),
                invalid.len(),
                b"a".as_ptr(),
                1,
                &mut output.0
            ),
            -2
        );
        assert!(rabe::utils::aes::decrypt_symmetric(vec![0u8; 32], &[]).is_err());
    }
}

struct Buffer(RabeBuffer);
impl Buffer {
    fn new() -> Self {
        Self(RabeBuffer::default())
    }
    fn bytes(&self) -> &[u8] {
        if self.0.len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.0.data, self.0.len) }
        }
    }
}
impl Drop for Buffer {
    fn drop(&mut self) {
        unsafe { hcpabe_rabe_buffer_free(&mut self.0) }
    }
}
unsafe fn key(master: &[u8], attrs: &[u8]) -> Buffer {
    let mut output = Buffer::new();
    assert_eq!(
        hcpabe_rabe_ac17_keygen(
            master.as_ptr(),
            master.len(),
            attrs.as_ptr(),
            attrs.len(),
            &mut output.0
        ),
        0
    );
    output
}
unsafe fn encrypt(public: &[u8], message: &[u8]) -> Buffer {
    let policy = br#""admin" and "it""#;
    let mut output = Buffer::new();
    assert_eq!(
        hcpabe_rabe_ac17_encrypt(
            public.as_ptr(),
            public.len(),
            policy.as_ptr(),
            policy.len(),
            message.as_ptr(),
            message.len(),
            &mut output.0
        ),
        0
    );
    output
}
unsafe fn decrypt(secret: &[u8], ciphertext: &[u8], output: &mut Buffer) -> i32 {
    hcpabe_rabe_ac17_decrypt(
        secret.as_ptr(),
        secret.len(),
        ciphertext.as_ptr(),
        ciphertext.len(),
        &mut output.0,
    )
}

#[test]
fn roundtrip_binary_empty_and_denied() {
    unsafe {
        let (mut public, mut master) = (Buffer::new(), Buffer::new());
        assert_eq!(hcpabe_rabe_ac17_setup(&mut public.0, &mut master.0), 0);
        let allowed = key(master.bytes(), b"admin it");
        let denied = key(master.bytes(), b"admin");
        for message in [b"".as_slice(), b"binary\0\xff".as_slice()] {
            let ct = encrypt(public.bytes(), message);
            let mut pt = Buffer::new();
            assert_eq!(decrypt(allowed.bytes(), ct.bytes(), &mut pt), 0);
            assert_eq!(pt.bytes(), message);
            let mut bad = Buffer::new();
            assert_ne!(decrypt(denied.bytes(), ct.bytes(), &mut bad), 0);
            assert!(bad.0.data.is_null());
            assert_eq!(bad.0.len, 0);
            let mut changed: Value = serde_json::from_slice(ct.bytes()).unwrap();
            let first = changed["ct"]["ct"][0].as_u64().unwrap();
            changed["ct"]["ct"][0] = json!(first ^ 1);
            assert_ne!(
                decrypt(
                    allowed.bytes(),
                    &serde_json::to_vec(&changed).unwrap(),
                    &mut bad
                ),
                0
            );
        }
    }
}

#[test]
fn legacy_json_and_new_keys_roundtrip() {
    unsafe {
        let fixture: Value =
            serde_json::from_str(include_str!("../../../../tests/fixtures/ac17-legacy.json"))
                .unwrap();
        let public = serde_json::to_vec(&fixture["public_key"]).unwrap();
        let master = serde_json::to_vec(&fixture["master_key"]).unwrap();
        let secret = serde_json::to_vec(&fixture["secret_key"]).unwrap();
        let ciphertext = serde_json::to_vec(&fixture["ciphertext"]).unwrap();
        let expected = b"AC17 legacy fixture\0\xff - test material only";
        let mut output = Buffer::new();
        assert_eq!(decrypt(&secret, &ciphertext, &mut output), 0);
        assert_eq!(output.bytes(), expected);
        let fresh_key = key(&master, b"admin it");
        let mut fresh_output = Buffer::new();
        assert_eq!(
            decrypt(fresh_key.bytes(), &ciphertext, &mut fresh_output),
            0
        );
        assert_eq!(fresh_output.bytes(), expected);
        let fresh_ct = encrypt(&public, b"new ciphertext using legacy authority");
        let mut recovered = Buffer::new();
        assert_eq!(decrypt(&secret, fresh_ct.bytes(), &mut recovered), 0);
        assert_eq!(recovered.bytes(), b"new ciphertext using legacy authority");
    }
}

#[test]
fn rejects_bad_inputs_and_incomplete_key_vectors() {
    unsafe {
        let mut output = Buffer::new();
        assert_eq!(hcpabe_rabe_ac17_setup(&mut output.0, &mut output.0), -1);
        assert_eq!(hcpabe_rabe_ac17_setup(ptr::null_mut(), &mut output.0), -1);
        assert_ne!(
            hcpabe_rabe_ac17_keygen(ptr::null(), 1, b"a".as_ptr(), 1, &mut output.0),
            0
        );
        assert_ne!(
            hcpabe_rabe_ac17_keygen(b"{}".as_ptr(), 2, b"a".as_ptr(), 1, &mut output.0),
            0
        );
        let fixture: Value =
            serde_json::from_str(include_str!("../../../../tests/fixtures/ac17-legacy.json"))
                .unwrap();
        let mut public = fixture["public_key"].clone();
        public["h_a"] = json!([]);
        let public = serde_json::to_vec(&public).unwrap();
        let policy = br#""admin""#;
        assert_eq!(
            hcpabe_rabe_ac17_encrypt(
                public.as_ptr(),
                public.len(),
                policy.as_ptr(),
                policy.len(),
                ptr::null(),
                0,
                &mut output.0
            ),
            -2
        );
        assert!(output.0.data.is_null());
        hcpabe_rabe_buffer_free(&mut output.0);
        hcpabe_rabe_buffer_free(&mut output.0);
    }
}

#[test]
fn rejects_invalid_utf8_and_nonempty_outputs() {
    unsafe {
        let fixture: Value =
            serde_json::from_str(include_str!("../../../../tests/fixtures/ac17-legacy.json"))
                .unwrap();
        let master = serde_json::to_vec(&fixture["master_key"]).unwrap();
        let mut output = Buffer::new();
        assert_eq!(
            hcpabe_rabe_ac17_keygen(
                master.as_ptr(),
                master.len(),
                b"\xff".as_ptr(),
                1,
                &mut output.0
            ),
            -1
        );
        let (mut public, mut msk) = (Buffer::new(), Buffer::new());
        assert_eq!(hcpabe_rabe_ac17_setup(&mut public.0, &mut msk.0), 0);
        let pointer = public.0.data;
        assert_eq!(hcpabe_rabe_ac17_setup(&mut public.0, &mut output.0), -1);
        assert_eq!(public.0.data, pointer);
        assert!(output.0.data.is_null());
    }
}
