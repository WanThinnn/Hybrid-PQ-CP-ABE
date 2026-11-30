// SPDX-License-Identifier: Apache-2.0
//! DER-only X.509/PKCS#10 plumbing. Signing stays in the native SDK.
use super::*;
use der::{asn1::{BitString, OctetString, ObjectIdentifier, UtcTime, GeneralizedTime}, Decode, Encode};
use std::time::Duration;
use x509_cert::{Certificate, TbsCertificate, Version, name::Name,
    serial_number::SerialNumber, time::{Time, Validity}, ext::{Extension, pkix::{BasicConstraints, KeyUsage}},
    spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned}};

#[repr(C)]
pub struct pqcert_information {
    pub algorithm: i32,
    pub signature_algorithm: i32,
    pub is_ca: i32,
    pub path_limit: i32,
    pub not_before: u64,
    pub not_after: u64,
    pub public_key: pqpdf_buffer,
    pub tbs: pqpdf_buffer,
    pub signature: pqpdf_buffer,
    pub subject: pqpdf_buffer,
    pub issuer: pqpdf_buffer,
}

fn aid(id: i32) -> Result<AlgorithmIdentifierOwned> {
    Ok(AlgorithmIdentifierOwned { oid: algorithm(id)?.oid(), parameters: None })
}
fn time(seconds: u64) -> Result<Time> {
    let duration = Duration::from_secs(seconds);
    if let Ok(time) = UtcTime::from_unix_duration(duration) { return Ok(Time::UtcTime(time)); }
    Ok(Time::GeneralTime(GeneralizedTime::from_unix_duration(duration).map_err(failure)?))
}
fn extension(oid: &str, value: &[u8]) -> Result<Extension> {
    Ok(Extension { extn_id: oid.parse::<ObjectIdentifier>().map_err(failure)?, critical: true,
                   extn_value: OctetString::new(value).map_err(failure)? })
}

#[no_mangle]
pub unsafe extern "C" fn pqcert_prepare(
    public_key: *const u8, public_len: usize, algorithm_code: i32,
    subject: *const u8, subject_len: usize, serial: *const u8, serial_len: usize,
    not_before: u64, not_after: u64, is_ca: i32,
    issuer: *const u8, issuer_len: usize, issuer_algorithm: i32,
    out: *mut pqpdf_buffer,
) -> i32 {
    operation(|| {
        check_buffer(out)?;
        if serial_len == 0 || serial_len > 20 || not_before >= not_after || !(0..=1).contains(&is_ca) {
            return Err(invalid("invalid certificate serial, validity or CA flag"));
        }
        let name: Name = std::str::from_utf8(bytes(subject, subject_len)?).map_err(failure)?.parse().map_err(failure)?;
        let issuer_name = if issuer_len == 0 { name.clone() } else {
            Certificate::from_der(bytes(issuer, issuer_len)?).map_err(failure)?.tbs_certificate.subject
        };
        let serial = bytes(serial, serial_len)?;
        if serial.iter().all(|&v| v == 0) || serial[0] & 0x80 != 0 { return Err(invalid("serial must be positive, nonzero, at most 20 octets")); }
        let tbs = TbsCertificate {
            version: Version::V3, serial_number: SerialNumber::new(serial).map_err(failure)?,
            signature: aid(issuer_algorithm)?, issuer: issuer_name,
            validity: Validity { not_before: time(not_before)?, not_after: time(not_after)? }, subject: name,
            subject_public_key_info: SubjectPublicKeyInfoOwned { algorithm: aid(algorithm_code)?,
                subject_public_key: BitString::from_bytes(bytes(public_key, public_len)?).map_err(failure)? },
            issuer_unique_id: None, subject_unique_id: None,
            extensions: Some(vec![extension("2.5.29.19", if is_ca == 1 { &[0x30,3,1,1,0xff] } else { &[0x30,0] })?,
                                  extension("2.5.29.15", if is_ca == 1 { &[3,2,1,0x86] } else { &[3,2,7,0x80] })?]),
        };
        // Reuse strict SPKI length and absent-parameter checks.
        let placeholder = Certificate { tbs_certificate: tbs.clone(), signature_algorithm: tbs.signature.clone(),
            signature: BitString::from_bytes(&[0]).map_err(failure)? };
        algorithm(algorithm_code)?.validate_certificate(&placeholder.to_der().map_err(failure)?).map_err(failure)?;
        store(out, tbs.to_der().map_err(failure)?);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn pqcert_finalize(tbs: *const u8, tbs_len: usize,
    signature: *const u8, signature_len: usize, out: *mut pqpdf_buffer) -> i32 {
    operation(|| {
        check_buffer(out)?;
        let tbs = TbsCertificate::from_der(bytes(tbs, tbs_len)?).map_err(failure)?;
        let alg = CompositeAlgorithm::from_oid(tbs.signature.oid).ok_or_else(|| invalid("unknown certificate signature algorithm"))?;
        let signature = bytes(signature, signature_len)?;
        alg.validate_signature(signature).map_err(failure)?;
        let cert = Certificate { signature_algorithm: tbs.signature.clone(), tbs_certificate: tbs,
            signature: BitString::from_bytes(signature).map_err(failure)? };
        store(out, cert.to_der().map_err(failure)?);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn pqcert_inspect(der: *const u8, len: usize, out: *mut pqcert_information) -> i32 {
    operation(|| {
        if out.is_null() || len > 1024*1024 { return Err(invalid("invalid certificate output/size")); }
        for buffer in [&mut (*out).public_key, &mut (*out).tbs, &mut (*out).signature, &mut (*out).subject, &mut (*out).issuer] {
            check_buffer(buffer)?;
        }
        let cert = Certificate::from_der(bytes(der, len)?).map_err(failure)?;
        let tbs = &cert.tbs_certificate;
        let alg = CompositeAlgorithm::from_oid(tbs.subject_public_key_info.algorithm.oid)
            .ok_or_else(|| invalid("unsupported certificate public key"))?;
        alg.validate_certificate(bytes(der, len)?).map_err(failure)?;
        let sig_alg = CompositeAlgorithm::from_oid(cert.signature_algorithm.oid)
            .ok_or_else(|| invalid("unsupported certificate signature"))?;
        if cert.signature_algorithm != tbs.signature || cert.signature_algorithm.parameters.is_some()
            || tbs.issuer_unique_id.is_some() || tbs.subject_unique_id.is_some() {
            return Err(invalid("certificate signature/parameters mismatch or unique ID unsupported"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for ext in tbs.extensions.as_deref().unwrap_or(&[]) {
            if !seen.insert(ext.extn_id) { return Err(invalid("duplicate certificate extension")); }
            // Restrictive explicit-chain profile; reject constraints we cannot enforce.
            if (ext.critical && !["2.5.29.19", "2.5.29.15"].contains(&ext.extn_id.to_string().as_str()))
                || ["2.5.29.30", "2.5.29.32", "2.5.29.33", "2.5.29.36", "2.5.29.37", "2.5.29.54"].contains(&ext.extn_id.to_string().as_str()) {
                return Err(invalid("unsupported certificate constraints/critical extension"));
            }
        }
        let bc = tbs.get::<BasicConstraints>().map_err(failure)?;
        let ku = tbs.get::<KeyUsage>().map_err(failure)?.ok_or_else(|| invalid("keyUsage required"))?.1;
        let ca = bc.as_ref().map(|(_, b)| b.ca).unwrap_or(false);
        if !ku.digital_signature() || (ca && (!ku.key_cert_sign() || !bc.as_ref().unwrap().0)) {
            return Err(invalid("certificate keyUsage/basicConstraints mismatch"));
        }
        let public = tbs.subject_public_key_info.subject_public_key.as_bytes().ok_or_else(|| invalid("unaligned public key"))?.to_vec();
        let signature = cert.signature.as_bytes().ok_or_else(|| invalid("unaligned signature"))?.to_vec();
        sig_alg.validate_signature(&signature).map_err(failure)?;
        let encoded_tbs = tbs.to_der().map_err(failure)?;
        let subject = tbs.subject.to_der().map_err(failure)?;
        let issuer = tbs.issuer.to_der().map_err(failure)?;
        (*out).algorithm = algorithm_id(alg);
        (*out).signature_algorithm = algorithm_id(sig_alg);
        (*out).is_ca = i32::from(ca);
        (*out).path_limit = bc.and_then(|(_, b)| b.path_len_constraint).map(i32::from).unwrap_or(-1);
        (*out).not_before = tbs.validity.not_before.to_unix_duration().as_secs();
        (*out).not_after = tbs.validity.not_after.to_unix_duration().as_secs();
        store(&mut (*out).public_key, public); store(&mut (*out).tbs, encoded_tbs);
        store(&mut (*out).signature, signature); store(&mut (*out).subject, subject); store(&mut (*out).issuer, issuer);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn pqcert_information_free(info: *mut pqcert_information) {
    if !info.is_null() {
        pqpdf_buffer_free(&mut (*info).public_key); pqpdf_buffer_free(&mut (*info).tbs);
        pqpdf_buffer_free(&mut (*info).signature); pqpdf_buffer_free(&mut (*info).subject);
        pqpdf_buffer_free(&mut (*info).issuer);
    }
}

#[no_mangle]
pub unsafe extern "C" fn pqcsr_prepare(pk: *const u8, pk_len: usize, algorithm_code: i32,
    subject: *const u8, subject_len: usize, out: *mut pqpdf_buffer) -> i32 {
    operation(|| {
        check_buffer(out)?;
        let info = x509_cert::request::CertReqInfo {
            version: x509_cert::request::Version::V1,
            subject: std::str::from_utf8(bytes(subject,subject_len)?).map_err(failure)?.parse().map_err(failure)?,
            public_key: SubjectPublicKeyInfoOwned { algorithm: aid(algorithm_code)?,
                subject_public_key: BitString::from_bytes(bytes(pk,pk_len)?).map_err(failure)? },
            attributes: Default::default(),
        };
        store(out,info.to_der().map_err(failure)?); Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn pqcsr_finalize(info: *const u8, info_len: usize, algorithm_code: i32,
    signature: *const u8, signature_len: usize, out: *mut pqpdf_buffer) -> i32 {
    operation(|| {
        check_buffer(out)?;
        let info = x509_cert::request::CertReqInfo::from_der(bytes(info,info_len)?).map_err(failure)?;
        if info.public_key.algorithm != aid(algorithm_code)? { return Err(invalid("CSR algorithm mismatch")); }
        let signature=bytes(signature,signature_len)?;
        algorithm(algorithm_code)?.validate_signature(signature).map_err(failure)?;
        let csr=x509_cert::request::CertReq { info, algorithm: aid(algorithm_code)?,
            signature: BitString::from_bytes(signature).map_err(failure)? };
        store(out,csr.to_der().map_err(failure)?); Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn pqcsr_inspect(der: *const u8,len: usize,out: *mut pqcert_information) -> i32 {
    operation(|| {
        if out.is_null() || len>1024*1024 { return Err(invalid("invalid CSR size/output")); }
        for b in [&mut (*out).public_key,&mut (*out).tbs,&mut (*out).signature,&mut (*out).subject,&mut (*out).issuer] { check_buffer(b)?; }
        let csr=x509_cert::request::CertReq::from_der(bytes(der,len)?).map_err(failure)?;
        let alg=CompositeAlgorithm::from_oid(csr.algorithm.oid).ok_or_else(|| invalid("unsupported CSR algorithm"))?;
        if csr.algorithm.parameters.is_some() || csr.info.public_key.algorithm!=csr.algorithm || !csr.info.attributes.is_empty() {
            return Err(invalid("unsupported CSR parameters or requested attributes"));
        }
        let pk=csr.info.public_key.subject_public_key.as_bytes().ok_or_else(|| invalid("unaligned CSR key"))?.to_vec();
        let sig=csr.signature.as_bytes().ok_or_else(|| invalid("unaligned CSR signature"))?.to_vec();
        alg.validate_signature(&sig).map_err(failure)?;
        let info=csr.info.to_der().map_err(failure)?;
        let subject=csr.info.subject.to_der().map_err(failure)?;
        (*out).algorithm=algorithm_id(alg); (*out).signature_algorithm=algorithm_id(alg);
        store(&mut (*out).public_key,pk); store(&mut (*out).signature,sig);
        store(&mut (*out).tbs,info); store(&mut (*out).subject,subject);
        Ok(())
    })
}
