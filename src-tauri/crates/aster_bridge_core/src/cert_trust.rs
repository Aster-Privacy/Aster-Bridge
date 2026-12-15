//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// This file is part of this project.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//
use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub const SECURITY_TOOL: &str = "/usr/bin/security";

const BRIDGE_COMMON_NAME: &str = "Aster Bridge";
const COMMON_NAME_OID: &str = "2.5.4.3";
const BASIC_CONSTRAINTS_OID: &str = "2.5.29.19";
const LOOPBACK_NAMES: [&str; 2] = ["127.0.0.1", "localhost"];
const MAX_TOOL_DETAIL_CHARS: usize = 300;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CertTrustError {
    #[error("trusting the certificate from Aster Bridge is available on macOS only")]
    Unsupported,
    #[error("the certificate files can't be read: {0}")]
    Unreadable(String),
    #[error("the certificate isn't one that Aster Bridge generated: {0}")]
    NotBridgeCert(&'static str),
    #[error("the request to trust the certificate was canceled")]
    Canceled,
    #[error("macOS didn't trust the certificate: {0}")]
    ToolFailed(String),
    #[error("macOS still doesn't trust the certificate")]
    NotTrusted,
}

impl CertTrustError {
    pub fn code(&self) -> &'static str {
        match self {
            CertTrustError::Unsupported => "unsupported",
            CertTrustError::Unreadable(_) => "unreadable",
            CertTrustError::NotBridgeCert(_) => "not_bridge_cert",
            CertTrustError::Canceled => "canceled",
            CertTrustError::ToolFailed(_) => "failed",
            CertTrustError::NotTrusted => "not_trusted",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustOutcome {
    AlreadyTrusted,
    Trusted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeCert {
    pub der: Vec<u8>,
    pub fingerprint_sha256: String,
}

impl BridgeCert {
    pub fn pem(&self) -> String {
        use base64::Engine;
        let body = base64::engine::general_purpose::STANDARD.encode(&self.der);
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in body.as_bytes().chunks(64) {
            out.push_str(&String::from_utf8_lossy(line));
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutcome {
    pub success: bool,
    pub detail: String,
}

pub fn load_bridge_cert(data_dir: &Path) -> Result<BridgeCert, CertTrustError> {
    let cert_bytes = std::fs::read(crate::tls::cert_pem_path(data_dir))
        .map_err(|e| CertTrustError::Unreadable(e.to_string()))?;
    let key_bytes = zeroize::Zeroizing::new(
        std::fs::read(crate::tls::key_pem_path(data_dir))
            .map_err(|e| CertTrustError::Unreadable(e.to_string()))?,
    );
    let certs = crate::tls::read_pem_certs(&cert_bytes).map_err(CertTrustError::Unreadable)?;
    let first = certs
        .into_iter()
        .next()
        .ok_or_else(|| CertTrustError::Unreadable("no certificate in tls.crt".to_string()))?;
    let der = first.as_ref().to_vec();
    check_bridge_cert(&der, &key_bytes)?;
    Ok(BridgeCert {
        fingerprint_sha256: crate::tls::cert_fingerprint_of(&der),
        der,
    })
}

pub fn check_bridge_cert(cert_der: &[u8], key_pem: &[u8]) -> Result<(), CertTrustError> {
    let parts = parse_cert(cert_der).ok_or(CertTrustError::NotBridgeCert("the certificate can't be parsed"))?;
    if parts.issuer != parts.subject {
        return Err(CertTrustError::NotBridgeCert("the certificate isn't self-signed"));
    }
    if parts.common_name.as_deref() != Some(BRIDGE_COMMON_NAME) {
        return Err(CertTrustError::NotBridgeCert("the certificate has a different name"));
    }
    if parts.is_ca {
        return Err(CertTrustError::NotBridgeCert("the certificate can sign other certificates"));
    }
    if !crate::tls::allows_server_auth(cert_der) {
        return Err(CertTrustError::NotBridgeCert("the certificate isn't for servers"));
    }
    if crate::tls::expires_within_days(cert_der, 0) {
        return Err(CertTrustError::NotBridgeCert("the certificate has expired"));
    }
    if !LOOPBACK_NAMES.iter().all(|name| crate::tls::cert_covers_name(cert_der, name)) {
        return Err(CertTrustError::NotBridgeCert("the certificate doesn't cover this computer"));
    }
    let key_pair = std::str::from_utf8(key_pem)
        .ok()
        .and_then(|pem| rcgen::KeyPair::from_pem(pem).ok())
        .ok_or(CertTrustError::NotBridgeCert("the private key can't be read"))?;
    if key_pair.public_key_der() != parts.subject_public_key_info {
        return Err(CertTrustError::NotBridgeCert("the private key doesn't match the certificate"));
    }
    Ok(())
}

pub fn login_keychain_path(home: &Path) -> PathBuf {
    home.join("Library").join("Keychains").join("login.keychain-db")
}

pub fn add_trusted_cert_args(cert_file: &Path, keychain: &Path) -> Vec<OsString> {
    vec![
        "add-trusted-cert".into(),
        "-r".into(),
        "trustRoot".into(),
        "-p".into(),
        "ssl".into(),
        "-k".into(),
        keychain.as_os_str().to_owned(),
        cert_file.as_os_str().to_owned(),
    ]
}

pub fn verify_cert_args(cert_file: &Path) -> Vec<OsString> {
    vec![
        "verify-cert".into(),
        "-c".into(),
        cert_file.as_os_str().to_owned(),
        "-p".into(),
        "ssl".into(),
        "-L".into(),
        "-q".into(),
    ]
}

pub fn status_with<R>(data_dir: &Path, mut run: R) -> Result<bool, CertTrustError>
where
    R: FnMut(&[OsString]) -> Result<ToolOutcome, String>,
{
    let cert = load_bridge_cert(data_dir)?;
    let staged = StagedCert::write(data_dir, &cert)?;
    let verified = run(&verify_cert_args(staged.path())).map_err(CertTrustError::ToolFailed)?;
    Ok(verified.success)
}

pub fn trust_with<R>(data_dir: &Path, home: &Path, mut run: R) -> Result<TrustOutcome, CertTrustError>
where
    R: FnMut(&[OsString]) -> Result<ToolOutcome, String>,
{
    let cert = load_bridge_cert(data_dir)?;
    let staged = StagedCert::write(data_dir, &cert)?;
    let verify = verify_cert_args(staged.path());
    if run(&verify).map_err(CertTrustError::ToolFailed)?.success {
        return Ok(TrustOutcome::AlreadyTrusted);
    }
    let added = run(&add_trusted_cert_args(staged.path(), &login_keychain_path(home)))
        .map_err(CertTrustError::ToolFailed)?;
    if !added.success {
        return Err(tool_error(&added.detail));
    }
    if !run(&verify).map_err(CertTrustError::ToolFailed)?.success {
        return Err(CertTrustError::NotTrusted);
    }
    Ok(TrustOutcome::Trusted)
}

pub fn tool_error(detail: &str) -> CertTrustError {
    let lowered = detail.to_ascii_lowercase();
    if lowered.contains("canceled") || lowered.contains("cancelled") {
        return CertTrustError::Canceled;
    }
    let trimmed: String = detail.trim().chars().take(MAX_TOOL_DETAIL_CHARS).collect();
    CertTrustError::ToolFailed(if trimmed.is_empty() { "no details".to_string() } else { trimmed })
}

#[cfg(target_os = "macos")]
fn run_security(args: &[OsString]) -> Result<ToolOutcome, String> {
    let output = std::process::Command::new(SECURITY_TOOL)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    Ok(ToolOutcome {
        success: output.status.success(),
        detail: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

#[cfg(target_os = "macos")]
pub fn is_trusted(data_dir: &Path) -> Result<bool, CertTrustError> {
    status_with(data_dir, run_security)
}

#[cfg(not(target_os = "macos"))]
pub fn is_trusted(_data_dir: &Path) -> Result<bool, CertTrustError> {
    Err(CertTrustError::Unsupported)
}

#[cfg(target_os = "macos")]
pub fn trust(data_dir: &Path) -> Result<TrustOutcome, CertTrustError> {
    let home = dirs::home_dir().ok_or_else(|| CertTrustError::Unreadable("no home folder".to_string()))?;
    trust_with(data_dir, &home, run_security)
}

#[cfg(not(target_os = "macos"))]
pub fn trust(_data_dir: &Path) -> Result<TrustOutcome, CertTrustError> {
    Err(CertTrustError::Unsupported)
}

pub const fn is_supported() -> bool {
    cfg!(target_os = "macos")
}

struct StagedCert {
    path: PathBuf,
}

impl StagedCert {
    fn write(data_dir: &Path, cert: &BridgeCert) -> Result<Self, CertTrustError> {
        use std::io::Write;
        let path = data_dir.join(format!("tls_trust_{}.crt", uuid::Uuid::new_v4().simple()));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| CertTrustError::Unreadable(e.to_string()))?;
        let staged = StagedCert { path };
        file.write_all(cert.pem().as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|e| CertTrustError::Unreadable(e.to_string()))?;
        Ok(staged)
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagedCert {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

struct CertParts {
    issuer: Vec<u8>,
    subject: Vec<u8>,
    subject_public_key_info: Vec<u8>,
    common_name: Option<String>,
    is_ca: bool,
}

fn parse_cert(cert_der: &[u8]) -> Option<CertParts> {
    use der::asn1::AnyRef;
    use der::{Decode, Encode, Reader, SliceReader, Tag, TagNumber, Tagged};

    let cert = AnyRef::from_der(cert_der).ok()?;
    let tbs = AnyRef::decode(&mut SliceReader::new(cert.value()).ok()?).ok()?;
    let mut fields = SliceReader::new(tbs.value()).ok()?;
    if AnyRef::decode(&mut fields).ok()?.tag().is_context_specific() {
        AnyRef::decode(&mut fields).ok()?;
    }
    AnyRef::decode(&mut fields).ok()?;
    let issuer = AnyRef::decode(&mut fields).ok()?;
    AnyRef::decode(&mut fields).ok()?;
    let subject = AnyRef::decode(&mut fields).ok()?;
    let spki = AnyRef::decode(&mut fields).ok()?;
    let extensions_tag = Tag::ContextSpecific { constructed: true, number: TagNumber::N3 };
    let mut is_ca = false;
    while !fields.is_finished() {
        let next = AnyRef::decode(&mut fields).ok()?;
        if next.tag() == extensions_tag {
            is_ca = basic_constraints_allow_ca(next.value())?;
        }
    }
    Some(CertParts {
        issuer: issuer.to_der().ok()?,
        subject: subject.to_der().ok()?,
        subject_public_key_info: spki.to_der().ok()?,
        common_name: common_name(subject.value()),
        is_ca,
    })
}

fn common_name(name_value: &[u8]) -> Option<String> {
    use der::asn1::{AnyRef, ObjectIdentifier};
    use der::{Decode, Reader, SliceReader, Tag, Tagged};

    let mut sets = SliceReader::new(name_value).ok()?;
    let mut found = None;
    while !sets.is_finished() {
        let set = AnyRef::decode(&mut sets).ok()?;
        let mut entries = SliceReader::new(set.value()).ok()?;
        while !entries.is_finished() {
            let entry = AnyRef::decode(&mut entries).ok()?;
            let mut parts = SliceReader::new(entry.value()).ok()?;
            let oid = ObjectIdentifier::decode(&mut parts).ok()?;
            let value = AnyRef::decode(&mut parts).ok()?;
            if oid.to_string() != COMMON_NAME_OID {
                continue;
            }
            if found.is_some() {
                return None;
            }
            let text = match value.tag() {
                Tag::Utf8String | Tag::PrintableString | Tag::Ia5String => {
                    std::str::from_utf8(value.value()).ok()?.to_string()
                }
                _ => return None,
            };
            found = Some(text);
        }
    }
    found
}

fn basic_constraints_allow_ca(extensions_value: &[u8]) -> Option<bool> {
    use der::asn1::{AnyRef, ObjectIdentifier, OctetStringRef};
    use der::{Decode, Reader, SliceReader, Tag, Tagged};

    let list = AnyRef::from_der(extensions_value).ok()?;
    let mut entries = SliceReader::new(list.value()).ok()?;
    while !entries.is_finished() {
        let entry = AnyRef::decode(&mut entries).ok()?;
        let mut parts = SliceReader::new(entry.value()).ok()?;
        let oid = ObjectIdentifier::decode(&mut parts).ok()?;
        if oid.to_string() != BASIC_CONSTRAINTS_OID {
            continue;
        }
        let mut value = AnyRef::decode(&mut parts).ok()?;
        if value.tag() == Tag::Boolean {
            value = AnyRef::decode(&mut parts).ok()?;
        }
        let octets = OctetStringRef::try_from(value).ok()?;
        let constraints = AnyRef::from_der(octets.as_bytes()).ok()?;
        let mut inner = SliceReader::new(constraints.value()).ok()?;
        if inner.is_finished() {
            return Some(false);
        }
        let first = AnyRef::decode(&mut inner).ok()?;
        if first.tag() != Tag::Boolean {
            return Some(false);
        }
        return Some(first.value().first().is_some_and(|b| *b != 0));
    }
    Some(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bridge_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        crate::tls::ensure_cert(dir.path()).unwrap();
        dir
    }

    fn write_pair(dir: &Path, cert_pem: &str, key_pem: &str) {
        std::fs::write(crate::tls::cert_pem_path(dir), cert_pem).unwrap();
        std::fs::write(crate::tls::key_pem_path(dir), key_pem).unwrap();
    }

    fn custom_cert(edit: impl FnOnce(&mut rcgen::CertificateParams)) -> (String, String) {
        let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()]).unwrap();
        params.subject_alt_names = vec![
            rcgen::SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            rcgen::SanType::DnsName("localhost".to_string().try_into().unwrap()),
        ];
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, BRIDGE_COMMON_NAME);
        params.distinguished_name = dn;
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        edit(&mut params);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn files_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn the_generated_certificate_is_accepted_with_its_fingerprint() {
        let dir = bridge_dir();
        let cert = load_bridge_cert(dir.path()).unwrap();
        assert_eq!(Some(cert.fingerprint_sha256.clone()), crate::tls::cert_fingerprint_sha256(dir.path()));
        let reparsed = crate::tls::read_pem_certs(cert.pem().as_bytes()).unwrap();
        assert_eq!(reparsed.len(), 1);
        assert_eq!(reparsed[0].as_ref(), &cert.der[..]);
    }

    #[test]
    fn a_certificate_with_another_key_is_refused() {
        let dir = bridge_dir();
        let cert_pem = std::fs::read_to_string(crate::tls::cert_pem_path(dir.path())).unwrap();
        let other_key = rcgen::KeyPair::generate().unwrap().serialize_pem();
        write_pair(dir.path(), &cert_pem, &other_key);
        assert_eq!(
            load_bridge_cert(dir.path()),
            Err(CertTrustError::NotBridgeCert("the private key doesn't match the certificate"))
        );
    }

    #[test]
    fn certificates_bridge_did_not_generate_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (pem, key) = custom_cert(|_| {});
        write_pair(dir.path(), &pem, &key);
        assert!(load_bridge_cert(dir.path()).is_ok());

        let (pem, key) = custom_cert(|p| {
            let mut dn = rcgen::DistinguishedName::new();
            dn.push(rcgen::DnType::CommonName, "mail.example.com");
            p.distinguished_name = dn;
        });
        write_pair(dir.path(), &pem, &key);
        assert_eq!(load_bridge_cert(dir.path()).unwrap_err().code(), "not_bridge_cert");

        let (pem, key) = custom_cert(|p| p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained));
        write_pair(dir.path(), &pem, &key);
        assert_eq!(
            load_bridge_cert(dir.path()),
            Err(CertTrustError::NotBridgeCert("the certificate can sign other certificates"))
        );

        let (pem, key) = custom_cert(|p| p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth]);
        write_pair(dir.path(), &pem, &key);
        assert_eq!(
            load_bridge_cert(dir.path()),
            Err(CertTrustError::NotBridgeCert("the certificate isn't for servers"))
        );

        let (pem, key) = custom_cert(|p| {
            p.subject_alt_names = vec![rcgen::SanType::DnsName("mail.example.com".to_string().try_into().unwrap())]
        });
        write_pair(dir.path(), &pem, &key);
        assert_eq!(
            load_bridge_cert(dir.path()),
            Err(CertTrustError::NotBridgeCert("the certificate doesn't cover this computer"))
        );

        let (pem, key) = custom_cert(|p| {
            p.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(10);
            p.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(1);
        });
        write_pair(dir.path(), &pem, &key);
        assert_eq!(
            load_bridge_cert(dir.path()),
            Err(CertTrustError::NotBridgeCert("the certificate has expired"))
        );
    }

    #[test]
    fn a_certificate_issued_by_another_authority_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let mut ca_dn = rcgen::DistinguishedName::new();
        ca_dn.push(rcgen::DnType::CommonName, "Some Authority");
        ca_params.distinguished_name = ca_dn;
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let mut leaf = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        leaf.subject_alt_names = vec![
            rcgen::SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            rcgen::SanType::DnsName("localhost".to_string().try_into().unwrap()),
        ];
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, BRIDGE_COMMON_NAME);
        leaf.distinguished_name = dn;
        leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let signed = leaf.signed_by(&leaf_key, &ca, &ca_key).unwrap();
        write_pair(dir.path(), &signed.pem(), &leaf_key.serialize_pem());
        assert_eq!(
            load_bridge_cert(dir.path()),
            Err(CertTrustError::NotBridgeCert("the certificate isn't self-signed"))
        );
    }

    #[test]
    fn missing_files_are_reported_as_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load_bridge_cert(dir.path()).unwrap_err().code(), "unreadable");
    }

    #[test]
    fn the_trust_command_is_scoped_to_ssl_in_the_login_keychain() {
        let home = Path::new("/Users/ada");
        let keychain = login_keychain_path(home);
        assert_eq!(keychain, Path::new("/Users/ada/Library/Keychains/login.keychain-db"));
        let args = add_trusted_cert_args(Path::new("/data/tls_trust_x.crt"), &keychain);
        let args: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(
            args,
            vec![
                "add-trusted-cert",
                "-r",
                "trustRoot",
                "-p",
                "ssl",
                "-k",
                "/Users/ada/Library/Keychains/login.keychain-db",
                "/data/tls_trust_x.crt",
            ]
        );
        assert!(!args.iter().any(|a| a == "-d"));
        let verify: Vec<String> = verify_cert_args(Path::new("/data/c.crt"))
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(verify, vec!["verify-cert", "-c", "/data/c.crt", "-p", "ssl", "-L", "-q"]);
        assert_eq!(SECURITY_TOOL, "/usr/bin/security");
    }

    #[test]
    fn trusting_adds_only_the_validated_certificate_and_cleans_up() {
        let dir = bridge_dir();
        let before = files_in(dir.path());
        let expected = load_bridge_cert(dir.path()).unwrap();
        let mut calls: Vec<Vec<String>> = Vec::new();
        let mut verify_results = vec![false, true].into_iter();
        let outcome = trust_with(dir.path(), Path::new("/Users/ada"), |args| {
            let args: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
            let staged = args.last().filter(|a| a.ends_with(".crt")).cloned().unwrap_or_else(|| args[2].clone());
            let staged_pem = std::fs::read(&staged).unwrap();
            let staged_der = crate::tls::read_pem_certs(&staged_pem).unwrap();
            assert_eq!(staged_der.len(), 1);
            assert_eq!(staged_der[0].as_ref(), &expected.der[..]);
            calls.push(args.clone());
            let success = if args[0] == "verify-cert" { verify_results.next().unwrap() } else { true };
            Ok(ToolOutcome { success, detail: String::new() })
        })
        .unwrap();
        assert_eq!(outcome, TrustOutcome::Trusted);
        let commands: Vec<&str> = calls.iter().map(|c| c[0].as_str()).collect();
        assert_eq!(commands, vec!["verify-cert", "add-trusted-cert", "verify-cert"]);
        assert_eq!(files_in(dir.path()), before);
    }

    #[test]
    fn an_already_trusted_certificate_is_not_added_again() {
        let dir = bridge_dir();
        let mut calls = 0;
        let outcome = trust_with(dir.path(), Path::new("/Users/ada"), |args| {
            calls += 1;
            assert_eq!(args[0], "verify-cert");
            Ok(ToolOutcome { success: true, detail: String::new() })
        })
        .unwrap();
        assert_eq!(outcome, TrustOutcome::AlreadyTrusted);
        assert_eq!(calls, 1);
    }

    #[test]
    fn a_canceled_password_prompt_and_tool_failures_are_reported() {
        let dir = bridge_dir();
        let before = files_in(dir.path());
        let canceled = trust_with(dir.path(), Path::new("/Users/ada"), |args| {
            Ok(ToolOutcome {
                success: false,
                detail: if args[0] == "add-trusted-cert" {
                    "SecTrustSettingsSetTrustSettings: The authorization was canceled by the user.".to_string()
                } else {
                    String::new()
                },
            })
        });
        assert_eq!(canceled, Err(CertTrustError::Canceled));

        let failed = trust_with(dir.path(), Path::new("/Users/ada"), |_| {
            Ok(ToolOutcome { success: false, detail: format!("  {}  ", "x".repeat(1000)) })
        });
        match failed {
            Err(CertTrustError::ToolFailed(detail)) => assert_eq!(detail.len(), MAX_TOOL_DETAIL_CHARS),
            other => panic!("unexpected {:?}", other),
        }

        let still_untrusted = trust_with(dir.path(), Path::new("/Users/ada"), |args| {
            Ok(ToolOutcome { success: args[0] == "add-trusted-cert", detail: String::new() })
        });
        assert_eq!(still_untrusted, Err(CertTrustError::NotTrusted));

        let missing_tool = trust_with(dir.path(), Path::new("/Users/ada"), |_| Err("not found".to_string()));
        assert_eq!(missing_tool, Err(CertTrustError::ToolFailed("not found".to_string())));
        assert_eq!(files_in(dir.path()), before);
    }

    #[test]
    fn nothing_runs_for_a_certificate_bridge_did_not_generate() {
        let dir = tempfile::tempdir().unwrap();
        let (pem, key) = custom_cert(|p| {
            let mut dn = rcgen::DistinguishedName::new();
            dn.push(rcgen::DnType::CommonName, "mail.example.com");
            p.distinguished_name = dn;
        });
        write_pair(dir.path(), &pem, &key);
        let mut ran = false;
        let result = trust_with(dir.path(), Path::new("/Users/ada"), |_| {
            ran = true;
            Ok(ToolOutcome { success: true, detail: String::new() })
        });
        assert_eq!(result.unwrap_err().code(), "not_bridge_cert");
        assert!(!ran);
        assert!(status_with(dir.path(), |_| Ok(ToolOutcome { success: true, detail: String::new() })).is_err());
    }

    #[test]
    fn status_reports_what_the_verify_step_says() {
        let dir = bridge_dir();
        assert_eq!(status_with(dir.path(), |_| Ok(ToolOutcome { success: true, detail: String::new() })), Ok(true));
        assert_eq!(status_with(dir.path(), |_| Ok(ToolOutcome { success: false, detail: String::new() })), Ok(false));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn other_platforms_report_unsupported() {
        let dir = bridge_dir();
        assert!(!is_supported());
        assert_eq!(trust(dir.path()), Err(CertTrustError::Unsupported));
        assert_eq!(is_trusted(dir.path()), Err(CertTrustError::Unsupported));
    }
}
