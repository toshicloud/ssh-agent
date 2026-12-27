//! OpenSSH public keys, as a filtering SSH agent reads them: the key blob of a `known_hosts` or
//! public key line, its `SHA256:` fingerprint, and strict verification of an `ssh-ed25519`
//! signature blob over data (such as the server's signature over the session id carried by
//! `session-bind@openssh.com`).
//!
//! Only `ssh-ed25519` signatures verify here: a key or signature of any other type, or a blob with
//! bytes past its fields, never does, so callers fail closed on anything unsupported or malformed.

use base64::Engine;
use base64::engine::general_purpose::GeneralPurpose;
use base64::engine::{DecodePaddingMode, GeneralPurposeConfig};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// The one key type whose signatures [`verify_signature`] checks.
pub const ED25519: &str = "ssh-ed25519";

/// Parsed metadata for an OpenSSH public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshKeyMetadata {
    /// OpenSSH key type name (for example `"ssh-ed25519"`).
    pub kind: String,
    /// `SHA256:` fingerprint of the SSH wire key blob.
    pub fingerprint: String,
    /// Optional comment field from the public key line.
    pub comment: String,
}

impl SshKeyMetadata {
    /// Parse metadata from an OpenSSH public key line (`<type> <base64> [comment]`).
    pub fn from_line(line: &str) -> Option<Self> {
        let mut fields = line.split_whitespace();
        let kind = fields.next()?;
        let base64 = fields.next()?;
        let comment = fields.next().unwrap_or_default().to_string();
        let blob = key_blob(kind, base64)?;
        Some(Self {
            kind: kind.to_string(),
            fingerprint: fingerprint(&blob),
            comment,
        })
    }

    /// Extract metadata from an SSH wire-encoded public key `blob`.
    pub fn from_blob(blob: &[u8], comment: impl Into<String>) -> Option<Self> {
        let (kind, _) = split_string(blob)?;
        let kind = std::str::from_utf8(kind).ok()?.to_string();
        Some(Self {
            kind,
            fingerprint: fingerprint(blob),
            comment: comment.into(),
        })
    }
}

/// The standard alphabet, padding optional on read; a line this module writes is padded, as OpenSSH writes one.
const LINE: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// A fingerprint's base64: the standard alphabet without padding, as `ssh-keygen -l` prints it.
const FINGERPRINT: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_encode_padding(false),
);

/// The key blob of a public key whose type field is `kind` and whose base64 field is `base64`:
/// `None` when the base64 does not decode or the blob's own type is not `kind`.
pub fn key_blob(kind: &str, base64: &str) -> Option<Vec<u8>> {
    let blob = LINE.decode(base64).ok()?;
    let (named, _) = split_string(&blob)?;
    (named == kind.as_bytes()).then_some(blob)
}

/// The key blob of an OpenSSH public key line, `<type> <base64> [comment]`, as `ssh-keygen` writes it.
pub fn line_blob(line: &str) -> Option<Vec<u8>> {
    let mut fields = line.split_whitespace();
    key_blob(fields.next()?, fields.next()?)
}

/// `blob`'s public key line, `<type> <base64>`: `None` when the blob names no valid UTF-8 type.
pub fn line(blob: &[u8]) -> Option<String> {
    let (kind, _) = split_string(blob)?;
    let kind = std::str::from_utf8(kind).ok()?;
    Some(format!("{kind} {}", LINE.encode(blob)))
}

/// `blob`'s fingerprint: `SHA256:` and the unpadded standard base64 of the SHA-256 of the key blob.
pub fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", FINGERPRINT.encode(Sha256::digest(blob)))
}

/// An `ssh-ed25519` key blob for a 32-byte public key.
pub fn ed25519_blob(public: &[u8; 32]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(51);
    put_string(&mut blob, ED25519.as_bytes());
    put_string(&mut blob, public);
    blob
}

/// An `ssh-ed25519` signature blob for a 64-byte signature.
pub fn ed25519_signature(signature: &[u8; 64]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(83);
    put_string(&mut blob, ED25519.as_bytes());
    put_string(&mut blob, signature);
    blob
}

/// Whether `signature` is a signature blob by `key` over `data`. Both blobs must be `ssh-ed25519`
/// and hold nothing past their two fields, and the signature must pass Ed25519's strict rules;
/// anything else returns `false`.
pub fn verify_signature(key: &[u8], data: &[u8], signature: &[u8]) -> bool {
    let (Some(public), Some(signature)) =
        (ed25519_field::<32>(key), ed25519_field::<64>(signature))
    else {
        return false;
    };
    match VerifyingKey::from_bytes(&public) {
        Ok(verifying_key) => verifying_key
            .verify_strict(data, &Signature::from_bytes(&signature))
            .is_ok(),
        Err(_) => false,
    }
}

/// The second field of an `ssh-ed25519` blob, when the blob is exactly the type and a field of `N` bytes.
fn ed25519_field<const N: usize>(blob: &[u8]) -> Option<[u8; N]> {
    let (kind, rest) = split_string(blob)?;
    if kind != ED25519.as_bytes() {
        return None;
    }
    let (field, rest) = split_string(rest)?;
    if !rest.is_empty() {
        return None;
    }
    field.try_into().ok()
}

/// One SSH `string`: a big-endian `u32` length and that many bytes, followed by the remainder.
fn split_string(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<4>()?;
    let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
    (rest.len() >= length).then(|| rest.split_at(length))
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let length = u32::try_from(bytes.len()).expect("an SSH string fits a u32");
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// A public key line written by `ssh-keygen -t ed25519`, and the fingerprint `ssh-keygen -l` printed for it.
    const LINE_FIXTURE: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP3zNWJZhuNwBrPvK61eYoDahV58s8T87ThFpPnU7+eP fixture";
    const FINGERPRINT_FIXTURE: &str = "SHA256:S+p2A0V+K8/RXtfDKUEyohoIipe0/F4Om1OqhGjDHCo";

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn a_line_reads_to_its_blob_and_the_fingerprint_ssh_keygen_prints() {
        let blob = line_blob(LINE_FIXTURE).expect("the line reads");
        assert_eq!(fingerprint(&blob), FINGERPRINT_FIXTURE);
        let written = line(&blob).expect("the blob names its type");
        assert!(LINE_FIXTURE.starts_with(&written), "{written}");
    }

    #[test]
    fn metadata_round_trips_from_line_and_blob() {
        let meta = SshKeyMetadata::from_line(LINE_FIXTURE).expect("metadata parses");
        assert_eq!(meta.kind, ED25519);
        assert_eq!(meta.fingerprint, FINGERPRINT_FIXTURE);
        assert_eq!(meta.comment, "fixture");
        let blob = line_blob(LINE_FIXTURE).expect("blob parses");
        assert_eq!(SshKeyMetadata::from_blob(&blob, "fixture"), Some(meta));
    }

    /// A line whose type field isn't the blob's own is no key.
    #[test]
    fn a_line_whose_type_differs_from_its_blob_is_refused() {
        let base64 = LINE_FIXTURE
            .split_whitespace()
            .nth(1)
            .expect("the base64 field");
        assert!(key_blob("ssh-rsa", base64).is_none());
        assert!(key_blob(ED25519, "not base64!").is_none());
    }

    /// The harmless twin of the refusals below: the key's own signature over the data verifies.
    #[test]
    fn an_ed25519_signature_over_the_data_verifies() {
        let key = signing_key(7);
        let blob = ed25519_blob(&key.verifying_key().to_bytes());
        assert!(verify_signature(
            &blob,
            b"session id",
            &ed25519_signature(&key.sign(b"session id").to_bytes())
        ));
    }

    /// Another key's signature, other data, a signature of another type, or a blob with trailing bytes never verifies.
    #[test]
    fn a_forged_or_malformed_signature_never_verifies() {
        let key = signing_key(7);
        let other = signing_key(8);
        let blob = ed25519_blob(&key.verifying_key().to_bytes());
        let good = ed25519_signature(&key.sign(b"session id").to_bytes());
        assert!(!verify_signature(
            &blob,
            b"session id",
            &ed25519_signature(&other.sign(b"session id").to_bytes())
        ));
        assert!(!verify_signature(&blob, b"another id", &good));
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(!verify_signature(&blob, b"session id", &trailing));
        let mut renamed = Vec::new();
        put_string(&mut renamed, b"rsa-sha2-512");
        put_string(&mut renamed, &key.sign(b"session id").to_bytes());
        assert!(!verify_signature(&blob, b"session id", &renamed));
        assert!(!verify_signature(b"", b"session id", &good));
    }
}
