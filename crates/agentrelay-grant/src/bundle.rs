//! Signed trust/policy bundles: a manifest of files with their hashes, signed
//! by one or more keys in RFC 7515 JSON Serialization (not compact — this is
//! the form that supports multiple independent signatures over one payload,
//! so a bundle can require co-signatures from more than one keyholder).

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::GrantError;
use crate::keys::{Jwk, Signer};

pub const BUNDLE_TYP: &str = "agentrelay-bundle+jwt";

/// Upper bound on a bundle document before doing any work on it.
const MAX_BUNDLE_LEN: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleFile {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleManifest {
    pub version: String,
    pub not_after: i64,
    pub files: Vec<BundleFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectedHeader {
    alg: String,
    typ: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureEntry {
    protected: String,
    header: SignatureHeader,
    signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureHeader {
    kid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleDoc {
    payload: String,
    signatures: Vec<SignatureEntry>,
}

fn file_sha256(path: &Path) -> Result<String, String> {
    let bytes =
        std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    Ok(B64.encode(Sha256::digest(&bytes)))
}

/// Hash `files` (paths relative to whatever base directory the caller
/// chooses) and sign the resulting manifest once per entry in `signers`.
pub fn sign_bundle(
    files: &[impl AsRef<Path>],
    version: &str,
    not_after: i64,
    signers: &[&dyn Signer],
) -> Result<String, String> {
    let mut manifest_files = Vec::with_capacity(files.len());
    for f in files {
        let path = f.as_ref();
        manifest_files.push(BundleFile {
            path: path.to_string_lossy().into_owned(),
            sha256: file_sha256(path)?,
        });
    }
    let manifest = BundleManifest {
        version: version.to_owned(),
        not_after,
        files: manifest_files,
    };
    let payload = B64.encode(serde_json::to_vec(&manifest).map_err(|e| e.to_string())?);
    let protected = B64.encode(
        serde_json::to_vec(&ProtectedHeader {
            alg: "EdDSA".into(),
            typ: BUNDLE_TYP.into(),
        })
        .map_err(|e| e.to_string())?,
    );
    let signatures = signers
        .iter()
        .map(|signer| {
            let signing_input = format!("{protected}.{payload}");
            let sig = signer.sign(signing_input.as_bytes());
            SignatureEntry {
                protected: protected.clone(),
                header: SignatureHeader {
                    kid: signer.kid().to_owned(),
                },
                signature: B64.encode(sig.to_bytes()),
            }
        })
        .collect();
    let doc = BundleDoc { payload, signatures };
    serde_json::to_string(&doc).map_err(|e| e.to_string())
}

/// Verify `json` against `trusted` keys, requiring at least `min_signatures`
/// valid signatures from distinct keys and `now <= manifest.not_after`.
pub fn verify_bundle(
    json: &str,
    trusted: &[Jwk],
    min_signatures: usize,
    now: i64,
) -> Result<BundleManifest, GrantError> {
    if json.len() > MAX_BUNDLE_LEN {
        return Err(GrantError::Malformed);
    }
    let doc: BundleDoc = serde_json::from_str(json).map_err(|_| GrantError::Malformed)?;
    let manifest: BundleManifest =
        serde_json::from_slice(&B64.decode(&doc.payload).map_err(|_| GrantError::Malformed)?)
            .map_err(|_| GrantError::Malformed)?;
    if now > manifest.not_after {
        return Err(GrantError::Malformed);
    }
    let mut verified_kids = std::collections::BTreeSet::new();
    for entry in &doc.signatures {
        let header: ProtectedHeader = serde_json::from_slice(
            &B64.decode(&entry.protected).map_err(|_| GrantError::Malformed)?,
        )
        .map_err(|_| GrantError::Malformed)?;
        if header.alg != "EdDSA" || header.typ != BUNDLE_TYP {
            continue;
        }
        let Some(jwk) = trusted
            .iter()
            .find(|k| k.kid.as_deref() == Some(entry.header.kid.as_str()))
        else {
            continue;
        };
        let Ok(key) = jwk.to_key() else { continue };
        let Ok(sig_bytes) = B64.decode(&entry.signature) else {
            continue;
        };
        let Ok(sig_bytes): Result<[u8; 64], _> = sig_bytes.try_into() else {
            continue;
        };
        let signing_input = format!("{}.{}", entry.protected, doc.payload);
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        if key.verify_strict(signing_input.as_bytes(), &sig).is_ok() {
            verified_kids.insert(entry.header.kid.clone());
        }
    }
    if verified_kids.len() < min_signatures {
        return Err(GrantError::InvalidSignature);
    }
    Ok(manifest)
}

/// Recompute the sha256 of every manifest-listed file under `dir` and
/// compare against the signed manifest.
pub fn check_files(manifest: &BundleManifest, dir: &Path) -> Result<(), String> {
    for f in &manifest.files {
        let actual = file_sha256(&dir.join(&f.path))?;
        if actual != f.sha256 {
            return Err(format!("{}: hash mismatch", f.path));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyPair;
    use std::io::Write;

    fn tmpfile(dir: &Path, name: &str, content: &[u8]) -> std::path::PathBuf {
        let path = dir.join(name);
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(content).unwrap();
        path
    }

    #[test]
    fn round_trip_sign_and_verify() {
        let dir = std::env::temp_dir().join(format!("bundle-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let f1 = tmpfile(&dir, "trust.yaml", b"hello");
        let signer = KeyPair::generate();
        let json = sign_bundle(&[f1], "v1", i64::MAX, &[&signer]).unwrap();
        let manifest = verify_bundle(&json, &[signer.public_jwk()], 1, 0).unwrap();
        assert_eq!(manifest.version, "v1");
        check_files(&manifest, &dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tamper_is_detected() {
        let dir = std::env::temp_dir().join(format!("bundle-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let f1 = tmpfile(&dir, "trust.yaml", b"hello");
        let signer = KeyPair::generate();
        let json = sign_bundle(&[f1], "v1", i64::MAX, &[&signer]).unwrap();
        let mut doc: serde_json::Value = serde_json::from_str(&json).unwrap();
        let mut manifest: serde_json::Value = serde_json::from_slice(
            &B64.decode(doc["payload"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        manifest["version"] = "v2".into();
        doc["payload"] = B64
            .encode(serde_json::to_vec(&manifest).unwrap())
            .into();
        assert!(verify_bundle(&doc.to_string(), &[signer.public_jwk()], 1, 0).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn expired_not_after_is_rejected() {
        let dir = std::env::temp_dir().join(format!("bundle-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let f1 = tmpfile(&dir, "trust.yaml", b"hello");
        let signer = KeyPair::generate();
        let json = sign_bundle(&[f1], "v1", 100, &[&signer]).unwrap();
        assert!(verify_bundle(&json, &[signer.public_jwk()], 1, 200).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_signer_is_not_trusted() {
        let dir = std::env::temp_dir().join(format!("bundle-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let f1 = tmpfile(&dir, "trust.yaml", b"hello");
        let signer = KeyPair::generate();
        let other = KeyPair::generate();
        let json = sign_bundle(&[f1], "v1", i64::MAX, &[&signer]).unwrap();
        assert!(verify_bundle(&json, &[other.public_jwk()], 1, 0).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn min_signatures_quorum_not_met() {
        let dir = std::env::temp_dir().join(format!("bundle-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let f1 = tmpfile(&dir, "trust.yaml", b"hello");
        let a = KeyPair::generate();
        let b = KeyPair::generate();
        let json = sign_bundle(&[f1], "v1", i64::MAX, &[&a]).unwrap();
        assert!(verify_bundle(&json, &[a.public_jwk(), b.public_jwk()], 2, 0).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn two_signers_meet_quorum() {
        let dir = std::env::temp_dir().join(format!("bundle-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let f1 = tmpfile(&dir, "trust.yaml", b"hello");
        let a = KeyPair::generate();
        let b = KeyPair::generate();
        let json = sign_bundle(&[f1], "v1", i64::MAX, &[&a, &b]).unwrap();
        assert!(verify_bundle(&json, &[a.public_jwk(), b.public_jwk()], 2, 0).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn file_hash_mismatch_is_detected() {
        let dir = std::env::temp_dir().join(format!("bundle-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let f1 = tmpfile(&dir, "trust.yaml", b"hello");
        let signer = KeyPair::generate();
        let json = sign_bundle(std::slice::from_ref(&f1), "v1", i64::MAX, &[&signer]).unwrap();
        let manifest = verify_bundle(&json, &[signer.public_jwk()], 1, 0).unwrap();
        std::fs::write(&f1, b"tampered on disk").unwrap();
        assert!(check_files(&manifest, &dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
