//! Thin SDF/1 signing & verification adapter for Crush capsule releases and
//! REG-4 CI evidence.
//!
//! Single-implementation rule: ALL signature, JCS, and trust-anchor checks
//! delegate directly to `xip_core::sdf::verify`. Never reimplement SDF/1
//! verification in Crush.

use serde::Serialize;
use serde_json::json;
use xip_cap::Capability;
use xip_core::grant::{self, GrantError, Policy, RevocationSnapshot};
use xip_core::sdf::{self, Context, Object, Registry, SdfError, TypeSchema, Value};
use xip_core::XipIdentity;

/// `crush.capsule.release` v1 — publisher release attestation.
pub const RELEASE_V1: TypeSchema = TypeSchema::new("crush.capsule.release", 1)
    .required(&["name", "version", "repo", "tag", "rev", "caps"]);

/// `crush.capsule.evidence` v1 — REG-4 CI-signed capability & dependency
/// evidence (closes the `pull_request` untrusted-gate problem).
pub const EVIDENCE_V1: TypeSchema = TypeSchema::new("crush.capsule.evidence", 1).required(&[
    "name",
    "version",
    "rev",
    "actual_capabilities",
    "dependencies",
    "release_verified",
    "release_doc_id",
    "publisher_did",
    "signer_did",
]);

/// SDF/1 registry with `crush.capsule.release` v1 and `crush.capsule.evidence` v1.
pub fn registry() -> Registry {
    let mut r = Registry::sdf_v1();
    r.register(RELEASE_V1).expect("valid release schema");
    r.register(EVIDENCE_V1).expect("valid evidence schema");
    r
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Release {
    pub publisher_did: String,
    pub signer_did: String,
    pub name: String,
    pub version: String,
    pub repo: String,
    pub tag: String,
    pub rev: String,
    pub caps: Vec<String>,
    pub doc_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Evidence {
    pub ci_did: String,
    pub name: String,
    pub version: String,
    pub rev: String,
    pub actual_capabilities: Vec<String>,
    pub dependencies: Vec<String>,
    pub release_verified: bool,
    pub release_doc_id: String,
    pub publisher_did: String,
    pub signer_did: String,
    pub doc_id: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CapsuleSignError {
    Sdf(SdfError),
    Grant(GrantError),
    Shape(&'static str),
    UnauthorizedPackage { package: String },
}

impl std::fmt::Display for CapsuleSignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sdf(e) => write!(f, "sdf error: {e}"),
            Self::Grant(e) => write!(f, "grant error: {e}"),
            Self::Shape(field) => write!(f, "invalid shape for field `{field}`"),
            Self::UnauthorizedPackage { package } => {
                write!(f, "grant does not authorize `capsule.publish:{package}`")
            }
        }
    }
}

impl std::error::Error for CapsuleSignError {}

impl From<SdfError> for CapsuleSignError {
    fn from(e: SdfError) -> Self {
        Self::Sdf(e)
    }
}

impl From<GrantError> for CapsuleSignError {
    fn from(e: GrantError) -> Self {
        Self::Grant(e)
    }
}

pub struct ReleaseDraft<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub repo: &'a str,
    pub tag: &'a str,
    pub rev: &'a str,
    pub caps: &'a [&'a str],
}

pub struct EvidenceDraft<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub rev: &'a str,
    pub actual_capabilities: &'a [&'a str],
    pub dependencies: &'a [&'a str],
    pub release_verified: bool,
    pub release_doc_id: &'a str,
    pub publisher_did: &'a str,
    pub signer_did: &'a str,
}

fn req_nonempty_str(o: &Object, k: &'static str) -> Result<String, CapsuleSignError> {
    match o.get(k).and_then(Value::as_str) {
        Some(s) if !s.is_empty() => Ok(s.to_string()),
        _ => Err(CapsuleSignError::Shape(k)),
    }
}

fn req_str(o: &Object, k: &'static str) -> Result<String, CapsuleSignError> {
    match o.get(k).and_then(Value::as_str) {
        Some(s) => Ok(s.to_string()),
        _ => Err(CapsuleSignError::Shape(k)),
    }
}

fn req_str_array(o: &Object, k: &'static str) -> Result<Vec<String>, CapsuleSignError> {
    o.get(k)
        .and_then(Value::as_array)
        .ok_or(CapsuleSignError::Shape(k))?
        .iter()
        .map(|c| {
            c.as_str()
                .map(str::to_string)
                .ok_or(CapsuleSignError::Shape(k))
        })
        .collect()
}

fn is_sha40(rev: &str) -> bool {
    rev.len() == 40
        && rev
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Derive a W3C `did:key` (`did:key:z6Mk...`) from a raw 32-byte Ed25519 public key.
/// Used by external key-custody signers where raw private key bytes never leave
/// the custody host.
pub fn did_key_from_ed25519_pub(pub_bytes: &[u8; 32]) -> String {
    let mut prefixed = [0u8; 34];
    prefixed[0] = 0xed;
    prefixed[1] = 0x01;
    prefixed[2..].copy_from_slice(pub_bytes);
    format!("did:key:z{}", bs58::encode(prefixed).into_string())
}

/// Base64url encode without padding (RFC 4648 §5), matching `xip-core` SDF/1.
pub fn b64url_nopad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i] as u32;
        let b1 = if i + 1 < bytes.len() {
            bytes[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < bytes.len() {
            bytes[i + 2] as u32
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        if i + 2 < bytes.len() {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

/// Build the unsigned `crush.capsule.release` v1 SDF/1 payload object.
pub fn build_release_payload(iss_did: &str, iat: i64, d: &ReleaseDraft<'_>) -> Object {
    let v = Value::from_serde(&json!({
        "type": "crush.capsule.release",
        "v": 1,
        "iss": iss_did,
        "iat": iat,
        "name": d.name,
        "version": d.version,
        "repo": d.repo,
        "tag": d.tag,
        "rev": d.rev,
        "caps": d.caps,
    }))
    .expect("strings and integers only");
    match v {
        Value::Object(o) => o,
        _ => unreachable!(),
    }
}

/// Compute the canonical SDF/1 signing input bytes for a `crush.capsule.release` v1
/// payload, ready to pass to an external Ed25519 custody signer.
pub fn release_signing_input(payload: &Object) -> Result<Vec<u8>, CapsuleSignError> {
    Ok(sdf::signing_input("crush.capsule.release", 1, payload)?)
}

/// Assemble a JCS-encoded signed SDF/1 document from `payload` and a 64-byte
/// Ed25519 signature produced by an external custody signer.
pub fn assemble_signed_sdf(
    payload: &Object,
    signer_did: &str,
    sig_bytes: &[u8; 64],
) -> Result<Vec<u8>, CapsuleSignError> {
    let mut doc = payload.clone();
    let sig_entry = Value::from_serde(&json!([{
        "by": signer_did,
        "sig": b64url_nopad(sig_bytes),
    }]))
    .expect("valid sig json");
    doc.insert("sigs".to_string(), sig_entry);
    Ok(sdf::to_jcs(&doc)?)
}

/// Sign a `crush.capsule.release` v1 attestation using a `XipIdentity`.
pub fn sign_release(
    publisher: &XipIdentity,
    iat: i64,
    d: &ReleaseDraft<'_>,
) -> Result<Vec<u8>, CapsuleSignError> {
    let payload = build_release_payload(publisher.did(), iat, d);
    let doc = sdf::sign(&registry(), &payload, publisher)?;
    Ok(sdf::to_jcs(&doc)?)
}

/// Verify a `crush.capsule.release` v1 SDF/1 doc against trusted `anchors`
/// (pinned `publisher_did` values) using `xip_core::sdf::verify`.
pub fn verify_release(
    bytes: &[u8],
    anchors: &[&str],
    now: i64,
) -> Result<Release, CapsuleSignError> {
    let mut ctx = Context::new();
    for a in anchors {
        ctx = ctx.anchor(*a);
    }
    let ok = sdf::verify(bytes, "crush.capsule.release", &registry(), &ctx, now)?;
    let p = &ok.payload;
    let rev = req_nonempty_str(p, "rev")?;
    if !is_sha40(&rev) {
        return Err(CapsuleSignError::Shape("rev"));
    }
    let signer_did = req_nonempty_str(p, "iss")?;
    Ok(Release {
        publisher_did: ok.anchor.clone(),
        signer_did,
        name: req_nonempty_str(p, "name")?,
        version: req_nonempty_str(p, "version")?,
        repo: req_nonempty_str(p, "repo")?,
        tag: req_nonempty_str(p, "tag")?,
        rev,
        caps: req_str_array(p, "caps")?,
        doc_id: ok.doc_id,
    })
}

/// Verify an agent-signed `crush.capsule.release` v1 attestation backed by an
/// owner-issued `xip.grant` v1 chain (`capsule.publish:<name>`) and a fresh
/// `RevocationSnapshot`. Fails closed if the grant is expired, revoked, lacks
/// `capsule.publish:<name>`, or the snapshot is missing/stale.
pub fn verify_agent_release(
    release_bytes: &[u8],
    grant_bytes: &[u8],
    owner_anchors: &[&str],
    snapshot: Option<&RevocationSnapshot>,
    snapshot_max_age_secs: i64,
    now: i64,
) -> Result<Release, CapsuleSignError> {
    let policy = Policy {
        anchors: owner_anchors,
        snapshot_max_age_secs,
    };
    let grant = grant::verify_grant(grant_bytes, &policy, snapshot, now)?;
    let mut rel = verify_release(release_bytes, &[grant.sub.as_str()], now)?;
    let needed = Capability::parse(&format!("capsule.publish:{}", rel.name))
        .map_err(|_| CapsuleSignError::Shape("name"))?;
    if !grant.caps.covers(&needed) {
        return Err(CapsuleSignError::UnauthorizedPackage { package: rel.name });
    }
    // Trust root is the pinned owner DID; signer_did records the agent DID for attribution.
    rel.publisher_did = grant.root().to_string();
    rel.signer_did = grant.sub.clone();
    Ok(rel)
}

/// Sign REG-4 CI evidence (`crush.capsule.evidence` v1) with the registry CI key.
pub fn sign_evidence(
    ci_identity: &XipIdentity,
    iat: i64,
    d: &EvidenceDraft<'_>,
) -> Result<Vec<u8>, CapsuleSignError> {
    let payload = Value::from_serde(&json!({
        "type": "crush.capsule.evidence",
        "v": 1,
        "iss": ci_identity.did(),
        "iat": iat,
        "name": d.name,
        "version": d.version,
        "rev": d.rev,
        "actual_capabilities": d.actual_capabilities,
        "dependencies": d.dependencies,
        "release_verified": d.release_verified,
        "release_doc_id": d.release_doc_id,
        "publisher_did": d.publisher_did,
        "signer_did": d.signer_did,
    }))
    .expect("valid evidence json");
    let Value::Object(payload) = payload else {
        unreachable!()
    };
    let doc = sdf::sign(&registry(), &payload, ci_identity)?;
    Ok(sdf::to_jcs(&doc)?)
}

/// Verify a CI-signed `crush.capsule.evidence` v1 SDF/1 doc against trusted CI anchors.
pub fn verify_evidence(
    bytes: &[u8],
    ci_anchors: &[&str],
    now: i64,
) -> Result<Evidence, CapsuleSignError> {
    let mut ctx = Context::new();
    for a in ci_anchors {
        ctx = ctx.anchor(*a);
    }
    let ok = sdf::verify(bytes, "crush.capsule.evidence", &registry(), &ctx, now)?;
    let p = &ok.payload;
    let rev = req_nonempty_str(p, "rev")?;
    if !is_sha40(&rev) {
        return Err(CapsuleSignError::Shape("rev"));
    }
    let release_verified = p
        .get("release_verified")
        .and_then(|v| match v {
            Value::Bool(b) => Some(*b),
            _ => None,
        })
        .ok_or(CapsuleSignError::Shape("release_verified"))?;
    Ok(Evidence {
        ci_did: ok.anchor.clone(),
        name: req_nonempty_str(p, "name")?,
        version: req_nonempty_str(p, "version")?,
        rev,
        actual_capabilities: req_str_array(p, "actual_capabilities")?,
        dependencies: req_str_array(p, "dependencies")?,
        release_verified,
        release_doc_id: req_str(p, "release_doc_id")?,
        publisher_did: req_str(p, "publisher_did")?,
        signer_did: req_str(p, "signer_did")?,
        doc_id: ok.doc_id,
    })
}
