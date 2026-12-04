//! Integration tests for `capsule-sign` against public crates.io `xip-core = "=0.1.0"`:
//! 1. External Ed25519 custody signer -> `xip_core::sdf::verify`.
//! 2. CI-signed `crush.capsule.evidence` v1 roundtrip & untrusted CI rejection.
//! 3. Owner -> agent `xip.grant` v1 delegation (`capsule.publish:<pkg>`) with
//!    fresh `RevocationSnapshot`, revocation, expiry, stale snapshot, and wrong-package checks.

use capsule_sign::{
    assemble_signed_sdf, build_release_payload, did_key_from_ed25519_pub, release_signing_input,
    sign_evidence, sign_release, verify_agent_release, verify_evidence, verify_release,
    CapsuleSignError, EvidenceDraft, ReleaseDraft,
};
use ed25519_dalek::{Signer, SigningKey};
use xip_core::grant::{sign_grant, sign_revoke, sign_snapshot, GrantSpec, RevocationSnapshot};
use xip_core::XipIdentity;

const IAT: i64 = 1_791_288_000;
const REV: &str = "8c5f03c2468fd3173ae0d735fd42edefc21e71d2";

#[test]
fn external_ed25519_signer_signs_sdf1_release_and_xip_core_verifies() {
    let sk = SigningKey::generate(&mut rand::rngs::OsRng);
    let pub_bytes = sk.verifying_key().to_bytes();
    let publisher_did = did_key_from_ed25519_pub(&pub_bytes);
    assert!(publisher_did.starts_with("did:key:z6Mk"), "{publisher_did}");

    let draft = ReleaseDraft {
        name: "toml",
        version: "0.1.0",
        repo: "https://github.com/nixpt/toml-crush",
        tag: "v0.1.0",
        rev: REV,
        caps: &[],
    };
    let payload = build_release_payload(&publisher_did, IAT, &draft);
    let input = release_signing_input(&payload).expect("signing input");
    let sig_bytes = sk.sign(&input).to_bytes();
    let doc_bytes = assemble_signed_sdf(&payload, &publisher_did, &sig_bytes).expect("assemble");

    let verified = verify_release(&doc_bytes, &[&publisher_did], IAT + 60)
        .expect("xip-core must verify externally signed SDF/1 release");
    assert_eq!(verified.publisher_did, publisher_did);
    assert_eq!(verified.signer_did, publisher_did);
    assert_eq!(verified.name, "toml");
    assert_eq!(verified.version, "0.1.0");
    assert_eq!(verified.rev, REV);
    assert!(verified.caps.is_empty());
    assert!(verified.doc_id.starts_with("sha256:"));

    // Untrusted anchor is rejected (fail closed).
    let stranger = XipIdentity::generate();
    let err = verify_release(&doc_bytes, &[stranger.did()], IAT + 60)
        .expect_err("untrusted publisher DID must fail");
    assert!(matches!(err, CapsuleSignError::Sdf(_)), "{err:?}");

    // Tampered payload fails verification.
    let tampered = String::from_utf8(doc_bytes).unwrap().replace("0.1.0", "0.1.1");
    assert!(verify_release(tampered.as_bytes(), &[&publisher_did], IAT + 60).is_err());
}

#[test]
fn ci_signed_evidence_roundtrip_and_untrusted_ci_rejected() {
    let publisher = XipIdentity::generate();
    let ci_key = XipIdentity::generate();
    let rel_bytes = sign_release(
        &publisher,
        IAT,
        &ReleaseDraft {
            name: "semver",
            version: "0.1.0",
            repo: "https://github.com/nixpt/semver-crush",
            tag: "v0.1.0",
            rev: REV,
            caps: &[],
        },
    )
    .expect("sign release");
    let rel = verify_release(&rel_bytes, &[publisher.did()], IAT + 10).expect("verify release");

    let ev_bytes = sign_evidence(
        &ci_key,
        IAT + 15,
        &EvidenceDraft {
            name: "semver",
            version: "0.1.0",
            rev: REV,
            actual_capabilities: &[],
            dependencies: &[],
            release_verified: true,
            release_doc_id: &rel.doc_id,
            publisher_did: &rel.publisher_did,
            signer_did: &rel.signer_did,
        },
    )
    .expect("sign evidence");

    let ev = verify_evidence(&ev_bytes, &[ci_key.did()], IAT + 30).expect("verify evidence");
    assert!(ev.release_verified);
    assert_eq!(ev.release_doc_id, rel.doc_id);
    assert_eq!(ev.publisher_did, publisher.did());

    // Evidence signed by a non-CI key is rejected.
    assert!(verify_evidence(&ev_bytes, &[publisher.did()], IAT + 30).is_err());
}

#[test]
fn agent_release_with_owner_grant_chain_and_revocation_checks() {
    let owner = XipIdentity::generate();
    let agent = XipIdentity::generate();
    let distributor = XipIdentity::generate();

    // Owner issues a scoped `capsule.publish:toml` grant to `agent`.
    let grant_bytes = sign_grant(
        &GrantSpec {
            sub: agent.did().to_string(),
            caps: vec!["capsule.publish:toml".to_string()],
            iat: IAT,
            exp: IAT + 3600,
            ..Default::default()
        },
        &owner,
    )
    .expect("sign grant");

    // Agent signs a release for `toml`.
    let toml_rel = sign_release(
        &agent,
        IAT + 10,
        &ReleaseDraft {
            name: "toml",
            version: "0.1.0",
            repo: "https://github.com/nixpt/toml-crush",
            tag: "v0.1.0",
            rev: REV,
            caps: &[],
        },
    )
    .expect("sign agent release");

    // Fresh empty revocation snapshot signed by distributor.
    let snap_bytes = sign_snapshot(&[], IAT + 20, &distributor).expect("sign snapshot");
    let snap =
        RevocationSnapshot::verify(&snap_bytes, &[distributor.did()], IAT + 30).expect("snap");

    // 1. Valid agent release verifies under owner's pinned anchor.
    let ok = verify_agent_release(
        &toml_rel,
        &grant_bytes,
        &[owner.did()],
        Some(&snap),
        300,
        IAT + 30,
    )
    .expect("agent release with valid grant must verify");
    assert_eq!(ok.publisher_did, owner.did());
    assert_eq!(ok.signer_did, agent.did());
    assert_eq!(ok.name, "toml");

    // 2. Missing revocation snapshot fails closed.
    assert!(
        verify_agent_release(&toml_rel, &grant_bytes, &[owner.did()], None, 300, IAT + 30).is_err()
    );

    // 3. Stale revocation snapshot (> max_age) fails closed.
    assert!(verify_agent_release(
        &toml_rel,
        &grant_bytes,
        &[owner.did()],
        Some(&snap),
        300,
        IAT + 400
    )
    .is_err());

    // 4. Expired grant fails closed.
    let late_snap = RevocationSnapshot::no_revocations(IAT + 4000);
    assert!(verify_agent_release(
        &toml_rel,
        &grant_bytes,
        &[owner.did()],
        Some(&late_snap),
        300,
        IAT + 4000
    )
    .is_err());

    // 5. Wrong package (`semver` with a `capsule.publish:toml` grant) is rejected.
    let semver_rel = sign_release(
        &agent,
        IAT + 10,
        &ReleaseDraft {
            name: "semver",
            version: "0.1.0",
            repo: "https://github.com/nixpt/semver-crush",
            tag: "v0.1.0",
            rev: REV,
            caps: &[],
        },
    )
    .expect("sign semver");
    let err = verify_agent_release(
        &semver_rel,
        &grant_bytes,
        &[owner.did()],
        Some(&snap),
        300,
        IAT + 30,
    )
    .expect_err("wrong package must fail");
    assert_eq!(
        err,
        CapsuleSignError::UnauthorizedPackage {
            package: "semver".to_string()
        }
    );

    // 6. Revoked grant fails closed once owner's `xip.revoke` is in the snapshot.
    let verified_grant = xip_core::grant::verify_grant(
        &grant_bytes,
        &xip_core::grant::Policy {
            anchors: &[owner.did()],
            snapshot_max_age_secs: 300,
        },
        Some(&snap),
        IAT + 30,
    )
    .unwrap();
    let rev_bytes = sign_revoke(&verified_grant.doc_id, IAT + 40, &owner).expect("sign revoke");
    let rev_snap_bytes =
        sign_snapshot(&[rev_bytes], IAT + 45, &distributor).expect("rev snap");
    let rev_snap =
        RevocationSnapshot::verify(&rev_snap_bytes, &[distributor.did()], IAT + 50).unwrap();
    assert!(verify_agent_release(
        &toml_rel,
        &grant_bytes,
        &[owner.did()],
        Some(&rev_snap),
        300,
        IAT + 50
    )
    .is_err());
}
