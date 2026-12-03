# Capsule Signing Design (`xip-core` SDF/1)

> **HOLD STATUS:** Local draft on branch `agent/vyoma/SIGNING-XIP`. Push and
> live registry rollout wait on `vega` review and captain go-ahead.

## Overview

1. **Publisher release attestation (`crush.capsule.release` v1)**
   - Signed SDF/1 document (`xip-core = "=0.1.0"`, `xip-cap = "=0.1.0"`):
     `name`, `version`, `repo`, `tag`, `rev`, `caps` (`fs.*` capability names).
   - Each `packages/<name>.toml` may pin `publisher_did = "did:key:z6Mk..."` as
     the trust anchor (SDF/1 has no default trust anchor; an unpinned key fails
     closed with `untrusted-signer`).
2. **Single-implementation rule (XIP-1)**
   - All SDF/1 signature, JCS, grant-chain, and trust-anchor verification runs
     in `crates/capsule-sign` via `xip_core::sdf::verify` and
     `xip_core::grant::verify_grant`.
   - The pure-Crush hub (`src/registry.crush`) **never** reimplements SDF/1
     verification; it only consumes `release_verified`, `release_doc_id`,
     `publisher_did`, `signer_did`, and `signer_agent` from CI-signed evidence
     (`crush.capsule.evidence` v1).
3. **External key custody**
   - `capsule-sign` exposes `did_key_from_ed25519_pub`, `build_release_payload`,
     `release_signing_input`, and `assemble_signed_sdf` so external Ed25519
     key-custody hosts (e.g. hardware or `memfd_secret`-backed signers where raw
     key bytes never enter the Crush VM) can sign canonical SDF/1 payloads that
     verify directly under `xip_core::sdf::verify`.
4. **Org-owned agents & `THREAT_MODEL` caveat**
   - Canonical agent name format: owner-first `nixpt.<agent>` (e.g.
     `nixpt.vyoma`; `@` is display prefix only).
   - A `crush.capsule.release` doc may be signed by an agent key via
     `verify_agent_release` **only if** it carries a valid owner-issued
     `xip.grant` v1 chain authorizing `capsule.publish:<package>` to the agent's
     `did:key` (`sub`), anchored on the pinned owner `publisher_did`.
   - **Caveat (`THREAT_MODEL`):** Co-resident agents share one OS `uid`, so an
     agent signature provides **attribution**, not authenticity against another
     co-resident agent. The owner grant (`publisher_did`) is the trust root;
     separate custody (`memfd_secret` handles or per-agent `uid`) is what
     strengthens agent-key isolation.
5. **Offline revocation**
   - Every `xip.grant` requires `exp`.
   - `xip.revoke` documents are distributed as a signed `xip.revoke-snapshot`.
   - `verify_agent_release` accepts a grant offline only if unexpired **and**
     the revocation snapshot is younger than the verifier-configured
     `snapshot_max_age_secs` (a verifier parameter, not a wire field); missing
     or stale snapshots fail closed.
