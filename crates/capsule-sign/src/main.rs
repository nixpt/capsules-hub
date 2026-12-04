//! Thin CLI for verifying `crush.capsule.release` v1 and `crush.capsule.evidence` v1
//! SDF/1 documents via `xip_core::sdf::verify`.

use std::time::{SystemTime, UNIX_EPOCH};

use capsule_sign::{verify_evidence, verify_release};
use serde_json::json;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "usage: capsule-sign <verify-release|verify-evidence> --doc <path> --anchor <did> [--now <unix>]"
        );
        std::process::exit(2);
    }
    let cmd = args[1].as_str();
    let mut doc_path: Option<String> = None;
    let mut anchors: Vec<String> = Vec::new();
    let mut now = now_unix();

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--doc" if i + 1 < args.len() => {
                doc_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--anchor" if i + 1 < args.len() => {
                anchors.push(args[i + 1].clone());
                i += 2;
            }
            "--now" if i + 1 < args.len() => {
                now = args[i + 1].parse::<i64>().unwrap_or_else(|_| {
                    eprintln!("invalid --now integer");
                    std::process::exit(2);
                });
                i += 2;
            }
            other => {
                eprintln!("unexpected argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let Some(path) = doc_path else {
        eprintln!("missing --doc <path>");
        std::process::exit(2);
    };
    let bytes = std::fs::read(&path).unwrap_or_else(|e| {
        eprintln!("failed to read {path}: {e}");
        std::process::exit(2);
    });
    let anchor_refs: Vec<&str> = anchors.iter().map(String::as_str).collect();

    match cmd {
        "verify-release" => match verify_release(&bytes, &anchor_refs, now) {
            Ok(rel) => {
                println!(
                    "{}",
                    json!({
                        "verified": true,
                        "release": rel,
                    })
                );
            }
            Err(e) => {
                println!(
                    "{}",
                    json!({
                        "verified": false,
                        "error": e.to_string(),
                    })
                );
                std::process::exit(1);
            }
        },
        "verify-evidence" => match verify_evidence(&bytes, &anchor_refs, now) {
            Ok(ev) => {
                println!(
                    "{}",
                    json!({
                        "verified": true,
                        "evidence": ev,
                    })
                );
            }
            Err(e) => {
                println!(
                    "{}",
                    json!({
                        "verified": false,
                        "error": e.to_string(),
                    })
                );
                std::process::exit(1);
            }
        },
        other => {
            eprintln!("unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}
