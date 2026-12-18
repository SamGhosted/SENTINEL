// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! `sentinel-keytool` — developer tool.
//!
//! ```text
//! sentinel-keytool dev-ceremony <outdir> <CC> <min_lat,min_lon,max_lat,max_lon> [now]
//! sentinel-keytool verify-alert <root.pub> <envelope> [now]
//! sentinel-keytool verify-pack  <root.pub> <manifest.spk> [now]
//! sentinel-keytool relay-claim  <secret-hex> <tag-hex> <ts>   (JSON claim body)
//! sentinel-keytool relay-take   <secret-hex> <tag-hex> <ts>   ("ts nonce sig")
//! sentinel-keytool dev-alert    <devdir> <actual|exercise> <lat,lon> <now> <out>
//! sentinel-keytool dev-pack     <devdir> <CC> <version> <now> <outdir>
//! ```
//!
//! `dev-ceremony` creates **throwaway development keys** (root, one alert
//! issuer, one pack signer) in `outdir`, which must stay out of Git
//! (`.sentinel-dev/` is ignored). The real root key is generated during the
//! documented ceremony, inside a hardware vault (D11) — never with this tool.

use sentinel_alert::cert::{RootAuthority, body_for};
use sentinel_alert::geo::BBox;
use sentinel_alert::verify::{Verdict, Verifier};
use sentinel_crypto::sign::{SigningKey, hex};
use sentinel_pack::manifest::{PackVerifier, SignerBody, SignerCert};
use sentinel_tools::{decode_root, encode_root};
use std::process::exit;

fn die(msg: &str) -> ! {
    eprintln!("sentinel-keytool: {msg}");
    exit(2)
}

fn now_arg(a: Option<&String>) -> u64 {
    match a {
        Some(s) => s.parse().unwrap_or_else(|_| die("bad time")),
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    }
}

fn write_secret(path: &std::path::Path, data: &str) {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .unwrap_or_else(|e| die(&e.to_string()));
        f.write_all(data.as_bytes())
            .unwrap_or_else(|e| die(&e.to_string()));
    }
    #[cfg(not(unix))]
    std::fs::write(path, data).unwrap_or_else(|e| die(&e.to_string()));
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("dev-ceremony") if args.len() >= 4 => {
            let out = std::path::Path::new(&args[1]);
            let cc = &args[2];
            let z: Vec<f64> = args[3]
                .split(',')
                .map(|x| x.parse().unwrap_or_else(|_| die("bad zone")))
                .collect();
            if z.len() != 4 {
                die("zone must be min_lat,min_lon,max_lat,max_lon");
            }
            let now = now_arg(args.get(4));
            std::fs::create_dir_all(out).unwrap_or_else(|e| die(&e.to_string()));
            let root = RootAuthority::generate().unwrap_or_else(|_| die("rng"));
            let issuer = SigningKey::generate().unwrap_or_else(|_| die("rng"));
            let zone = BBox {
                min_lat: z[0],
                min_lon: z[1],
                max_lat: z[2],
                max_lon: z[3],
            };
            let body = body_for(
                &issuer.verifying_key(),
                1,
                &format!("{cc}/dev"),
                cc,
                &[
                    "Met",
                    "Geo",
                    "Safety",
                    "Fire",
                    "Health",
                    "Env",
                    "Infra",
                    "Transport",
                    "Other",
                ],
                vec![zone],
                vec![cc.clone()],
                now.saturating_sub(3600),
            );
            let cert = root.issue(&body).unwrap_or_else(|e| die(&e.to_string()));
            let packer = SigningKey::generate().unwrap_or_else(|_| die("rng"));
            let pcert = SignerCert::issue(
                &root,
                &SignerBody {
                    serial: 1,
                    country: cc.clone(),
                    key: hex(packer.verifying_key().as_bytes()),
                    not_before: now.saturating_sub(3600),
                    not_after: now + 300 * 86_400,
                },
            )
            .unwrap_or_else(|e| die(&e.to_string()));
            std::fs::write(out.join("root.pub"), encode_root(&root.verifying_key()))
                .unwrap_or_else(|e| die(&e.to_string()));
            std::fs::write(out.join("issuer.cert"), cert.encode())
                .unwrap_or_else(|e| die(&e.to_string()));
            write_secret(
                &out.join("issuer.key"),
                &hex(&issuer.seed().unwrap_or_else(|_| die("seed"))),
            );
            std::fs::write(out.join("pack-signer.cert"), pcert_bytes(&pcert))
                .unwrap_or_else(|e| die(&e.to_string()));
            write_secret(
                &out.join("pack-signer.key"),
                &hex(&packer.seed().unwrap_or_else(|_| die("seed"))),
            );
            eprintln!(
                "DEVELOPMENT KEYS ONLY — never use them in production. Written to {}",
                out.display()
            );
        }
        Some("dev-pack") if args.len() >= 6 => {
            // Test fixture for the native apps: a small pack signed with the
            // throwaway pack signer of `dev-ceremony`, as the server serves it
            // (manifest.spk, chunks/<sha256>) and as one bundle file
            // (<CC>.spkb). Its texts are marked as test data.
            let dir = std::path::Path::new(&args[1]);
            let cc = &args[2];
            let version: u64 = args[3].parse().unwrap_or_else(|_| die("bad version"));
            let now = now_arg(args.get(4));
            let out = std::path::Path::new(&args[5]);
            let read = |f: &str| std::fs::read(dir.join(f)).unwrap_or_else(|e| die(&e.to_string()));
            let cert = SignerCert::decode(&read("pack-signer.cert"))
                .unwrap_or_else(|_| die("pack-signer.cert"));
            let seed = sentinel_crypto::sign::unhex(
                String::from_utf8_lossy(&read("pack-signer.key")).trim(),
            )
            .unwrap_or_else(|_| die("pack-signer.key"));
            let key = SigningKey::from_seed(&seed).unwrap_or_else(|_| die("pack-signer.key"));
            let core = serde_json::json!({
                "country": cc, "languages": ["fr"],
                "emergency_numbers": [{"service": "Urgence européenne", "number": "112"}, {"service": "SAMU", "number": "15"}],
                "alert_issuer_certs": [hex(&read("issuer.cert"))],
            });
            let doc = |id: &str, title: &str, medical: bool| {
                serde_json::json!({
                    "meta": {"id": id, "kind": "Academy", "title": title, "lang": "fr", "path": format!("docs/{id}.json"),
                        "owner": "[TEST] données de test", "validated_at": now - 86_400, "review_at": now + 300 * 86_400,
                        "medical": medical, "medical_validated_by": if medical { Some("[TEST]") } else { None }},
                    "sections": [{"heading": "[TEST]", "text": format!("[TEST] {title} : appelez le 112 en cas d'urgence.")}],
                })
            };
            let path = serde_json::json!({"id": "test-secours", "kind": "Academy", "title": "[TEST] Parcours",
                "levels": [{"title": "[TEST] Niveau 1", "steps": ["test-alerter", "test-pls"]}]});
            // A tiny map: a PMTiles v3 header valid for its size (empty
            // tiles, enough to exercise validation and style building), one
            // overlay of shelters, one glyph range.
            let mut tiles = vec![0u8; 1277];
            tiles[..7].copy_from_slice(b"PMTiles");
            tiles[7] = 3;
            for (i, v) in [
                (8usize, 127u64),
                (16, 100),
                (24, 227),
                (32, 50),
                (56, 277),
                (64, 1000),
            ] {
                tiles[i..i + 8].copy_from_slice(&v.to_le_bytes());
            }
            tiles[99] = 1;
            tiles[101] = 14;
            for (i, v) in [
                (102usize, -5.5f64),
                (106, 41.0),
                (110, 10.0),
                (114, 51.5),
                (119, 2.35),
                (123, 48.85),
            ] {
                tiles[i..i + 4].copy_from_slice(&((v * 1e7) as i32).to_le_bytes());
            }
            tiles[118] = 5;
            let shelters = serde_json::json!({"type": "FeatureCollection", "features": [
                {"type": "Feature", "geometry": {"type": "Point", "coordinates": [2.35, 48.85]},
                 "properties": {"name": "[TEST] Abri"}}]});
            let blobs: Vec<(String, Vec<u8>)> = vec![
                ("maps/test.pmtiles".into(), tiles),
                (
                    "maps/shelters.geojson".into(),
                    shelters.to_string().into_bytes(),
                ),
                ("glyphs/NotoSans-Regular/0-255.pbf".into(), vec![0u8; 16]),
                ("core.json".into(), core.to_string().into_bytes()),
                (
                    "docs/test-alerter.json".into(),
                    doc("test-alerter", "[TEST] Alerter", false)
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "docs/test-pls.json".into(),
                    doc("test-pls", "[TEST] Position d'attente", true)
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "paths/test-secours.json".into(),
                    path.to_string().into_bytes(),
                ),
            ];
            let files: Vec<(&str, &[u8])> = blobs
                .iter()
                .map(|(p, b)| (p.as_str(), b.as_slice()))
                .collect();
            let m = sentinel_pack::manifest::Manifest::build(cc, version, now, &files)
                .unwrap_or_else(|e| die(&e.to_string()));
            let signed = sentinel_pack::manifest::SignedManifest::sign(&cert, &key, &m)
                .unwrap_or_else(|e| die(&e.to_string()))
                .encode();
            let chunks = sentinel_pack::sync::MemorySource::from_files(&files);
            std::fs::create_dir_all(out.join("chunks")).unwrap_or_else(|e| die(&e.to_string()));
            std::fs::write(out.join("manifest.spk"), &signed)
                .unwrap_or_else(|e| die(&e.to_string()));
            for (h, c) in &chunks.0 {
                std::fs::write(out.join("chunks").join(h), c)
                    .unwrap_or_else(|e| die(&e.to_string()));
            }
            // The bundle, written by an installation like a phone would.
            let root = decode_root(String::from_utf8_lossy(&read("root.pub")).trim())
                .unwrap_or_else(|| die("root.pub"));
            let tmp = out.join("install.tmp");
            let mut pm = sentinel_pack::sync::PackManager::open(
                &tmp,
                PackVerifier::new(&[root]),
                sentinel_pack::sync::MemoryGuard::default(),
            )
            .unwrap_or_else(|e| die(&e.to_string()));
            let offer = pm
                .offer(&signed, now)
                .unwrap_or_else(|e| die(&e.to_string()));
            pm.install(&offer, &chunks)
                .unwrap_or_else(|e| die(&e.to_string()));
            let mut f = std::fs::File::create(out.join(format!("{cc}.spkb")))
                .unwrap_or_else(|e| die(&e.to_string()));
            pm.export_bundle(cc, &mut f)
                .unwrap_or_else(|e| die(&e.to_string()));
            drop(pm);
            let _ = std::fs::remove_dir_all(&tmp);
        }
        Some("dev-alert") if args.len() >= 6 => {
            // Test fixture for the native apps: signs a sample alert with the
            // throwaway issuer of `dev-ceremony`.
            let dir = std::path::Path::new(&args[1]);
            let read = |f: &str| std::fs::read(dir.join(f)).unwrap_or_else(|e| die(&e.to_string()));
            let cert = sentinel_alert::cert::SignedCert::decode(&read("issuer.cert"))
                .unwrap_or_else(|_| die("issuer.cert"));
            let seed =
                sentinel_crypto::sign::unhex(String::from_utf8_lossy(&read("issuer.key")).trim())
                    .unwrap_or_else(|_| die("issuer.key"));
            let key = SigningKey::from_seed(&seed).unwrap_or_else(|_| die("issuer.key"));
            let status = match args[2].as_str() {
                "actual" => sentinel_alert::cap::Status::Actual,
                "exercise" => sentinel_alert::cap::Status::Exercise,
                _ => die("status must be actual or exercise"),
            };
            let c: Vec<f64> = args[3]
                .split(',')
                .map(|x| x.parse().unwrap_or_else(|_| die("bad point")))
                .collect();
            if c.len() != 2 {
                die("point must be lat,lon");
            }
            let now = now_arg(args.get(4));
            use sentinel_alert::cap::*;
            let alert = Alert {
                identifier: format!("DEV-{now}"),
                country: serde_json::from_slice::<sentinel_alert::cert::IssuerCertBody>(&cert.body)
                    .unwrap_or_else(|_| die("issuer.cert"))
                    .country,
                sent: now,
                expires: now + 6 * 3600,
                status,
                msg_type: MsgType::Alert,
                references: vec![],
                category: "Met".into(),
                event: "Crue".into(),
                urgency: Urgency::Immediate,
                severity: Severity::Severe,
                certainty: Certainty::Observed,
                language: "fr".into(),
                headline: "Crue : montez dans les étages".into(),
                description: String::new(),
                instruction: "Rejoignez les étages, n'utilisez pas votre voiture.".into(),
                areas: vec![Area {
                    desc: "Zone d'essai".into(),
                    polygons: vec![],
                    geocodes: vec![],
                    circles: vec![Circle {
                        center: sentinel_alert::geo::Point {
                            lat: c[0],
                            lon: c[1],
                        },
                        radius_km: 10.0,
                    }],
                }],
                source: SourceRef {
                    sender: "dev@example.invalid".into(),
                    identifier: format!("DEV-{now}"),
                    authority_signature_verified: false,
                },
            };
            let env = sentinel_alert::envelope::SignedAlert::sign(
                &sentinel_alert::cert::Issuer { cert, key },
                &alert,
                true,
            )
            .unwrap_or_else(|e| die(&e.to_string()));
            std::fs::write(&args[5], env.encode()).unwrap_or_else(|e| die(&e.to_string()));
        }
        Some("verify-alert") if args.len() >= 3 => {
            let root = decode_root(
                &std::fs::read_to_string(&args[1]).unwrap_or_else(|e| die(&e.to_string())),
            )
            .unwrap_or_else(|| die("bad root"));
            let env = std::fs::read(&args[2]).unwrap_or_else(|e| die(&e.to_string()));
            match Verifier::new(&[root]).verify(&env, now_arg(args.get(3))) {
                Verdict::Official(v) => println!(
                    "OFFICIAL {} {} {}",
                    v.issuer_id, v.alert.country, v.alert.identifier
                ),
                Verdict::Exercise(v) => println!("EXERCISE {}", v.alert.identifier),
                Verdict::Rejected(r) => {
                    println!("REJECTED {r:?}");
                    exit(1)
                }
            }
        }
        Some("verify-pack") if args.len() >= 3 => {
            let root = decode_root(
                &std::fs::read_to_string(&args[1]).unwrap_or_else(|e| die(&e.to_string())),
            )
            .unwrap_or_else(|| die("bad root"));
            let m = std::fs::read(&args[2]).unwrap_or_else(|e| die(&e.to_string()));
            match PackVerifier::new(&[root]).verify(&m, now_arg(args.get(3))) {
                Ok(m) => println!("PACK {} v{} {} files", m.country, m.version, m.files.len()),
                Err(e) => {
                    println!("REJECTED {e}");
                    exit(1)
                }
            }
        }
        Some("relay-claim") if args.len() >= 4 => {
            let (secret, tag, ts) = relay_args(&args);
            println!(
                "{}",
                sentinel_core::relay::claim_body(&secret, &tag, ts)
                    .unwrap_or_else(|_| die("claim"))
            );
        }
        Some("relay-take") if args.len() >= 4 => {
            let (secret, tag, ts) = relay_args(&args);
            let (ts, nonce, sig) = sentinel_core::relay::take_headers(&secret, &tag, ts)
                .unwrap_or_else(|_| die("take"));
            println!("{ts} {nonce} {sig}");
        }
        _ => die(
            "usage: dev-ceremony | verify-alert | verify-pack | relay-claim | relay-take (see source header)",
        ),
    }
}

fn relay_args(args: &[String]) -> ([u8; 32], [u8; 16], i64) {
    let secret: [u8; 32] = sentinel_crypto::sign::unhex(&args[1])
        .ok()
        .and_then(|v| v.try_into().ok())
        .unwrap_or_else(|| die("secret: 64 hex chars"));
    let tag: [u8; 16] = sentinel_crypto::sign::unhex(&args[2])
        .ok()
        .and_then(|v| v.try_into().ok())
        .unwrap_or_else(|| die("tag: 32 hex chars"));
    (secret, tag, args[3].parse().unwrap_or_else(|_| die("ts")))
}

fn pcert_bytes(c: &SignerCert) -> Vec<u8> {
    c.encode()
}
