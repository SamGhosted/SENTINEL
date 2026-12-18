#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).
//! Country pack acceptance tests (§6, §14).

use sentinel_alert::cert::RootAuthority;
use sentinel_crypto::sign::{SigningKey, hex};
use sentinel_pack::PackError;
use sentinel_pack::contents::{CORE_PATH, CountryCore};
use sentinel_pack::manifest::{
    CHUNK, Manifest, PackVerifier, SignedManifest, SignerBody, SignerCert,
};
use sentinel_pack::sync::{ChunkSource, MemoryGuard, MemorySource, PackManager};
use std::cell::Cell;

const NOW: u64 = 1_800_000_000;

struct Factory {
    root: RootAuthority,
    cert: SignerCert,
    key: SigningKey,
}

fn factory(country: &str) -> Factory {
    let root = RootAuthority::generate().unwrap();
    signer(root, country)
}

fn signer(root: RootAuthority, country: &str) -> Factory {
    let key = SigningKey::generate().unwrap();
    let cert = SignerCert::issue(
        &root,
        &SignerBody {
            serial: 1,
            country: country.into(),
            key: hex(key.verifying_key().as_bytes()),
            not_before: NOW - 10,
            not_after: NOW + 30 * 86_400,
        },
    )
    .unwrap();
    Factory { root, cert, key }
}

fn core() -> Vec<u8> {
    br#"{"country":"FR","languages":["fr"],"emergency_numbers":[{"service":"Urgence europeenne","number":"112"},{"service":"SAMU","number":"15"}],"radio":{"lora":[{"min_mhz":868.0,"max_mhz":868.6,"max_power_dbm":14.0,"max_duty_cycle_pct":1.0}]}}"#.to_vec()
}

fn big(seed: u8) -> Vec<u8> {
    let mut x = u32::from(seed) | 1;
    (0..CHUNK * 3 + 100)
        .map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        })
        .collect()
}

fn publish(f: &Factory, version: u64, files: &[(&str, &[u8])]) -> Vec<u8> {
    let m = Manifest::build("FR", version, NOW - 100 + version, files).unwrap();
    SignedManifest::sign(&f.cert, &f.key, &m).unwrap().encode()
}

fn manager(f: &Factory, dir: &std::path::Path) -> PackManager<MemoryGuard> {
    PackManager::open(
        dir,
        PackVerifier::new(&[f.root.verifying_key()]),
        MemoryGuard::default(),
    )
    .unwrap()
}

struct Counting<'a>(&'a dyn ChunkSource, Cell<usize>);
impl ChunkSource for Counting<'_> {
    fn chunk(&self, h: &str) -> Option<Vec<u8>> {
        self.1.set(self.1.get() + 1);
        self.0.chunk(h)
    }
}

#[test]
fn install_then_delta_update_and_display_date() {
    let f = factory("FR");
    let dir = tempfile::tempdir().unwrap();
    let mut pm = manager(&f, dir.path());
    let (c, m1) = (core(), big(1));
    let files1: Vec<(&str, &[u8])> = vec![(CORE_PATH, &c), ("maps/region.pmtiles", &m1)];
    let server = MemorySource::from_files(&files1);
    let offer = pm.offer(&publish(&f, 1, &files1), NOW).unwrap();
    assert_eq!(offer.needed.len(), 1 + 4);
    let info = pm.install(&offer, &server).unwrap();
    assert_eq!((info.version, info.updated_at), (1, NOW - 99));
    let parsed = CountryCore::parse(&pm.read("FR", CORE_PATH).unwrap()).unwrap();
    assert_eq!(parsed.emergency_numbers[0].number, "112");

    // v2 changes one byte in the last chunk of the map: one chunk downloaded.
    let mut m2 = m1.clone();
    m2[CHUNK * 3 + 5] ^= 0xFF;
    let files2: Vec<(&str, &[u8])> = vec![(CORE_PATH, &c), ("maps/region.pmtiles", &m2)];
    let server2 = MemorySource::from_files(&files2);
    let offer2 = pm.offer(&publish(&f, 2, &files2), NOW).unwrap();
    assert_eq!(offer2.needed.len(), 1);
    let counting = Counting(&server2, Cell::new(0));
    pm.install(&offer2, &counting).unwrap();
    assert_eq!(
        counting.1.get(),
        1,
        "delta update fetched only the changed chunk"
    );
    assert_eq!(pm.read("FR", "maps/region.pmtiles").unwrap(), m2);

    // Reopen with the persistent guard: info persists.
    let guard = pm.into_guard();
    let pm = PackManager::open(
        dir.path(),
        PackVerifier::new(&[f.root.verifying_key()]),
        guard.clone(),
    )
    .unwrap();
    assert_eq!(pm.info("FR").unwrap().version, 2);
    // Files rolled back on disk (older manifest.json) are ignored at reopen.
    let older = serde_json::to_vec(&offer.manifest).unwrap();
    std::fs::write(dir.path().join("FR").join("manifest.json"), older).unwrap();
    let pm = PackManager::open(
        dir.path(),
        PackVerifier::new(&[f.root.verifying_key()]),
        guard,
    )
    .unwrap();
    assert!(pm.info("FR").is_none(), "rolled-back manifest accepted");
}

#[test]
fn rollback_is_refused() {
    let f = factory("FR");
    let dir = tempfile::tempdir().unwrap();
    let mut pm = manager(&f, dir.path());
    let c = core();
    let files: Vec<(&str, &[u8])> = vec![(CORE_PATH, &c)];
    let src = MemorySource::from_files(&files);
    let v1 = publish(&f, 1, &files);
    let v2 = publish(&f, 2, &files);
    let o2 = pm.offer(&v2, NOW).unwrap();
    pm.install(&o2, &src).unwrap();
    assert_eq!(
        pm.offer(&v1, NOW).unwrap_err(),
        PackError::Rollback {
            offered: 1,
            installed: 2
        }
    );
    assert_eq!(
        pm.offer(&v2, NOW).unwrap_err(),
        PackError::Rollback {
            offered: 2,
            installed: 2
        }
    );
}

#[test]
fn peer_to_peer_sharing_and_altered_chunk_refused() {
    let f = factory("FR");
    let (da, db, dc) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let mut alice = manager(&f, da.path());
    let (c, m) = (core(), big(9));
    let files: Vec<(&str, &[u8])> = vec![(CORE_PATH, &c), ("maps/region.pmtiles", &m)];
    let o = alice.offer(&publish(&f, 3, &files), NOW).unwrap();
    alice
        .install(&o, &MemorySource::from_files(&files))
        .unwrap();

    // Bob gets the pack from Alice only (no server): manifest + chunks.
    let mut bob = manager(&f, db.path());
    let shared = alice.signed_manifest("FR").unwrap();
    let ob = bob.offer(&shared, NOW).unwrap();
    bob.install(&ob, &alice).unwrap();
    assert_eq!(bob.read("FR", "maps/region.pmtiles").unwrap(), m);

    // A malicious neighbour alters one chunk: refused, nothing installed.
    struct Evil<'a>(&'a dyn ChunkSource);
    impl ChunkSource for Evil<'_> {
        fn chunk(&self, h: &str) -> Option<Vec<u8>> {
            let mut c = self.0.chunk(h)?;
            c[0] ^= 1;
            Some(c)
        }
    }
    let mut carol = manager(&f, dc.path());
    let oc = carol.offer(&shared, NOW).unwrap();
    assert_eq!(
        carol.install(&oc, &Evil(&alice)).unwrap_err(),
        PackError::Mismatch
    );
    assert!(carol.info("FR").is_none());
    // The genuine source still works afterwards.
    carol.install(&oc, &alice).unwrap();
}

#[test]
fn altered_or_misissued_manifests_refused() {
    let f = factory("FR");
    let dir = tempfile::tempdir().unwrap();
    let pm = manager(&f, dir.path());
    let c = core();
    let files: Vec<(&str, &[u8])> = vec![(CORE_PATH, &c)];
    let good = publish(&f, 1, &files);
    let step = (good.len() / 150).max(1);
    for i in (0..good.len()).step_by(step) {
        let mut b = good.clone();
        b[i] ^= 1;
        assert!(pm.offer(&b, NOW).is_err(), "byte {i}");
    }
    // A signer certified for Japan cannot sign a French pack.
    let jp = signer(RootAuthority::generate().unwrap(), "JP");
    let pm_jp = manager(&jp, dir.path());
    let m = Manifest::build("FR", 1, NOW, &files).unwrap();
    let forged = SignedManifest::sign(&jp.cert, &jp.key, &m)
        .unwrap()
        .encode();
    assert!(matches!(
        pm_jp.offer(&forged, NOW),
        Err(PackError::BadSignature(_))
    ));
    // Unknown root.
    let rogue = factory("FR");
    assert!(matches!(
        pm.offer(&publish(&rogue, 1, &files), NOW),
        Err(PackError::BadSignature(_))
    ));
    // Expired signer certificate.
    assert!(matches!(
        pm.offer(&good, NOW + 31 * 86_400),
        Err(PackError::BadSignature(_))
    ));
}

#[test]
fn offline_bundle_installs_and_tampering_installs_nothing() {
    use sentinel_pack::bundle::BundleSource;
    let f = factory("FR");
    let (c, m1) = (core(), big(7));
    let files: Vec<(&str, &[u8])> = vec![(CORE_PATH, &c), ("maps/region.pmtiles", &m1)];
    // Phone A got the pack from the server and exports it as one file.
    let da = tempfile::tempdir().unwrap();
    let mut a = manager(&f, da.path());
    let offer = a.offer(&publish(&f, 1, &files), NOW).unwrap();
    a.install(&offer, &MemorySource::from_files(&files))
        .unwrap();
    let out = tempfile::tempdir().unwrap();
    let path = out.path().join("FR.spkb");
    let mut file = std::fs::File::create(&path).unwrap();
    a.export_bundle("FR", &mut file).unwrap();
    drop(file);

    // A tampered copy: one byte of a chunk changed. Nothing is installed.
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 10;
    bytes[last] ^= 0x01;
    let bad = out.path().join("bad.spkb");
    std::fs::write(&bad, &bytes).unwrap();
    let db = tempfile::tempdir().unwrap();
    let mut b = manager(&f, db.path());
    let (raw, src) = BundleSource::open(&bad).unwrap();
    let offer_b = b.offer(&raw, NOW).unwrap();
    assert!(b.install(&offer_b, &src).is_err());
    assert!(b.info("FR").is_none());

    // The genuine file: phone B installs without any server.
    let (raw, src) = BundleSource::open(&path).unwrap();
    assert_eq!(src.len(), offer_b.needed.len());
    let offer_b = b.offer(&raw, NOW).unwrap();
    assert_eq!(b.install(&offer_b, &src).unwrap().version, 1);
    assert_eq!(b.read("FR", "maps/region.pmtiles").unwrap(), m1);
    // The same file again is not newer.
    assert!(matches!(
        b.offer(&raw, NOW),
        Err(PackError::Rollback { .. })
    ));

    // A manifest from another root inside a bundle is refused like any other.
    let other = factory("FR");
    let dc = tempfile::tempdir().unwrap();
    assert!(manager(&other, dc.path()).offer(&raw, NOW).is_err());

    // Not a bundle, truncated, oversize chunk length.
    std::fs::write(out.path().join("x"), b"hello").unwrap();
    assert!(BundleSource::open(&out.path().join("x")).is_err());
    let good = std::fs::read(&path).unwrap();
    std::fs::write(out.path().join("t"), &good[..good.len() - 3]).unwrap();
    assert!(BundleSource::open(&out.path().join("t")).is_err());
    let mut huge = good[..5 + 4 + raw.len()].to_vec();
    huge.extend_from_slice(&((CHUNK as u32) + 1).to_be_bytes());
    std::fs::write(out.path().join("h"), &huge).unwrap();
    assert!(BundleSource::open(&out.path().join("h")).is_err());
}
