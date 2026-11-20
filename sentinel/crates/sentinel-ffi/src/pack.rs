//! Country packs for the native apps: download from the SENTINEL server
//! (chunks fetched natively, verified here), offline sharing as one bundle
//! file, and the verified contents the app uses (emergency numbers, alert
//! issuer certificates, assistant documents, learning paths).
//!
//! Every source is untrusted: the server, a neighbour, a file. Only a
//! manifest signed under an embedded root key is accepted, every chunk is
//! checked against it, the install is atomic, and a version that is not
//! newer than the installed one is refused (counter in the encrypted
//! store).
//!
//! Layout inside a pack: `core.json` (required), the JSON files under `docs/` (documents
//! `{"meta", "sections"}` for the assistant, ACADEMY and FITNESS),
//! the JSON files under `paths/` (learning paths), anything else (maps…).

use crate::assistant::EmergencyContact;
use crate::device::SentinelDevice;
use crate::{FfiError, invalid, parse_root};
use sentinel_core::glue::StoreVersionGuard;
use sentinel_modules::content::{ContentMeta, LearningPath, LevelState, Progress};
use sentinel_pack::bundle::BundleSource;
use sentinel_pack::contents::{CORE_PATH, CountryCore};
use sentinel_pack::manifest::{CHUNK, Manifest, PackVerifier};
use sentinel_pack::sync::{ChunkSource, Offer, PackManager, VersionGuard};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Fetches one chunk by its SHA-256 (hex), natively (HTTPS to the
/// SENTINEL server). Returns None on any failure. Untrusted: the core
/// checks every chunk.
#[uniffi::export(with_foreign)]
pub trait ChunkFetcher: Send + Sync + core::fmt::Debug {
    /// The chunk, or None.
    fn fetch(&self, hash: String) -> Option<Vec<u8>>;
}

/// A verified offer, before download.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PackOffer {
    /// Country.
    pub country: String,
    /// Offered version.
    pub version: u64,
    /// Date of the pack, to display.
    pub updated_at: u64,
    /// Chunks still to download.
    pub needed_chunks: u32,
    /// Bytes still to download.
    pub needed_bytes: u64,
}

/// An installed pack.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct InstalledPack {
    /// Country.
    pub country: String,
    /// Version.
    pub version: u64,
    /// Date of the pack, always displayed.
    pub updated_at: u64,
    /// Number of files.
    pub files: u32,
}

/// The verified `core.json` of a pack.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PackCore {
    /// Country.
    pub country: String,
    /// Languages.
    pub languages: Vec<String>,
    /// Emergency numbers.
    pub emergency: Vec<EmergencyContact>,
    /// Alert issuer certificates (for `AlertVerifier.add_certificate`).
    pub issuer_certs: Vec<Vec<u8>>,
    /// Latest signed revocation list of alert issuers, if the pack carries
    /// one (for `AlertVerifier.apply_revocation`, which checks it).
    pub alert_revocation: Option<Vec<u8>>,
}

/// One section of a content.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ContentSection {
    /// Heading.
    pub heading: String,
    /// Text.
    pub text: String,
}

/// A content of the pack, to read. Only validated contents are returned.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ContentView {
    /// Identifier.
    pub id: String,
    /// Title.
    pub title: String,
    /// Person or organization responsible.
    pub owner: String,
    /// Validation date.
    pub validated_at: u64,
    /// Review date passed: show a warning with the text.
    pub review_overdue: bool,
    /// Sections.
    pub sections: Vec<ContentSection>,
}

/// One level of a learning path, for display.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PathLevel {
    /// Title.
    pub title: String,
    /// locked, in_progress, complete, refresh_due or withheld.
    pub state: String,
    /// Steps done.
    pub done: u32,
    /// Steps.
    pub total: u32,
}

/// A learning path with the user's progress.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PathView {
    /// Identifier.
    pub id: String,
    /// Title.
    pub title: String,
    /// academy or fitness.
    pub kind: String,
    /// Levels.
    pub levels: Vec<PathLevel>,
    /// Levels acquired in a row.
    pub level_reached: u32,
    /// Next content to open (document id), if any.
    pub next: Option<String>,
}

/// Anti-rollback counter and manifests in the device's encrypted store.
#[derive(Debug)]
struct DeviceGuard(Arc<SentinelDevice>);

impl VersionGuard for DeviceGuard {
    fn installed(&self, country: &str) -> u64 {
        self.0
            .with_store(|s| StoreVersionGuard(s).installed(country))
            .unwrap_or(u64::MAX) // store unavailable: accept nothing
    }
    fn commit(&mut self, country: &str, version: u64) -> bool {
        self.0
            .with_store(|s| StoreVersionGuard(s).commit(country, version))
            .unwrap_or(false)
    }
    fn manifests(&self) -> Option<Vec<Vec<u8>>> {
        self.0
            .with_store(|s| StoreVersionGuard(s).manifests())
            .ok()
            .flatten()
    }
    fn save_manifest(&mut self, country: &str, json: &[u8]) -> bool {
        self.0
            .with_store(|s| StoreVersionGuard(s).save_manifest(country, json))
            .unwrap_or(false)
    }
}

struct Fetch(Arc<dyn ChunkFetcher>);

impl ChunkSource for Fetch {
    fn chunk(&self, hash: &str) -> Option<Vec<u8>> {
        self.0.fetch(hash.to_string()).filter(|c| c.len() <= CHUNK)
    }
}

const PROGRESS_NS: &str = "academy";
const MAX_DOCS: usize = 512;
const MAX_DOC_BYTES: u64 = 1024 * 1024;

fn pack_err(e: sentinel_pack::PackError) -> FfiError {
    invalid(&e.to_string())
}

fn needed_bytes(m: &Manifest, needed: &[String]) -> u64 {
    let want: HashSet<&String> = needed.iter().collect();
    let mut seen = HashSet::new();
    let mut total = 0;
    for f in &m.files {
        for (i, h) in f.chunks.iter().enumerate() {
            if want.contains(h) && seen.insert(h) {
                total += (f.size - (i * CHUNK) as u64).min(CHUNK as u64);
            }
        }
    }
    total
}

fn installed(m: &Manifest) -> InstalledPack {
    InstalledPack {
        country: m.country.clone(),
        version: m.version,
        updated_at: m.created_at,
        files: m.files.len() as u32,
    }
}

/// The country packs of this installation.
#[derive(uniffi::Object)]
pub struct PackStore {
    device: Arc<SentinelDevice>,
    manager: Mutex<PackManager<DeviceGuard>>,
    offers: Mutex<HashMap<String, Offer>>,
}

impl core::fmt::Debug for PackStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PackStore")
    }
}

impl PackStore {
    fn manager(&self) -> Result<std::sync::MutexGuard<'_, PackManager<DeviceGuard>>, FfiError> {
        self.manager.lock().map_err(|_| FfiError::Internal)
    }

    fn files_under(&self, country: &str, prefix: &str) -> Result<Vec<Vec<u8>>, FfiError> {
        let pm = self.manager()?;
        let m = pm
            .installed_manifest(country)
            .ok_or_else(|| invalid("no pack"))?;
        let mut out = Vec::new();
        for f in m
            .files
            .iter()
            .filter(|f| f.path.starts_with(prefix) && f.path.ends_with(".json"))
            .take(MAX_DOCS)
        {
            if f.size <= MAX_DOC_BYTES {
                out.push(pm.read(country, &f.path).map_err(pack_err)?);
            }
        }
        Ok(out)
    }

    fn progress(&self) -> Result<Progress, FfiError> {
        let b = self
            .device
            .with_store(|s| s.get(PROGRESS_NS, b"progress"))?
            .map_err(|_| FfiError::Internal)?;
        Ok(b.and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default())
    }
}

#[uniffi::export]
impl PackStore {
    /// Opens the packs under `dir`, verified against the embedded root keys.
    #[uniffi::constructor]
    pub fn new(
        device: Arc<SentinelDevice>,
        dir: String,
        roots: Vec<String>,
    ) -> Result<Arc<Self>, FfiError> {
        let keys = roots
            .iter()
            .map(|r| parse_root(r))
            .collect::<Result<Vec<_>, _>>()?;
        let manager = PackManager::open(
            Path::new(&dir),
            PackVerifier::new(&keys),
            DeviceGuard(device.clone()),
        )
        .map_err(pack_err)?;
        Ok(Arc::new(Self {
            device,
            manager: Mutex::new(manager),
            offers: Mutex::new(HashMap::new()),
        }))
    }

    /// Verifies a signed manifest (from the server) and says what is left
    /// to download. An older or equal version is refused.
    pub fn offer(&self, manifest: Vec<u8>, now: u64) -> Result<PackOffer, FfiError> {
        let o = self.manager()?.offer(&manifest, now).map_err(pack_err)?;
        let view = PackOffer {
            country: o.manifest.country.clone(),
            version: o.manifest.version,
            updated_at: o.manifest.created_at,
            needed_chunks: o.needed.len() as u32,
            needed_bytes: needed_bytes(&o.manifest, &o.needed),
        };
        self.offers
            .lock()
            .map_err(|_| FfiError::Internal)?
            .insert(view.country.clone(), o);
        Ok(view)
    }

    /// Installs the accepted offer of `country`, fetching the missing
    /// chunks through `fetcher`. Atomic: nothing changes on failure.
    pub fn install(
        &self,
        country: String,
        fetcher: Arc<dyn ChunkFetcher>,
    ) -> Result<InstalledPack, FfiError> {
        let offer = self
            .offers
            .lock()
            .map_err(|_| FfiError::Internal)?
            .remove(&country)
            .ok_or_else(|| invalid("no offer for this country"))?;
        let mut pm = self.manager()?;
        pm.install(&offer, &Fetch(fetcher)).map_err(pack_err)?;
        Ok(installed(&offer.manifest))
    }

    /// Installs a pack from a bundle file received offline. The file is
    /// untrusted: verified exactly like a download.
    pub fn install_bundle(&self, path: String, now: u64) -> Result<InstalledPack, FfiError> {
        let (raw, src) = BundleSource::open(Path::new(&path)).map_err(pack_err)?;
        let mut pm = self.manager()?;
        let offer = pm.offer(&raw, now).map_err(pack_err)?;
        pm.install(&offer, &src).map_err(pack_err)?;
        Ok(installed(&offer.manifest))
    }

    /// Writes the installed pack of `country` as a bundle file, to share.
    pub fn export_bundle(&self, country: String, path: String) -> Result<(), FfiError> {
        let tmp = format!("{path}.tmp");
        let res = (|| {
            let mut f = std::fs::File::create(&tmp).map_err(|_| invalid("cannot write"))?;
            self.manager()?
                .export_bundle(&country, &mut f)
                .map_err(pack_err)?;
            f.sync_all().map_err(|_| invalid("cannot write"))?;
            std::fs::rename(&tmp, &path).map_err(|_| invalid("cannot write"))
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        res
    }

    /// Installed packs, sorted by country.
    pub fn installed(&self) -> Result<Vec<InstalledPack>, FfiError> {
        let pm = self.manager()?;
        Ok(pm
            .countries()
            .iter()
            .filter_map(|c| pm.installed_manifest(c))
            .map(|m| installed(&m))
            .collect())
    }

    /// The verified `core.json` of an installed pack.
    pub fn core(&self, country: String) -> Result<PackCore, FfiError> {
        let b = self
            .manager()?
            .read(&country, CORE_PATH)
            .map_err(pack_err)?;
        let c = CountryCore::parse(&b).map_err(pack_err)?;
        Ok(PackCore {
            issuer_certs: c.issuer_certs().iter().map(|x| x.encode()).collect(),
            alert_revocation: c
                .alert_revocation
                .as_deref()
                .and_then(|h| sentinel_crypto::sign::unhex(h).ok()),
            country: c.country,
            languages: c.languages,
            emergency: c
                .emergency_numbers
                .into_iter()
                .map(|n| EmergencyContact {
                    service: n.service,
                    number: n.number,
                })
                .collect(),
        })
    }

    /// The documents of an installed pack (the JSON files under `docs/`), for the
    /// assistant (which leaves unvalidated ones out).
    pub fn documents(&self, country: String) -> Result<Vec<Vec<u8>>, FfiError> {
        self.files_under(&country, "docs/")
    }

    /// The learning paths of an installed pack with the user's progress.
    /// Malformed paths are left out.
    pub fn learning_paths(&self, country: String, now: u64) -> Result<Vec<PathView>, FfiError> {
        #[derive(serde::Deserialize)]
        struct Doc {
            meta: ContentMeta,
        }
        let metas: Vec<ContentMeta> = self
            .documents(country.clone())?
            .iter()
            .filter_map(|b| serde_json::from_slice::<Doc>(b).ok())
            .map(|d| d.meta)
            .collect();
        let progress = self.progress()?;
        let mut out = Vec::new();
        for b in self.files_under(&country, "paths/")? {
            let Ok(p) = serde_json::from_slice::<LearningPath>(&b) else {
                continue;
            };
            let Some(st) = p.status(&metas, &progress, now) else {
                continue;
            };
            out.push(PathView {
                id: p.id.clone(),
                title: p.title.clone(),
                kind: match p.kind {
                    sentinel_modules::content::Kind::Academy => "academy",
                    sentinel_modules::content::Kind::Fitness => "fitness",
                }
                .into(),
                levels: st
                    .levels
                    .iter()
                    .map(|l| PathLevel {
                        title: l.title.clone(),
                        state: match l.state {
                            LevelState::Locked => "locked",
                            LevelState::InProgress => "in_progress",
                            LevelState::Complete => "complete",
                            LevelState::RefreshDue => "refresh_due",
                            LevelState::Withheld => "withheld",
                        }
                        .into(),
                        done: l.done as u32,
                        total: l.total as u32,
                    })
                    .collect(),
                level_reached: st.level_reached as u32,
                next: st.next,
            });
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    /// A content of the pack to read, by id. A content that is not
    /// validated, or medical without medical validation, is refused: it is
    /// never shown as reference material (ACADEMY, CdC §4.5).
    pub fn content(&self, country: String, id: String, now: u64) -> Result<ContentView, FfiError> {
        #[derive(serde::Deserialize)]
        struct S {
            heading: String,
            text: String,
        }
        #[derive(serde::Deserialize)]
        struct Doc {
            meta: ContentMeta,
            sections: Vec<S>,
        }
        let doc = self
            .documents(country)?
            .iter()
            .filter_map(|b| serde_json::from_slice::<Doc>(b).ok())
            .find(|d| d.meta.id == id)
            .ok_or_else(|| invalid("unknown content"))?;
        let overdue = match doc.meta.standing(now) {
            sentinel_modules::content::Standing::Valid => false,
            sentinel_modules::content::Standing::ReviewOverdue => true,
            _ => return Err(invalid("content not validated")),
        };
        Ok(ContentView {
            id: doc.meta.id,
            title: doc.meta.title,
            owner: doc.meta.owner,
            validated_at: doc.meta.validated_at,
            review_overdue: overdue,
            sections: doc
                .sections
                .into_iter()
                .take(512)
                .map(|s| ContentSection {
                    heading: s.heading,
                    text: s.text,
                })
                .collect(),
        })
    }

    /// Records that the user completed a content (kept in the encrypted
    /// store; the first completion time is kept).
    pub fn complete_content(&self, id: String, at: u64) -> Result<(), FfiError> {
        let mut p = self.progress()?;
        p.complete(&id, at);
        let b = serde_json::to_vec(&p).map_err(|_| FfiError::Internal)?;
        self.device
            .with_store(|s| s.put(PROGRESS_NS, b"progress", &b))?
            .map_err(|_| FfiError::Internal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_alert::cert::RootAuthority;
    use sentinel_crypto::sign::{SigningKey, hex};
    use sentinel_pack::manifest::{SignedManifest, SignerBody, SignerCert};
    use sentinel_pack::sync::MemorySource;

    const NOW: u64 = 1_800_000_000;

    #[derive(Debug)]
    struct Server(std::collections::HashMap<String, Vec<u8>>, bool);
    impl ChunkFetcher for Server {
        fn fetch(&self, hash: String) -> Option<Vec<u8>> {
            let mut c = self.0.get(&hash).cloned()?;
            if self.1 {
                c[0] ^= 1; // a dishonest or broken server
            }
            Some(c)
        }
    }

    fn doc(id: &str, medical: bool) -> Vec<u8> {
        format!(
            r#"{{"meta":{{"id":"{id}","kind":"Academy","title":"T {id}","lang":"fr","path":"docs/{id}.json","owner":"Équipe","validated_at":100,"review_at":{},"medical":{medical},"medical_validated_by":{}}},"sections":[{{"heading":"H","text":"Appelez le 112 puis restez avec la personne."}}]}}"#,
            NOW + 1_000_000,
            if medical { "\"Dr X\"" } else { "null" }
        )
        .into_bytes()
    }

    #[test]
    fn download_share_offline_and_use_contents() {
        let root = RootAuthority::generate().unwrap();
        let vk = root.verifying_key();
        let roots = vec![format!(
            "{}:{}",
            hex(vk.ed25519.as_bytes()),
            hex(&vk.mldsa.0)
        )];
        let key = SigningKey::generate().unwrap();
        let cert = SignerCert::issue(
            &root,
            &SignerBody {
                serial: 1,
                country: "FR".into(),
                key: hex(key.verifying_key().as_bytes()),
                not_before: NOW - 10,
                not_after: NOW + 86_400,
            },
        )
        .unwrap();
        let core = br#"{"country":"FR","languages":["fr"],"emergency_numbers":[{"service":"Urgence europeenne","number":"112"}],"alert_revocation":"53525631"}"#;
        let path = br#"{"id":"secours","kind":"Academy","title":"Premiers secours","levels":[{"title":"Bases","steps":["alerter","pls"]}]}"#;
        let (d1, d2) = (doc("alerter", false), doc("pls", true));
        // Medical, without a recorded medical validation: never readable.
        let d3 = String::from_utf8(doc("brut", true))
            .unwrap()
            .replace("\"Dr X\"", "null")
            .into_bytes();
        let files: Vec<(&str, &[u8])> = vec![
            ("core.json", core),
            ("docs/alerter.json", &d1),
            ("docs/pls.json", &d2),
            ("docs/brut.json", &d3),
            ("paths/secours.json", path),
        ];
        let m = Manifest::build("FR", 1, NOW - 50, &files).unwrap();
        let signed = SignedManifest::sign(&cert, &key, &m).unwrap().encode();
        let chunks = MemorySource::from_files(&files).0;

        // Phone A downloads; a corrupted chunk first installs nothing.
        let dev_a = SentinelDevice::ephemeral().unwrap();
        let dir_a = tempfile::tempdir().unwrap();
        let a = PackStore::new(dev_a, dir_a.path().display().to_string(), roots.clone()).unwrap();
        let o = a.offer(signed.clone(), NOW).unwrap();
        assert_eq!(
            (o.country.as_str(), o.version, o.needed_chunks),
            ("FR", 1, 5)
        );
        assert!(o.needed_bytes > 0);
        assert!(
            a.install("FR".into(), Arc::new(Server(chunks.clone(), true)))
                .is_err()
        );
        assert!(a.installed().unwrap().is_empty());
        a.offer(signed.clone(), NOW).unwrap();
        let i = a
            .install("FR".into(), Arc::new(Server(chunks, false)))
            .unwrap();
        assert_eq!((i.version, i.updated_at, i.files), (1, NOW - 50, 5));
        assert!(a.offer(signed.clone(), NOW).is_err(), "same version again");

        // Contents.
        let c = a.core("FR".into()).unwrap();
        assert_eq!(c.emergency[0].number, "112");
        assert_eq!(a.documents("FR".into()).unwrap().len(), 3);
        assert!(a.content("FR".into(), "brut".into(), NOW).is_err());
        let p = a.learning_paths("FR".into(), NOW).unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].next.as_deref(), Some("alerter"));
        let v = a.content("FR".into(), "pls".into(), NOW).unwrap();
        assert_eq!((v.title.as_str(), v.review_overdue), ("T pls", false));
        assert!(a.content("FR".into(), "nope".into(), NOW).is_err());
        // Passed as is to the alert verifier, which checks the root signature.
        assert_eq!(
            a.core("FR".into()).unwrap().alert_revocation.as_deref(),
            Some(&b"SRV1"[..])
        );
        a.complete_content("alerter".into(), NOW).unwrap();
        a.complete_content("pls".into(), NOW).unwrap();
        let p = a.learning_paths("FR".into(), NOW).unwrap();
        assert_eq!(
            (p[0].levels[0].state.as_str(), p[0].level_reached),
            ("complete", 1)
        );

        // Phone A shares one file; phone B installs it with no network.
        let out = tempfile::tempdir().unwrap();
        let file = out.path().join("FR.spkb").display().to_string();
        a.export_bundle("FR".into(), file.clone()).unwrap();
        let dev_b = SentinelDevice::ephemeral().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let b = PackStore::new(
            dev_b.clone(),
            dir_b.path().display().to_string(),
            roots.clone(),
        )
        .unwrap();
        assert_eq!(b.install_bundle(file.clone(), NOW).unwrap().version, 1);
        assert_eq!(b.core("FR".into()).unwrap().emergency[0].number, "112");
        // A device that trusts another root refuses the same file.
        let other = RootAuthority::generate().unwrap().verifying_key();
        let dir_c = tempfile::tempdir().unwrap();
        let c = PackStore::new(
            SentinelDevice::ephemeral().unwrap(),
            dir_c.path().display().to_string(),
            vec![format!(
                "{}:{}",
                hex(other.ed25519.as_bytes()),
                hex(&other.mldsa.0)
            )],
        )
        .unwrap();
        assert!(c.install_bundle(file, NOW).is_err());
        assert!(c.installed().unwrap().is_empty());

        // Reopened, B still has its pack (counter and manifest in the store).
        drop(b);
        let b = PackStore::new(dev_b, dir_b.path().display().to_string(), roots).unwrap();
        assert_eq!(b.installed().unwrap().len(), 1);
    }
}
