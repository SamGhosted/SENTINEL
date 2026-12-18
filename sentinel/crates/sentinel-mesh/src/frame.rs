// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Wire frames. Every bundle frame has one of a few **fixed sizes**, so a
//! relay only learns a size class, not the real length (§4.5).
//!
//! ```text
//! bundle = "SMB1" | id (16) | priority (1) | expires_at (8) | hops (1)
//!        | max_hops (1) | copies (2) | dest tag (16) | reserved (15)   = 64-byte header
//!        | payload padded (ISO/IEC 7816-4: 0x80 then zeros) to the size class
//! hello  = "SMH1" | salt (16) | n_tags (1) | salted tags (16 each)
//!        | n_ids (2) | held bundle id prefixes (8 each)
//! ack    = "SMA1" | id (16)
//! ```

use crate::{MeshError, Result};

/// Fixed frame sizes (bytes).
pub const SIZE_CLASSES: [usize; 4] = [512, 2048, 8192, 32768];
/// Bundle header size.
pub const HEADER_LEN: usize = 64;
/// Largest payload that fits.
pub const MAX_PAYLOAD: usize = SIZE_CLASSES[3] - HEADER_LEN - 1;
/// Bundle identifier.
pub type BundleId = [u8; 16];
/// Destination tag (pseudonymous, rotating). All-zero means broadcast.
pub type Tag = [u8; 16];
/// Broadcast destination.
pub const BROADCAST: Tag = [0u8; 16];
/// Maximum tags in a hello.
pub const MAX_HELLO_TAGS: usize = 64;
/// Maximum id prefixes in a hello.
pub const MAX_HELLO_IDS: usize = 512;

/// Priority classes (§4.3), lower value = higher priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Priority {
    /// Signed official alerts and revocation lists.
    Alert = 0,
    /// SOS.
    Sos = 1,
    /// Family messages.
    Family = 2,
    /// Other messages.
    Other = 3,
    /// Content (country pack pieces).
    Content = 4,
    /// COMMUNITY local reports: broadcast, but never vital (not relayed in
    /// eco mode nor on a low battery), always "unverified".
    Community = 5,
}

impl Priority {
    fn from_u8(b: u8) -> Result<Self> {
        Ok(match b {
            0 => Self::Alert,
            1 => Self::Sos,
            2 => Self::Family,
            3 => Self::Other,
            4 => Self::Content,
            5 => Self::Community,
            _ => return Err(MeshError::Malformed("priority")),
        })
    }
    /// Broadcast classes spread epidemically (alerts, SOS).
    pub fn is_broadcast(self) -> bool {
        matches!(self, Self::Alert | Self::Sos | Self::Community)
    }
    /// Classes that keep being relayed below the battery threshold.
    pub fn is_vital(self) -> bool {
        matches!(self, Self::Alert | Self::Sos)
    }
}

/// A bundle: the unit carried by the mesh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    /// Unique id.
    pub id: BundleId,
    /// Priority class.
    pub priority: Priority,
    /// Absolute expiry (Unix seconds). Destroyed afterwards.
    pub expires_at: u64,
    /// Hops travelled so far.
    pub hops: u8,
    /// Maximum hops. Destroyed when reached.
    pub max_hops: u8,
    /// Spray-and-wait copies held (ignored for broadcast classes).
    pub copies: u16,
    /// Destination tag (or [`BROADCAST`]).
    pub dest: Tag,
    /// Opaque payload (E2E-encrypted message, signed alert…).
    pub payload: Vec<u8>,
}

/// Size class for a payload of `n` bytes.
pub fn size_class(n: usize) -> Result<usize> {
    SIZE_CLASSES
        .iter()
        .copied()
        .find(|c| n < c - HEADER_LEN)
        .ok_or(MeshError::TooLarge)
}

impl Bundle {
    /// Encodes into a fixed-size frame.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let size = size_class(self.payload.len())?;
        let mut v = Vec::with_capacity(size);
        v.extend_from_slice(b"SMB1");
        v.extend_from_slice(&self.id);
        v.push(self.priority as u8);
        v.extend_from_slice(&self.expires_at.to_be_bytes());
        v.push(self.hops);
        v.push(self.max_hops);
        v.extend_from_slice(&self.copies.to_be_bytes());
        v.extend_from_slice(&self.dest);
        v.resize(HEADER_LEN, 0);
        v.extend_from_slice(&self.payload);
        v.push(0x80);
        v.resize(size, 0);
        Ok(v)
    }

    /// Decodes a frame (strict: exact size class, valid padding).
    pub fn decode(b: &[u8]) -> Result<Self> {
        if !SIZE_CLASSES.contains(&b.len()) || &b[..4] != b"SMB1" {
            return Err(MeshError::Malformed("bundle size or magic"));
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(&b[4..20]);
        let priority = Priority::from_u8(b[20])?;
        let expires_at = u64::from_be_bytes(
            b[21..29]
                .try_into()
                .map_err(|_| MeshError::Malformed("exp"))?,
        );
        let hops = b[29];
        let max_hops = b[30];
        let copies = u16::from_be_bytes([b[31], b[32]]);
        let mut dest = [0u8; 16];
        dest.copy_from_slice(&b[33..49]);
        if b[49..HEADER_LEN].iter().any(|x| *x != 0) {
            return Err(MeshError::Malformed("reserved"));
        }
        let body = &b[HEADER_LEN..];
        let end = body
            .iter()
            .rposition(|x| *x != 0)
            .ok_or(MeshError::Malformed("padding"))?;
        if body[end] != 0x80 {
            return Err(MeshError::Malformed("padding"));
        }
        let payload = body[..end].to_vec();
        if size_class(payload.len())? != b.len() {
            return Err(MeshError::Malformed("non-minimal size class"));
        }
        if max_hops == 0 || hops > max_hops {
            return Err(MeshError::Malformed("hops"));
        }
        Ok(Self {
            id,
            priority,
            expires_at,
            hops,
            max_hops,
            copies,
            dest,
            payload,
        })
    }
}

/// Neighbour greeting: salted destination tags (for direct delivery in the
/// "wait" phase) and a summary of held bundles (to avoid useless copies).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// Random salt chosen for this greeting.
    pub salt: [u8; 16],
    /// `salted(salt, tag)` for each tag the sender currently receives on.
    pub tags: Vec<[u8; 16]>,
    /// 8-byte prefixes of bundle ids already held.
    pub have: Vec<[u8; 8]>,
}

/// Salted tag: a neighbour learns nothing about tags it does not hold a
/// bundle for, and tags cannot be linked across greetings.
pub fn salted(salt: &[u8; 16], tag: &Tag) -> [u8; 16] {
    let d = sentinel_crypto::hash::sha256_parts(&[b"sentinel/v1/mesh-hello", salt, tag]);
    let mut o = [0u8; 16];
    o.copy_from_slice(&d[..16]);
    o
}

impl Hello {
    /// Encodes.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(23 + 16 * self.tags.len() + 8 * self.have.len());
        v.extend_from_slice(b"SMH1");
        v.extend_from_slice(&self.salt);
        let nt = self.tags.len().min(MAX_HELLO_TAGS);
        v.push(nt as u8);
        for t in &self.tags[..nt] {
            v.extend_from_slice(t);
        }
        let ni = self.have.len().min(MAX_HELLO_IDS);
        v.extend_from_slice(&(ni as u16).to_be_bytes());
        for h in &self.have[..ni] {
            v.extend_from_slice(h);
        }
        v
    }
    /// Decodes (bounded).
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 23 || &b[..4] != b"SMH1" {
            return Err(MeshError::Malformed("hello"));
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&b[4..20]);
        let nt = b[20] as usize;
        if nt > MAX_HELLO_TAGS || b.len() < 21 + 16 * nt + 2 {
            return Err(MeshError::Malformed("hello tags"));
        }
        let mut i = 21;
        let mut tags = Vec::with_capacity(nt);
        for _ in 0..nt {
            let mut t = [0u8; 16];
            t.copy_from_slice(&b[i..i + 16]);
            tags.push(t);
            i += 16;
        }
        let ni = u16::from_be_bytes([b[i], b[i + 1]]) as usize;
        i += 2;
        if ni > MAX_HELLO_IDS || b.len() != i + 8 * ni {
            return Err(MeshError::Malformed("hello ids"));
        }
        let mut have = Vec::with_capacity(ni);
        for _ in 0..ni {
            let mut h = [0u8; 8];
            h.copy_from_slice(&b[i..i + 8]);
            have.push(h);
            i += 8;
        }
        Ok(Self { salt, tags, have })
    }
}

/// Relay acknowledgement.
pub fn encode_ack(id: &BundleId) -> Vec<u8> {
    let mut v = Vec::with_capacity(20);
    v.extend_from_slice(b"SMA1");
    v.extend_from_slice(id);
    v
}

/// A decoded frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// A bundle.
    Bundle(Bundle),
    /// A greeting.
    Hello(Hello),
    /// A relay acknowledgement.
    Ack(BundleId),
}

/// Decodes any frame.
pub fn decode(b: &[u8]) -> Result<Frame> {
    if b.len() < 4 {
        return Err(MeshError::Malformed("short"));
    }
    match &b[..4] {
        b"SMB1" => Ok(Frame::Bundle(Bundle::decode(b)?)),
        b"SMH1" => Ok(Frame::Hello(Hello::decode(b)?)),
        b"SMA1" if b.len() == 20 => {
            let mut id = [0u8; 16];
            id.copy_from_slice(&b[4..]);
            Ok(Frame::Ack(id))
        }
        _ => Err(MeshError::Malformed("magic")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(n: usize) -> Bundle {
        Bundle {
            id: [9; 16],
            priority: Priority::Family,
            expires_at: 1000,
            hops: 1,
            max_hops: 8,
            copies: 4,
            dest: [7; 16],
            payload: vec![0xAB; n],
        }
    }

    #[test]
    fn roundtrip_fixed_sizes() {
        for n in [0, 1, 100, 447, 448, 2000, 8000, MAX_PAYLOAD] {
            let e = b(n).encode().unwrap();
            assert!(SIZE_CLASSES.contains(&e.len()), "{n} -> {}", e.len());
            assert_eq!(Bundle::decode(&e).unwrap(), b(n));
        }
        assert!(b(MAX_PAYLOAD + 1).encode().is_err());
        // Payload ending in zero bytes survives padding.
        let mut x = b(10);
        x.payload = vec![1, 0, 0, 0x80, 0];
        assert_eq!(Bundle::decode(&x.encode().unwrap()).unwrap(), x);
    }

    #[test]
    fn same_class_hides_length() {
        assert_eq!(
            b(10).encode().unwrap().len(),
            b(400).encode().unwrap().len()
        );
    }

    #[test]
    fn malformed_frames_rejected() {
        let e = b(10).encode().unwrap();
        assert!(Bundle::decode(&e[..511]).is_err());
        let mut z = e.clone();
        for x in z[HEADER_LEN..].iter_mut() {
            *x = 0;
        }
        assert!(Bundle::decode(&z).is_err());
        let mut r = e.clone();
        r[50] = 1;
        assert!(Bundle::decode(&r).is_err());
        let mut p = e.clone();
        p[20] = 9;
        assert!(Bundle::decode(&p).is_err());
        assert!(decode(b"xx").is_err());
        assert!(decode(b"SMA1short").is_err());
    }

    #[test]
    fn hello_roundtrip_and_bounds() {
        let h = Hello {
            salt: [1; 16],
            tags: vec![[2; 16], [3; 16]],
            have: vec![[4; 8]],
        };
        assert_eq!(Hello::decode(&h.encode()).unwrap(), h);
        let mut bad = h.encode();
        bad[20] = 200;
        assert!(Hello::decode(&bad).is_err());
        assert_ne!(salted(&[1; 16], &[5; 16]), salted(&[2; 16], &[5; 16]));
    }
}
