// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Honest delivery statuses (§4.4) and signed delivery receipts.
//!
//! "Livré" (Delivered) is **only** reached on a receipt signed by the
//! recipient's identity key for that exact message. Relay acknowledgements
//! can never produce it.

use crate::{Fingerprint, MsgError, Result};
use sentinel_crypto::identity::Identity;
use sentinel_crypto::sign::{Signature, VerifyingKey};

const LABEL: &[u8] = b"sentinel/v1/delivery-receipt";
/// Message identifier length.
pub const MSG_ID_LEN: usize = 16;
/// A message identifier.
pub type MsgId = [u8; MSG_ID_LEN];

/// Delivery status shown to the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    /// No relay available yet.
    Pending,
    /// Handed to at least one relay or transport.
    InTransit,
    /// A relay confirmed reception.
    RelayAcked,
    /// Signed receipt from the recipient received.
    Delivered,
    /// Lifetime expired without delivery.
    Failed,
}

/// A signed receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// Message acknowledged.
    pub msg_id: MsgId,
    /// Reception time (Unix seconds).
    pub received_at: u64,
    /// Recipient signature.
    pub sig: Signature,
}

fn body(msg_id: &MsgId, sender: &Fingerprint, recipient: &Fingerprint, at: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(16 + 64 + 8);
    v.extend_from_slice(msg_id);
    v.extend_from_slice(sender);
    v.extend_from_slice(recipient);
    v.extend_from_slice(&at.to_be_bytes());
    v
}

impl Receipt {
    /// Signs a receipt as the recipient of `msg_id` sent by `sender`.
    pub fn sign(me: &Identity, sender: &Fingerprint, msg_id: MsgId, at: u64) -> Result<Self> {
        let my_fp = me.public()?.fingerprint();
        let sig = me
            .signing_key()
            .sign(LABEL, &body(&msg_id, sender, &my_fp, at))?;
        Ok(Self {
            msg_id,
            received_at: at,
            sig,
        })
    }

    /// Verifies a receipt supposedly signed by `recipient` for a message we
    /// (`sender`) sent.
    pub fn verify(
        &self,
        recipient_key: &VerifyingKey,
        recipient: &Fingerprint,
        sender: &Fingerprint,
    ) -> Result<()> {
        recipient_key
            .verify(
                LABEL,
                &body(&self.msg_id, sender, recipient, self.received_at),
                &self.sig,
            )
            .map_err(|_| MsgError::Invalid("receipt signature"))
    }
}

/// An outgoing message being tracked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxEntry {
    /// Recipient.
    pub to: Fingerprint,
    /// Current status.
    pub status: Status,
    /// Deadline after which an undelivered message is marked failed.
    pub expires_at: u64,
}

impl OutboxEntry {
    /// Marks as handed to a transport.
    pub fn in_transit(&mut self) {
        if self.status == Status::Pending {
            self.status = Status::InTransit;
        }
    }
    /// Marks as acknowledged by a relay (never "Delivered").
    pub fn relay_acked(&mut self) {
        if matches!(self.status, Status::Pending | Status::InTransit) {
            self.status = Status::RelayAcked;
        }
    }
    /// Marks failed when the deadline passed.
    pub fn tick(&mut self, now: u64) {
        if self.status != Status::Delivered && now >= self.expires_at {
            self.status = Status::Failed;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_signed_by_someone_else_is_rejected() {
        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        let mallory = Identity::generate().unwrap();
        let (afp, bfp) = (
            alice.public().unwrap().fingerprint(),
            bob.public().unwrap().fingerprint(),
        );
        let id = [7u8; MSG_ID_LEN];
        let good = Receipt::sign(&bob, &afp, id, 10).unwrap();
        good.verify(&bob.public().unwrap().sign_pk, &bfp, &afp)
            .unwrap();
        let forged = Receipt::sign(&mallory, &afp, id, 10).unwrap();
        assert!(
            forged
                .verify(&bob.public().unwrap().sign_pk, &bfp, &afp)
                .is_err()
        );
        let mut other_id = good.clone();
        other_id.msg_id = [8u8; MSG_ID_LEN];
        assert!(
            other_id
                .verify(&bob.public().unwrap().sign_pk, &bfp, &afp)
                .is_err()
        );
    }

    #[test]
    fn statuses_progress_honestly() {
        let mut e = OutboxEntry {
            to: [0; 32],
            status: Status::Pending,
            expires_at: 100,
        };
        e.relay_acked();
        assert_eq!(e.status, Status::RelayAcked);
        e.in_transit();
        assert_eq!(e.status, Status::RelayAcked);
        e.tick(100);
        assert_eq!(e.status, Status::Failed);
    }
}
