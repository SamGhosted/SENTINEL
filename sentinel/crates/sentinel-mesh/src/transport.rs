// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! The radio abstraction. Real transports (Bluetooth LE, Wi-Fi Direct /
//! Aware, Multipeer, LoRa, Internet relay) live in the platform layer and
//! implement [`Transport`]; the simulator implements a virtual one.

use crate::PeerId;
use crate::node::{Action, Node};

/// A link layer able to send frames to current neighbours.
pub trait Transport {
    /// Sends one frame to a neighbour. Best effort: frames can be lost.
    fn send(&mut self, to: PeerId, frame: &[u8]) -> crate::Result<()>;
}

/// Executes the send actions of a node on a transport and returns the
/// remaining (local) actions for the application.
pub fn pump<T: Transport>(transport: &mut T, actions: Vec<Action>) -> Vec<Action> {
    let mut local = Vec::new();
    for a in actions {
        match a {
            Action::Send { to, frame } => {
                // Loss is normal on radios; the store-carry-forward logic retries
                // on the next contact.
                let _ = transport.send(to, &frame);
            }
            other => local.push(other),
        }
    }
    local
}

/// Convenience: feed a received frame to the node and pump the result.
pub fn receive<T: Transport>(
    node: &mut Node,
    transport: &mut T,
    from: PeerId,
    frame: &[u8],
    now: u64,
) -> Vec<Action> {
    let actions = node.on_frame(from, frame, now);
    pump(transport, actions)
}
