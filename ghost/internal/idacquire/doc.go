// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package idacquire is the first, safe step of GHOST's identity collection
// (roadmap R5): an offline normaliser that turns an identity inventory supplied
// by the client into an idgraph.Export ready for analysis.
//
// It is read-only and offline by construction. It opens no network connection,
// holds no credential, sends no query to a directory or a cloud tenant, and
// tests no secret: it parses bytes the client already exported (a directory
// listing, a role-assignment listing, a service-account listing) and maps them
// onto the identity-graph model. A future live collector would implement the
// Source interface and go through GHOST's guarded path like any other engine;
// everything downstream (normalisation, validation, analysis) stays the same.
//
// Three input formats are understood, each a bounded JSON document that is
// decoded strictly (unknown fields refused, size ceilings enforced):
//
//   - ghost.idacquire.ad.v1: an Active Directory style directory (users,
//     groups, memberships, declared control relations such as a password-reset
//     right or ownership);
//   - ghost.idacquire.cloud.v1: Entra ID / cloud IAM style principals, roles,
//     role assignments and the assets roles control;
//   - ghost.idacquire.k8s.v1: container service accounts and their role
//     bindings.
//
// Heterogeneous external identifiers are mapped to stable internal ones using
// the idgraph prefixes (u: users and service identities, g: groups, r: roles,
// a: assets); the external identifier is lower-cased, so two spellings of the
// same identifier collide and are refused rather than silently merged. A
// duplicate identifier, a relation to an unknown node, a relation between
// incompatible node kinds or any out-of-bounds value is an error (fail
// closed). Output is sorted, so the same inventory always yields the same
// bytes, and every result is re-validated with idgraph.ParseExport before it is
// returned.
package idacquire
