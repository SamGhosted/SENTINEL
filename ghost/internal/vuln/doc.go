// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package vuln gives meaning to what the terrain layer found: from a product
// and a version (a service version seen by fingerprint/netmap, or a package
// listed by hostaudit) and a CVE data set supplied OFFLINE, it matches the
// known weaknesses and annotates findings with the CVE identifier and score.
//
// The data set is an INPUT (a JSON file, format ghost.cvedata.v1, decoded with
// unknown fields refused and every value validated): this package never
// downloads anything, has no network access and no clock. Matching is
// deterministic and bounded. A match is "probable", never "confirmed": a
// banner is what a service claims, and distributions often fix a weakness
// without changing the upstream version number.
package vuln
