// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package alert builds and signs SENTINEL alerts (CAP subset) in the exact
// wire format verified offline by the Rust core (sentinel-alert).
//
// The backend never decides what is "official" for phones: phones verify
// everything locally. The backend refuses, before signing, anything a phone
// would reject (wrong country, category or zone), so that no signing key is
// ever used outside its jurisdiction.
package alert

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/wire"
)

// Limits (mirror sentinel-alert).
const (
	MaxPayload       = 16 * 1024
	MaxAlertLifetime = 7 * 24 * 3600
	maxShort         = 128
	maxText          = 4096
	maxAreas         = 16
	maxPolyPoints    = 256
	maxGeocodes      = 64
	mldsa65SigLen    = 3309
	certMagic        = "SIC1"
	envelopeMagic    = "SAL1"
	maxCertBody      = 4096
)

// Point is a WGS84 point.
type Point struct {
	Lat float64 `json:"lat"`
	Lon float64 `json:"lon"`
}

// Valid reports whether the coordinates are in range.
func (p Point) Valid() bool {
	return !math.IsNaN(p.Lat) && !math.IsNaN(p.Lon) && p.Lat >= -90 && p.Lat <= 90 && p.Lon >= -180 && p.Lon <= 180
}

// Circle is a centre and a radius in km.
type Circle struct {
	Center   Point   `json:"center"`
	RadiusKm float64 `json:"radius_km"`
}

// Area is a CAP area.
type Area struct {
	Desc     string    `json:"desc"`
	Polygons [][]Point `json:"polygons"`
	Circles  []Circle  `json:"circles"`
	Geocodes []string  `json:"geocodes"`
}

// SourceRef references the original source alert.
type SourceRef struct {
	Sender                     string `json:"sender"`
	Identifier                 string `json:"identifier"`
	AuthoritySignatureVerified bool   `json:"authority_signature_verified"`
}

// Alert is the SENTINEL alert payload (field names match the Rust serde names).
type Alert struct {
	Identifier  string    `json:"identifier"`
	Country     string    `json:"country"`
	Sent        uint64    `json:"sent"`
	Expires     uint64    `json:"expires"`
	Status      string    `json:"status"`
	MsgType     string    `json:"msg_type"`
	References  []string  `json:"references"`
	Category    string    `json:"category"`
	Event       string    `json:"event"`
	Urgency     string    `json:"urgency"`
	Severity    string    `json:"severity"`
	Certainty   string    `json:"certainty"`
	Language    string    `json:"language"`
	Headline    string    `json:"headline"`
	Description string    `json:"description"`
	Instruction string    `json:"instruction"`
	Areas       []Area    `json:"areas"`
	Source      SourceRef `json:"source"`
}

var (
	statuses   = set("Actual", "Exercise", "System", "Test", "Draft")
	msgTypes   = set("Alert", "Update", "Cancel")
	urgencies  = set("Immediate", "Expected", "Future", "Past", "Unknown")
	severities = set("Extreme", "Severe", "Moderate", "Minor", "Unknown")
	certainty  = set("Observed", "Likely", "Possible", "Unlikely", "Unknown")
)

func set(v ...string) map[string]bool {
	m := map[string]bool{}
	for _, s := range v {
		m[s] = true
	}
	return m
}

func short(s string) bool {
	if s == "" || len(s) > maxShort {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func text(s string) bool {
	if len(s) > maxText {
		return false
	}
	for _, r := range s {
		if (r < 0x20 && r != '\n') || r == 0x7f {
			return false
		}
	}
	return true
}

// IsCountryCode reports whether s is an upper-case ISO 3166-1 alpha-2 code.
func IsCountryCode(s string) bool {
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}

// Normalize replaces nil slices by empty ones (the Rust side refuses null).
func (a *Alert) Normalize() {
	if a.References == nil {
		a.References = []string{}
	}
	for i := range a.Areas {
		if a.Areas[i].Polygons == nil {
			a.Areas[i].Polygons = [][]Point{}
		}
		if a.Areas[i].Circles == nil {
			a.Areas[i].Circles = []Circle{}
		}
		if a.Areas[i].Geocodes == nil {
			a.Areas[i].Geocodes = []string{}
		}
	}
}

// Validate mirrors sentinel_alert::cap::Alert::validate.
func (a *Alert) Validate() error {
	switch {
	case !short(a.Identifier):
		return errors.New("identifier")
	case !IsCountryCode(a.Country):
		return errors.New("country")
	case a.Expires <= a.Sent:
		return errors.New("expires before sent")
	case a.Expires-a.Sent > MaxAlertLifetime:
		return errors.New("lifetime too long")
	case !statuses[a.Status] || !msgTypes[a.MsgType] || !urgencies[a.Urgency] || !severities[a.Severity] || !certainty[a.Certainty]:
		return errors.New("enumerated field")
	case !short(a.Category) || !short(a.Event) || !short(a.Language):
		return errors.New("short field")
	case a.Headline == "" || len(a.Headline) > 2*maxShort || !text(a.Headline):
		return errors.New("headline")
	case !text(a.Description) || !text(a.Instruction):
		return errors.New("text field")
	case len(a.References) > 16:
		return errors.New("references")
	case (a.MsgType == "Update" || a.MsgType == "Cancel") && len(a.References) == 0:
		return errors.New("update/cancel without references")
	case len(a.Areas) == 0 || len(a.Areas) > maxAreas:
		return errors.New("areas")
	case !short(a.Source.Sender) || !short(a.Source.Identifier):
		return errors.New("source")
	}
	for _, r := range a.References {
		if !short(r) {
			return errors.New("references")
		}
	}
	for _, ar := range a.Areas {
		if !text(ar.Desc) || len(ar.Desc) > 512 {
			return errors.New("area desc")
		}
		if len(ar.Polygons) == 0 && len(ar.Circles) == 0 && len(ar.Geocodes) == 0 {
			return errors.New("empty area")
		}
		if len(ar.Polygons) > maxAreas || len(ar.Circles) > maxAreas || len(ar.Geocodes) > maxGeocodes {
			return errors.New("too many shapes")
		}
		for _, p := range ar.Polygons {
			if len(p) < 3 || len(p) > maxPolyPoints {
				return errors.New("polygon")
			}
			for _, pt := range p {
				if !pt.Valid() {
					return errors.New("polygon point")
				}
			}
		}
		for _, c := range ar.Circles {
			if !c.Center.Valid() || math.IsNaN(c.RadiusKm) || math.IsInf(c.RadiusKm, 0) || c.RadiusKm < 0 || c.RadiusKm > 2000 {
				return errors.New("circle")
			}
		}
		for _, g := range ar.Geocodes {
			if !short(g) {
				return errors.New("geocode")
			}
		}
	}
	return nil
}

// BBox is an issuer zone.
type BBox struct {
	MinLat float64 `json:"min_lat"`
	MinLon float64 `json:"min_lon"`
	MaxLat float64 `json:"max_lat"`
	MaxLon float64 `json:"max_lon"`
}

func (b BBox) contains(p Point) bool {
	return p.Valid() && p.Lat >= b.MinLat && p.Lat <= b.MaxLat && p.Lon >= b.MinLon && p.Lon <= b.MaxLon
}

func (b BBox) containsCircle(c Point, r float64) bool {
	if !c.Valid() || r < 0 || math.IsNaN(r) {
		return false
	}
	dlat := r / 110.574
	cos := math.Cos(c.Lat * math.Pi / 180)
	if cos < 1e-6 {
		return false
	}
	dlon := r / (111.320 * cos)
	return b.contains(Point{c.Lat - dlat, c.Lon - dlon}) && b.contains(Point{c.Lat + dlat, c.Lon + dlon})
}

// CertBody is the issuer certificate body (sentinel_alert::cert::IssuerCertBody).
type CertBody struct {
	Serial     uint64   `json:"serial"`
	IssuerID   string   `json:"issuer_id"`
	Country    string   `json:"country"`
	Categories []string `json:"categories"`
	Zones      []BBox   `json:"zones"`
	Geocodes   []string `json:"geocodes"`
	Key        string   `json:"key"`
	NotBefore  uint64   `json:"not_before"`
	NotAfter   uint64   `json:"not_after"`
}

// Cert is a root-signed issuer certificate as produced by the key ceremony.
// The backend cannot verify the ML-DSA root signature (no audited ML-DSA in
// the Go standard library yet); phones do. The backend only reads the body
// to refuse out-of-jurisdiction signing and checks the key matches.
type Cert struct {
	Raw  []byte
	Body CertBody
}

// ParseCert parses an encoded certificate (strict lengths).
func ParseCert(b []byte) (*Cert, error) {
	if len(b) < 6 || string(b[:4]) != certMagic {
		return nil, errors.New("cert magic")
	}
	n := int(binary.BigEndian.Uint16(b[4:6]))
	if n == 0 || n > maxCertBody || len(b) != 6+n+32+64+mldsa65SigLen {
		return nil, errors.New("cert length")
	}
	var body CertBody
	dec := json.NewDecoder(strings.NewReader(string(b[6 : 6+n])))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		return nil, fmt.Errorf("cert body: %w", err)
	}
	return &Cert{Raw: append([]byte(nil), b...), Body: body}, nil
}

// Digest is the certificate digest bound into alert signatures.
func (c *Cert) Digest() [32]byte {
	return wire.SHA256Parts([]byte(wire.LabelCertDigest), c.Raw)
}

// Within mirrors Alert::within for the certificate's zones.
func (c *Cert) Within(a *Alert) bool {
	for _, ar := range a.Areas {
		for _, ring := range ar.Polygons {
			for _, p := range ring {
				ok := false
				for _, z := range c.Body.Zones {
					ok = ok || z.contains(p)
				}
				if !ok {
					return false
				}
			}
		}
		for _, ci := range ar.Circles {
			ok := false
			for _, z := range c.Body.Zones {
				ok = ok || z.containsCircle(ci.Center, ci.RadiusKm)
			}
			if !ok {
				return false
			}
		}
		for _, g := range ar.Geocodes {
			ok := false
			for _, pre := range c.Body.Geocodes {
				ok = ok || g == pre || strings.HasPrefix(g, pre+"-")
			}
			if !ok {
				return false
			}
		}
	}
	return true
}

// CheckJurisdiction refuses alerts the certificate may not sign.
func (c *Cert) CheckJurisdiction(a *Alert, now uint64) error {
	if a.Country != c.Body.Country {
		return errors.New("alert country differs from the issuer certificate")
	}
	okCat := false
	for _, cat := range c.Body.Categories {
		okCat = okCat || cat == a.Category
	}
	if !okCat {
		return errors.New("category not allowed for this issuer")
	}
	if !c.Within(a) {
		return errors.New("alert area outside the issuer zones")
	}
	if now < c.Body.NotBefore || now >= c.Body.NotAfter || a.Sent < c.Body.NotBefore || a.Sent >= c.Body.NotAfter {
		return errors.New("issuer certificate not valid for this alert")
	}
	return nil
}
