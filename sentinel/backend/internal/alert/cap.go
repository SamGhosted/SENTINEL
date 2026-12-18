// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package alert

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// MaxCAPSize bounds the size of an ingested CAP document.
const MaxCAPSize = 256 * 1024

// capAlert is the subset of CAP 1.2 (OASIS) read by the ingestion service.
type capAlert struct {
	XMLName    xml.Name  `xml:"alert"`
	Identifier string    `xml:"identifier"`
	Sender     string    `xml:"sender"`
	Sent       string    `xml:"sent"`
	Status     string    `xml:"status"`
	MsgType    string    `xml:"msgType"`
	Scope      string    `xml:"scope"`
	References string    `xml:"references"`
	Infos      []capInfo `xml:"info"`
	Signature  *struct{} `xml:"Signature"`
}

type capInfo struct {
	Language    string    `xml:"language"`
	Category    []string  `xml:"category"`
	Event       string    `xml:"event"`
	Urgency     string    `xml:"urgency"`
	Severity    string    `xml:"severity"`
	Certainty   string    `xml:"certainty"`
	Expires     string    `xml:"expires"`
	Headline    string    `xml:"headline"`
	Description string    `xml:"description"`
	Instruction string    `xml:"instruction"`
	Areas       []capArea `xml:"area"`
}

type capArea struct {
	AreaDesc string       `xml:"areaDesc"`
	Polygons []string     `xml:"polygon"`
	Circles  []string     `xml:"circle"`
	Geocodes []capGeocode `xml:"geocode"`
}

type capGeocode struct {
	ValueName string `xml:"valueName"`
	Value     string `xml:"value"`
}

// FromCAP converts a CAP 1.2 XML document into a SENTINEL alert for
// `country`, using the info block in `lang` (or the first one). Geocodes are
// kept only when their valueName is "ISO3166-2" (portable across countries).
// The authority's XML signature is not verified here (no XML-DSig in the Go
// standard library): authority_signature_verified stays false.
func FromCAP(doc []byte, country, lang string) (*Alert, error) {
	if len(doc) > MaxCAPSize {
		return nil, errors.New("cap: document too large")
	}
	if bytes.Contains(doc, []byte("<!DOCTYPE")) || bytes.Contains(doc, []byte("<!ENTITY")) {
		return nil, errors.New("cap: DTD / entities refused")
	}
	var c capAlert
	dec := xml.NewDecoder(bytes.NewReader(doc))
	dec.Strict = true
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("cap: %w", err)
	}
	if len(c.Infos) == 0 {
		return nil, errors.New("cap: no info block")
	}
	info := c.Infos[0]
	for _, i := range c.Infos {
		if strings.EqualFold(i.Language, lang) || strings.HasPrefix(strings.ToLower(i.Language), strings.ToLower(lang)+"-") {
			info = i
			break
		}
	}
	sent, err := time.Parse(time.RFC3339, strings.TrimSpace(c.Sent))
	if err != nil {
		return nil, fmt.Errorf("cap: sent: %w", err)
	}
	if info.Expires == "" {
		return nil, errors.New("cap: expires is required")
	}
	exp, err := time.Parse(time.RFC3339, strings.TrimSpace(info.Expires))
	if err != nil {
		return nil, fmt.Errorf("cap: expires: %w", err)
	}
	if len(info.Category) == 0 {
		return nil, errors.New("cap: no category")
	}
	a := &Alert{
		Identifier:  strings.TrimSpace(c.Identifier),
		Country:     country,
		Sent:        uint64(sent.Unix()),
		Expires:     uint64(exp.Unix()),
		Status:      strings.TrimSpace(c.Status),
		MsgType:     strings.TrimSpace(c.MsgType),
		Category:    strings.TrimSpace(info.Category[0]),
		Event:       strings.TrimSpace(info.Event),
		Urgency:     strings.TrimSpace(info.Urgency),
		Severity:    strings.TrimSpace(info.Severity),
		Certainty:   strings.TrimSpace(info.Certainty),
		Language:    strings.TrimSpace(info.Language),
		Headline:    strings.TrimSpace(info.Headline),
		Description: strings.TrimSpace(info.Description),
		Instruction: strings.TrimSpace(info.Instruction),
		Source: SourceRef{
			Sender:     strings.TrimSpace(c.Sender),
			Identifier: strings.TrimSpace(c.Identifier),
		},
	}
	if a.Language == "" {
		a.Language = lang
	}
	if a.Headline == "" {
		a.Headline = a.Event
	}
	// CAP references: "sender,identifier,sent" triplets separated by spaces.
	for _, r := range strings.Fields(c.References) {
		parts := strings.Split(r, ",")
		if len(parts) >= 2 {
			a.References = append(a.References, parts[1])
		}
	}
	for _, ar := range info.Areas {
		out := Area{Desc: strings.TrimSpace(ar.AreaDesc)}
		for _, p := range ar.Polygons {
			ring, err := parsePolygon(p)
			if err != nil {
				return nil, err
			}
			out.Polygons = append(out.Polygons, ring)
		}
		for _, ci := range ar.Circles {
			circle, err := parseCircle(ci)
			if err != nil {
				return nil, err
			}
			out.Circles = append(out.Circles, circle)
		}
		for _, g := range ar.Geocodes {
			if g.ValueName == "ISO3166-2" {
				out.Geocodes = append(out.Geocodes, strings.TrimSpace(g.Value))
			}
		}
		a.Areas = append(a.Areas, out)
	}
	a.Normalize()
	if err := a.Validate(); err != nil {
		return nil, fmt.Errorf("cap: %w", err)
	}
	return a, nil
}

func parsePair(s string) (Point, error) {
	ll := strings.Split(strings.TrimSpace(s), ",")
	if len(ll) != 2 {
		return Point{}, errors.New("cap: bad coordinate")
	}
	lat, err1 := strconv.ParseFloat(ll[0], 64)
	lon, err2 := strconv.ParseFloat(ll[1], 64)
	p := Point{Lat: lat, Lon: lon}
	if err1 != nil || err2 != nil || !p.Valid() {
		return Point{}, errors.New("cap: bad coordinate")
	}
	return p, nil
}

func parsePolygon(s string) ([]Point, error) {
	f := strings.Fields(s)
	if len(f) < 4 || len(f) > maxPolyPoints {
		return nil, errors.New("cap: bad polygon")
	}
	ring := make([]Point, 0, len(f))
	for _, pair := range f {
		p, err := parsePair(pair)
		if err != nil {
			return nil, err
		}
		ring = append(ring, p)
	}
	return ring, nil
}

func parseCircle(s string) (Circle, error) {
	f := strings.Fields(s)
	if len(f) != 2 {
		return Circle{}, errors.New("cap: bad circle")
	}
	c, err := parsePair(f[0])
	if err != nil {
		return Circle{}, err
	}
	r, err := strconv.ParseFloat(f[1], 64)
	if err != nil {
		return Circle{}, errors.New("cap: bad radius")
	}
	return Circle{Center: c, RadiusKm: r}, nil
}

func hexKey(h string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("bad key")
	}
	return ed25519.PublicKey(b), nil
}
