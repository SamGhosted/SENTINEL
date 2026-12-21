// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package updater

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/pkgvuln"
	"github.com/SamGhosted/SENTINEL/ghost/internal/threatintel"
)

// LocalKeyID names the instance key that seals bases taken from the
// official sources. Trust then rests on HTTPS to those sites and on the
// complete validation of every base before installation.
const LocalKeyID = "local-official"

// OSVURL is the bucket of the OSV per-ecosystem archives.
const OSVURL = "https://osv-vulnerabilities.storage.googleapis.com"

// OfficialFetcher downloads the bases from their publishers (CISA, EPSS,
// OSV) and seals each one with the instance key so that install() applies
// the same checks as for a signed mirror.
type OfficialFetcher struct {
	Client *http.Client
	KEV    string // URLs, overridable by tests
	EPSS   string
	OSV    string
	// DNSBlock overrides the lists' addresses (tests).
	DNSBlock map[string]string
	// IndexDir holds the installed indexes: an osv-<eco> base is fetched
	// only when its index is already there (the ecosystem is read from it).
	IndexDir string
	Key      ed25519.PrivateKey
	Now      func() time.Time
	MaxBytes int64
}

// NewOfficialFetcher builds the fetcher with the official addresses.
func NewOfficialFetcher(indexDir string, key ed25519.PrivateKey) *OfficialFetcher {
	return &OfficialFetcher{Client: &http.Client{Timeout: 15 * time.Minute}, KEV: threatintel.KEVURL, EPSS: threatintel.EPSSURL,
		OSV: OSVURL, IndexDir: indexDir, Key: key, Now: time.Now, MaxBytes: 1 << 30}
}

// LocalTrust is the trust entry of the instance key.
func LocalTrust(key ed25519.PrivateKey) threatintel.Trusted {
	pub, _ := key.Public().(ed25519.PublicKey)
	return threatintel.Trusted{LocalKeyID: pub}
}

// Name implements Fetcher.
func (o *OfficialFetcher) Name() string { return "officiel" }

// Fetch implements Fetcher.
func (o *OfficialFetcher) Fetch(ctx context.Context, base string) ([]byte, error) {
	var src string
	var payload []byte
	var err error
	switch {
	case base == "kev":
		src = o.KEV
		payload, err = o.get(ctx, src)
	case base == "epss":
		src = o.EPSS
		payload, err = o.get(ctx, src)
	case DNSBlockBases[base] != "":
		src = DNSBlockBases[base]
		if o.DNSBlock != nil && o.DNSBlock[base] != "" {
			src = o.DNSBlock[base]
		}
		payload, err = o.get(ctx, src)
	case strings.HasPrefix(base, "osv-"):
		var eco string
		if eco, err = o.installedEcosystem(base); err != nil {
			return nil, err
		}
		src = o.OSV + "/" + url.PathEscape(eco) + "/all.zip"
		payload, err = o.osvIndex(ctx, src, eco)
	default:
		return nil, ErrNotPublished // intel only comes from a publisher
	}
	if err != nil {
		return nil, err
	}
	now := o.Now().UTC()
	env, err := Seal(base, now.Format("20060102T150405Z"), src, now, "", payload, LocalKeyID, o.Key)
	if err != nil {
		return nil, err
	}
	return json.Marshal(env)
}

func (o *OfficialFetcher) get(ctx context.Context, src string) ([]byte, error) {
	if !strings.HasPrefix(src, "https://") && !strings.HasPrefix(src, "http://127.0.0.1:") {
		return nil, errors.New("updater: official sources are fetched over https only")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ghost-updater")
	resp, err := o.Client.Do(req) // #nosec G107 -- fixed official addresses
	if err != nil {
		return nil, fmt.Errorf("updater: %s unreachable: %w", src, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("updater: %s answered %s", src, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, o.MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > o.MaxBytes {
		return nil, errors.New("updater: download larger than its bound")
	}
	return b, nil
}

// installedEcosystem reads the ecosystem from the installed index.
func (o *OfficialFetcher) installedEcosystem(base string) (string, error) {
	if !BaseRE.MatchString(base) {
		return "", errors.New("updater: invalid base name")
	}
	raw, err := os.ReadFile(filepath.Join(o.IndexDir, base+".idx.gz")) // #nosec G304 -- validated base name
	if err != nil {
		return "", ErrNotPublished // first download through « Télécharger la base d'une distribution »
	}
	return indexEcosystem(raw)
}

// osvIndex downloads an ecosystem archive and builds GHOST's index.
func (o *OfficialFetcher) osvIndex(ctx context.Context, src, eco string) ([]byte, error) {
	zipped, err := o.get(ctx, src)
	if err != nil {
		return nil, err
	}
	var body bytes.Buffer
	iw := pkgvuln.NewIndexWriter(&body)
	records, skipped, err := pkgvuln.ScanZip(bytes.NewReader(zipped), int64(len(zipped)), eco, nil, iw.Add)
	if err != nil {
		return nil, err
	}
	if iw.Entries == 0 {
		return nil, fmt.Errorf("updater: no advisory for %q in the archive", eco)
	}
	sum := sha256.Sum256(zipped)
	var out bytes.Buffer
	if err := iw.Finish(&out, &body, eco, records, skipped, hex.EncodeToString(sum[:]), o.Now().UTC().Format(time.RFC3339)); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
