// Package winevent reads the Windows event logs natively, with the Event Log
// API (wevtapi.dll: EvtSubscribe, EvtNext, EvtRender), for the GHOST agent
// (A9): no third-party forwarder. Each channel keeps a bookmark on disk; it
// is saved only once the events read before it are handed over (queued in
// the agent's durable outbox), so a restart neither loses nor skips events.
// An event read twice (crash between the hand-over and the bookmark) keeps
// its identifier (winevt.StableID): the collector refuses the copy.
package winevent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"

	"github.com/SamGhosted/SENTINEL/ghost/internal/winevt"
)

// ErrUnsupported: not a Windows system.
var ErrUnsupported = errors.New("winevent: Windows event logs are only read on Windows")

// Handler receives the events of one batch, in order. When it returns nil,
// they are taken as handed over and the bookmark moves past them.
type Handler func(evs []winevt.Event) error

// Reader follows one channel.
type Reader struct {
	Channel string
	Query   string // XPath; default winevt.Query(Channel)
	Dir     string // where the bookmark is kept
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// bookmarkPath is the bookmark file of the channel.
func (r Reader) bookmarkPath() string {
	return filepath.Join(r.Dir, "bookmark-"+unsafeName.ReplaceAllString(r.Channel, "_")+".xml")
}

// saveBookmark writes the bookmark XML atomically (new file, synced, renamed).
func saveBookmark(path, xml string) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(xml); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Follow reads the channel until ctx ends, handing batches to h.
func (r Reader) Follow(ctx context.Context, h Handler) error { return r.follow(ctx, h) }
