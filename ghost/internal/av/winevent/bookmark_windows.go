//go:build windows

package winevent

import (
	"os"
	"path/filepath"
	"regexp"
)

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
