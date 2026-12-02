package selfguard

import (
	"os"
	"runtime"
	"time"
)

// Resources of the running instance.
type Resources struct {
	Uptime     string `json:"uptime"`
	Goroutines int    `json:"goroutines"`
	HeapMB     uint64 `json:"heap_mb"`
	SysMB      uint64 `json:"sys_mb"`
	OpenFiles  int    `json:"open_files"` // -1 when unknown
	DiskFreeMB int64  `json:"disk_free_mb"`
	DiskUsedPc int    `json:"disk_used_percent"`
}

var started = time.Now()

// Snapshot reads the resources; dir is the data directory (for the disk).
func Snapshot(dir string) Resources {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	r := Resources{Uptime: time.Since(started).Round(time.Second).String(), Goroutines: runtime.NumGoroutine(), HeapMB: ms.HeapAlloc >> 20, SysMB: ms.Sys >> 20, OpenFiles: -1, DiskFreeMB: -1}
	if ents, err := os.ReadDir("/proc/self/fd"); err == nil {
		r.OpenFiles = len(ents)
	}
	if free, total, ok := diskSpace(dir); ok && total > 0 {
		r.DiskFreeMB = int64(free >> 20)
		if pct := (total - free) * 100 / total; pct <= 100 {
			r.DiskUsedPc = int(pct)
		}
	}
	return r
}
