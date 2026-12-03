//go:build windows

package av

import "golang.org/x/sys/windows"

// cpuSeconds is the CPU time the agent has used (user + system).
func cpuSeconds() float64 {
	var c, e, k, u windows.Filetime
	if windows.GetProcessTimes(windows.CurrentProcess(), &c, &e, &k, &u) != nil {
		return -1
	}
	ticks := func(f windows.Filetime) float64 { return float64(uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime)) }
	return (ticks(k) + ticks(u)) / 1e7 // 100 ns units
}
