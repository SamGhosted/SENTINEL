//go:build unix && !linux

package isotest

func confinementProbe(string, map[string]string) map[string]string {
	return map[string]string{"probe": "failed: Linux only"}
}
