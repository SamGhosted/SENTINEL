// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build windows

package isolation

// Available reports whether this host can start a process in a new network
// namespace (the real isolation). Windows cannot, so it is always false: on
// Windows an engine runs in the host process under AllowDegraded, or not at
// all (see runner_windows.go).
func Available() bool { return false }

// NoIsolationForTest returns a Config whose runner never isolates. On Windows
// no runner ever isolates, so it is a plain Config; kept for API parity with
// the Unix build.
func NoIsolationForTest() Config { return Config{} }
