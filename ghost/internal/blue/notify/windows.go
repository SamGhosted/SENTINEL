// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package notify

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Window is a weekly time range (E9: send by time of day). A route with
// windows matches only inside one of them, in the notifier's time zone:
// for instance the team chat during working hours, the on-call channel at
// night and at the weekend.
type Window struct {
	Days  []string `json:"days"`  // mon, tue, wed, thu, fri, sat, sun
	Start string   `json:"start"` // "08:00"
	End   string   `json:"end"`   // "19:00"; earlier than Start: across midnight
}

var hhmmRE = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

var dayNames = map[string]time.Weekday{"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday}

type window struct {
	days       map[time.Weekday]bool
	start, end int // minutes of the day
}

func minutesOf(s string) int {
	var h, m int
	_, _ = fmt.Sscanf(s, "%d:%d", &h, &m)
	return h*60 + m
}

func parseWindows(ws []Window) ([]window, error) {
	if len(ws) > 16 {
		return nil, fmt.Errorf("at most 16 windows")
	}
	var out []window
	for _, w := range ws {
		if !hhmmRE.MatchString(w.Start) || !hhmmRE.MatchString(w.End) || w.Start == w.End || len(w.Days) == 0 {
			return nil, fmt.Errorf("a window needs days and a start and end time (HH:MM, different)")
		}
		pw := window{days: map[time.Weekday]bool{}, start: minutesOf(w.Start), end: minutesOf(w.End)}
		for _, d := range w.Days {
			wd, ok := dayNames[strings.ToLower(d)]
			if !ok {
				return nil, fmt.Errorf("unknown day %q (mon … sun)", d)
			}
			pw.days[wd] = true
		}
		out = append(out, pw)
	}
	return out, nil
}

// inside reports whether t falls in one of the windows (no window: always).
// A window across midnight belongs to the day it starts on.
func inside(ws []window, t time.Time) bool {
	if len(ws) == 0 {
		return true
	}
	m := t.Hour()*60 + t.Minute()
	for _, w := range ws {
		switch {
		case w.start < w.end:
			if w.days[t.Weekday()] && m >= w.start && m < w.end {
				return true
			}
		default: // across midnight
			if (w.days[t.Weekday()] && m >= w.start) || (w.days[(t.Weekday()+6)%7] && m < w.end) {
				return true
			}
		}
	}
	return false
}

var zoneRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]{0,30}(/[A-Za-z0-9_+-]{1,30}){0,2}$`)

// LoadZone reads an IANA time zone name ("Europe/Paris").
func LoadZone(name string) (*time.Location, error) {
	if !zoneRE.MatchString(name) {
		return nil, fmt.Errorf("%w: unknown time zone %q", ErrConfig, name)
	}
	l, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("%w: unknown time zone %q", ErrConfig, name)
	}
	return l, nil
}
