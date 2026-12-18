// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package forensics

import (
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Event kinds of the timeline.
const (
	EvAccount      = "account"       // account created or changed
	EvLogon        = "logon"         // session opened or refused
	EvPersistence  = "persistence"   // scheduled task, service, SSH key
	EvExecution    = "execution"     // command or process
	EvArchive      = "archive"       // archiving or compression
	EvTransfer     = "transfer"      // data sent out
	EvFile         = "file"          // file created or modified
	EvAntiForensic = "anti-forensic" // log cleared, history removed
	EvPrivilege    = "privilege"     // sudo, group change
)

// Event is one line of the unified timeline.
type Event struct {
	Time    time.Time `json:"time"`
	Host    string    `json:"host"`
	Source  string    `json:"source"` // artefact
	Item    string    `json:"item"`   // evidence ID
	Kind    string    `json:"kind"`
	Summary string    `json:"summary"` // French
	Detail  string    `json:"detail"`
	// Approx: the time is the file's modification time, not the event's.
	Approx bool `json:"approx,omitempty"`
}

// Parse reads an artefact into events. ref is the collection time (for
// syslog lines without a year).
func Parse(it Item, host string, data []byte, ref time.Time) []Event {
	p := parsers[it.Parser]
	if p == nil {
		return nil
	}
	evs := p(string(data), ref)
	for i := range evs {
		evs[i].Host, evs[i].Source, evs[i].Item = host, it.Name, it.ID
		evs[i].Detail = clip(evs[i].Detail, 400)
	}
	return evs
}

var parsers = map[string]func(string, time.Time) []Event{
	"syslog": parseSyslog, "cron": parseCron, "keys": parseKeys, "history": parseHistory, "last": parseLast, "ps": parsePS,
	"mtime": parseMtime, "winevent": parseWinEvent, "wintask": parseWinTask, "winfile": parseWinFile, "passwd": parsePasswd,
}

// Timeline merges and orders the events.
func Timeline(parts ...[]Event) []Event {
	var out []Event
	for _, p := range parts {
		out = append(out, p...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

var (
	syslogBSD  = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (\S+) ([^:\[]+)(?:\[\d+\])?: (.*)$`)
	syslogISO  = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})) (\S+) ([^:\[]+)(?:\[\d+\])?: (.*)$`)
	reNewUser  = regexp.MustCompile(`new user: name=([^,\s]+)`)
	reAccepted = regexp.MustCompile(`Accepted (\S+) for (\S+) from (\S+)`)
	reFailed   = regexp.MustCompile(`Failed (\S+) for (invalid user )?(\S+) from (\S+)`)
	reSudo     = regexp.MustCompile(`^\s*(\S+) : .*COMMAND=(.*)$`)
	reUsermod  = regexp.MustCompile(`(add '([^']+)' to (shadow )?group '([^']+)'|change user '([^']+)' password)`)
)

func parseSyslog(s string, ref time.Time) []Event {
	var out []Event
	for _, ln := range strings.Split(s, "\n") {
		var t time.Time
		var prog, msg string
		if m := syslogISO.FindStringSubmatch(ln); m != nil {
			t, _ = time.Parse(time.RFC3339Nano, m[1])
			prog, msg = m[3], m[4]
		} else if m := syslogBSD.FindStringSubmatch(ln); m != nil {
			x, err := time.ParseInLocation("Jan _2 15:04:05", strings.Join(strings.Fields(m[1]), " "), ref.Location())
			if err != nil {
				x, _ = time.ParseInLocation("Jan 2 15:04:05", strings.Join(strings.Fields(m[1]), " "), ref.Location())
			}
			t = x.AddDate(ref.Year(), 0, 0)
			if t.After(ref.Add(24 * time.Hour)) { // December lines read in January
				t = t.AddDate(-1, 0, 0)
			}
			prog, msg = m[3], m[4]
		} else {
			continue
		}
		e := Event{Time: t.UTC(), Detail: ln}
		switch {
		case reNewUser.MatchString(msg):
			e.Kind, e.Summary = EvAccount, "compte créé : "+reNewUser.FindStringSubmatch(msg)[1]
		case reUsermod.MatchString(msg):
			e.Kind, e.Summary = EvPrivilege, "compte modifié : "+msg
		case strings.Contains(prog, "sshd") && reAccepted.MatchString(msg):
			m := reAccepted.FindStringSubmatch(msg)
			e.Kind, e.Summary = EvLogon, "connexion SSH réussie de "+m[2]+" depuis "+m[3]+" ("+m[1]+")"
		case strings.Contains(prog, "sshd") && reFailed.MatchString(msg):
			m := reFailed.FindStringSubmatch(msg)
			e.Kind, e.Summary = EvLogon, "échec de connexion SSH pour "+m[3]+" depuis "+m[4]
		case strings.Contains(prog, "sudo") && reSudo.MatchString(msg):
			m := reSudo.FindStringSubmatch(msg)
			e.Kind, e.Summary = EvPrivilege, "sudo par "+m[1]+" : "+m[2]
			if k, sum := classifyCommand(m[2]); k != "" {
				e.Kind, e.Summary = k, sum+" (sudo par "+m[1]+")"
			}
		case strings.Contains(prog, "CRON") && strings.Contains(msg, "CMD"):
			e.Kind, e.Summary = EvExecution, "tâche planifiée exécutée : "+msg
		case strings.Contains(msg, "session opened for user"):
			e.Kind, e.Summary = EvLogon, msg
		default:
			continue
		}
		out = append(out, e)
	}
	return out
}

// header lines of the collector: "### <file> <mtime epoch>".
var header = regexp.MustCompile(`^### (\S+)(?: (\d+))?$`)

func epoch(s string) time.Time {
	sec, frac, _ := strings.Cut(s, ".")
	n, err := strconv.ParseInt(sec, 10, 64)
	if err != nil {
		return time.Time{}
	}
	ns := int64(0)
	if frac != "" {
		for len(frac) < 9 {
			frac += "0"
		}
		ns, _ = strconv.ParseInt(frac[:9], 10, 64)
	}
	return time.Unix(n, ns).UTC()
}

func sections(s string, fn func(file string, mtime time.Time, line string)) {
	file, mt := "", time.Time{}
	for _, ln := range strings.Split(s, "\n") {
		if m := header.FindStringSubmatch(ln); m != nil {
			file, mt = m[1], epoch(m[2])
			continue
		}
		fn(file, mt, ln)
	}
}

func parseCron(s string, ref time.Time) []Event {
	var out []Event
	sections(s, func(file string, mt time.Time, ln string) {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") || strings.Contains(t, "=") && !strings.Contains(t, " ") {
			return
		}
		if mt.IsZero() {
			mt = ref.UTC()
		}
		where := file
		if where == "" {
			where = "/etc/crontab"
		}
		e := Event{Time: mt, Kind: EvPersistence, Summary: "tâche planifiée (" + where + ") : " + t, Detail: t, Approx: true}
		out = append(out, e)
	})
	return out
}

func parseKeys(s string, ref time.Time) []Event {
	var out []Event
	sections(s, func(file string, mt time.Time, ln string) {
		f := strings.Fields(ln)
		if len(f) < 2 || !strings.Contains(f[0]+f[1], "ssh-") && !strings.Contains(f[0]+f[1], "ecdsa-") {
			return
		}
		comment := ""
		if len(f) > 2 {
			comment = strings.Join(f[2:], " ")
		}
		out = append(out, Event{Time: mt, Kind: EvPersistence, Summary: "clé SSH autorisée dans " + file + " (" + comment + ")", Detail: clip(ln, 120), Approx: true})
	})
	return out
}

var (
	reArchive  = regexp.MustCompile(`(^|[\s;|&(/])(tar\s+[^|;]*[cz]|zip\s|7z\s+a|rar\s+a|gzip\s|xz\s|zstd\s)`)
	reTransfer = regexp.MustCompile(`(^|[\s;|&(/])(scp\s|rsync\s|sftp\s|ftp\s|nc\s|ncat\s|socat\s|rclone\s|curl\s[^|;]*(-T|--upload-file|-F|--data-binary|-d\s*@)|wget\s[^|;]*--post-file|aws\s+s3\s+(cp|sync)|az\s+storage|gsutil\s+cp|megaput|transfer\.sh)`)
	reAccountC = regexp.MustCompile(`(^|[\s;|&/])(useradd|adduser|usermod|passwd|chpasswd|net user .*/add)\b`)
	rePersistC = regexp.MustCompile(`(^|[\s;|&/])(crontab\s|systemctl\s+enable|at\s+\d|echo .*>>\s*\S*authorized_keys)`)
	reAntiC    = regexp.MustCompile(`(^|[\s;|&/])(history\s+-c|unset\s+HISTFILE|shred\s|rm\s+[^;|]*(\.bash_history|/var/log)|> ?/var/log/|journalctl\s+--vacuum)`)
)

// classifyCommand tells what a shell command line does.
func classifyCommand(c string) (string, string) {
	switch {
	case reTransfer.MatchString(c):
		return EvTransfer, "envoi de données : " + clip(strings.TrimSpace(c), 200)
	case reArchive.MatchString(c):
		return EvArchive, "archivage : " + clip(strings.TrimSpace(c), 200)
	case reAccountC.MatchString(c):
		return EvAccount, "commande de compte : " + clip(strings.TrimSpace(c), 200)
	case rePersistC.MatchString(c):
		return EvPersistence, "persistance : " + clip(strings.TrimSpace(c), 200)
	case reAntiC.MatchString(c):
		return EvAntiForensic, "effacement de traces : " + clip(strings.TrimSpace(c), 200)
	}
	return "", ""
}

var zshLine = regexp.MustCompile(`^: (\d+):\d+;(.*)$`)

func parseHistory(s string, ref time.Time) []Event {
	var out []Event
	var stamp time.Time
	sections(s, func(file string, mt time.Time, ln string) {
		if strings.HasPrefix(ln, "#") && len(ln) > 1 {
			if t := epoch(ln[1:]); !t.IsZero() {
				stamp = t
				return
			}
		}
		cmd, t, approx := ln, stamp, false
		if m := zshLine.FindStringSubmatch(ln); m != nil {
			cmd, t = m[2], epoch(m[1])
		}
		if t.IsZero() {
			t, approx = mt, true
		}
		k, sum := classifyCommand(cmd)
		if k == "" {
			return
		}
		user := file
		if i := strings.Index(file, "/home/"); i >= 0 {
			user = strings.SplitN(file[i+6:], "/", 2)[0]
		} else if strings.HasPrefix(file, "/root/") {
			user = "root"
		}
		out = append(out, Event{Time: t, Kind: k, Summary: sum + " (" + user + ")", Detail: cmd, Approx: approx})
		stamp = time.Time{}
	})
	return out
}

var lastLine = regexp.MustCompile(`^(\S+)\s+(\S+)\s+(\S+)\s+([A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} \d{4})`)

func parseLast(s string, _ time.Time) []Event {
	var out []Event
	for _, ln := range strings.Split(s, "\n") {
		m := lastLine.FindStringSubmatch(ln)
		if m == nil || m[1] == "reboot" || m[1] == "wtmp" {
			continue
		}
		t, err := time.Parse("Mon Jan _2 15:04:05 2006", m[4])
		if err != nil {
			continue
		}
		out = append(out, Event{Time: t.UTC(), Kind: EvLogon, Summary: "session de " + m[1] + " depuis " + m[3] + " (" + m[2] + ")", Detail: ln})
	}
	return out
}

var psLine = regexp.MustCompile(`^\s*(\d+)\s+(\d+)\s+(\S+)\s+([A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} \d{4})\s+(.*)$`)

func parsePS(s string, _ time.Time) []Event {
	var out []Event
	for _, ln := range strings.Split(s, "\n") {
		m := psLine.FindStringSubmatch(ln)
		if m == nil {
			continue
		}
		t, err := time.Parse("Mon Jan _2 15:04:05 2006", m[4])
		if err != nil {
			continue
		}
		k, sum := classifyCommand(m[5])
		if k == "" {
			continue // the process list is kept as evidence; only notable ones go to the timeline
		}
		out = append(out, Event{Time: t.UTC(), Kind: k, Summary: "processus actif — " + sum + " (" + m[3] + ", pid " + m[1] + ")", Detail: m[5]})
	}
	return out
}

func parseMtime(s string, _ time.Time) []Event {
	var out []Event
	for _, ln := range strings.Split(s, "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 {
			continue
		}
		t := epoch(f[0])
		if t.IsZero() {
			continue
		}
		p := f[len(f)-1]
		sum := "fichier modifié : " + p
		kind := EvFile
		if regexp.MustCompile(`\.(tar|tgz|gz|zip|7z|rar|xz|zst)$`).MatchString(p) {
			kind, sum = EvArchive, "archive créée : "+p
			if len(f) == 3 {
				sum += " (" + f[1] + " octets)"
			}
		}
		out = append(out, Event{Time: t, Kind: kind, Summary: sum, Detail: ln})
	}
	return out
}

// Windows collector output: one JSON object per line.
var winEvents = map[int][2]string{
	4720: {EvAccount, "compte créé"}, 4722: {EvAccount, "compte activé"}, 4724: {EvAccount, "mot de passe réinitialisé"},
	4728: {EvPrivilege, "ajout à un groupe global"}, 4732: {EvPrivilege, "ajout à un groupe local"}, 4756: {EvPrivilege, "ajout à un groupe universel"},
	4624: {EvLogon, "ouverture de session"}, 4625: {EvLogon, "échec d'ouverture de session"}, 4648: {EvLogon, "connexion avec des identifiants explicites"},
	4698: {EvPersistence, "tâche planifiée créée"}, 4702: {EvPersistence, "tâche planifiée modifiée"}, 7045: {EvPersistence, "service installé"}, 4697: {EvPersistence, "service installé"},
	1102: {EvAntiForensic, "journal de sécurité effacé"}, 104: {EvAntiForensic, "journal effacé"},
	4104: {EvExecution, "script PowerShell exécuté"}, 4688: {EvExecution, "processus créé"},
}

func parseWinEvent(s string, _ time.Time) []Event {
	var out []Event
	for _, ln := range strings.Split(s, "\n") {
		var e struct {
			TimeCreated string
			Id          int
			Message     string
			Machine     string `json:"MachineName"`
		}
		if json.Unmarshal([]byte(ln), &e) != nil {
			continue
		}
		k, ok := winEvents[e.Id]
		if !ok {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, e.TimeCreated)
		if err != nil {
			continue
		}
		msg := strings.Join(strings.Fields(e.Message), " ")
		kind, sum := k[0], k[1]
		if e.Id == 4104 || e.Id == 4688 {
			if ck, cs := classifyCommand(msg); ck != "" {
				kind, sum = ck, cs
			}
		}
		out = append(out, Event{Time: t.UTC(), Kind: kind, Summary: sum + " (" + strconv.Itoa(e.Id) + ") : " + clip(msg, 160), Detail: msg})
	}
	return out
}

func parseWinTask(s string, ref time.Time) []Event {
	var out []Event
	for _, ln := range strings.Split(s, "\n") {
		var x struct{ TaskName, TaskPath, Author, Date, Actions string }
		if json.Unmarshal([]byte(ln), &x) != nil || x.TaskName == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, x.Date)
		approx := false
		if err != nil {
			t, approx = ref.UTC(), true
		}
		out = append(out, Event{Time: t.UTC(), Kind: EvPersistence, Summary: "tâche planifiée " + x.TaskPath + x.TaskName + " (" + x.Author + ") : " + clip(x.Actions, 160), Detail: ln, Approx: approx})
	}
	return out
}

func parseWinFile(s string, _ time.Time) []Event {
	var out []Event
	for _, ln := range strings.Split(s, "\n") {
		var x struct{ Path, LastWriteTime, Target string }
		if json.Unmarshal([]byte(ln), &x) != nil || x.Path == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, x.LastWriteTime)
		if err != nil {
			continue
		}
		sum := "fichier : " + x.Path
		if strings.HasSuffix(strings.ToLower(x.Path), ".pf") {
			sum = "programme exécuté (Prefetch) : " + x.Path
		} else if x.Target != "" {
			sum = "fichier ouvert (raccourci) : " + x.Target
		}
		out = append(out, Event{Time: t.UTC(), Kind: EvExecution, Summary: sum, Detail: ln})
	}
	return out
}

// parsePasswd has no times: it reports accounts with UID 0 besides root
// and interactive accounts, at the collection time (approximate).
func parsePasswd(s string, ref time.Time) []Event {
	var out []Event
	for _, ln := range strings.Split(s, "\n") {
		f := strings.Split(ln, ":")
		if len(f) < 7 {
			continue
		}
		if f[2] == "0" && f[0] != "root" {
			out = append(out, Event{Time: ref.UTC(), Kind: EvAccount, Summary: "compte avec l'identifiant 0 (droits root) : " + f[0], Detail: ln, Approx: true})
		}
	}
	return out
}
