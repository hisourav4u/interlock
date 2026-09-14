// Package audit appends one JSON line per decision.
//
// Phase 0: plain append-only JSONL. Phase 2 upgrades this to a
// hash-chained log; the Prev field is reserved for that.
package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/hisourav4u/interlock/internal/gate"
)

type Entry struct {
	TS       string `json:"ts"`
	Mode     string `json:"mode"` // observe | enforce
	Agent    string `json:"agent"`
	Session  string `json:"session,omitempty"`
	Tool     string `json:"tool"`
	Kind     string `json:"kind"`
	Command  string `json:"command,omitempty"`
	Path     string `json:"path,omitempty"`
	Decision string `json:"decision"`
	Rule     string `json:"rule"`
	Reason   string `json:"reason"`
	Enforced bool   `json:"enforced"` // did this decision actually block anything
	Prev     string `json:"prev,omitempty"`
}

// LogPath is ~/.interlock/audit.jsonl unless INTERLOCK_AUDIT overrides it.
func LogPath() string {
	if p := os.Getenv("INTERLOCK_AUDIT"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "interlock-audit.jsonl"
	}
	return filepath.Join(home, ".interlock", "audit.jsonl")
}

// Append writes one decision to the log. Logging must never break the
// gate: errors are returned for the caller to surface, not to fail on.
func Append(mode string, in gate.Input, d gate.Decision, enforced bool) error {
	e := Entry{
		TS:       time.Now().UTC().Format(time.RFC3339Nano),
		Mode:     mode,
		Agent:    in.Agent,
		Session:  in.Session,
		Tool:     in.Tool,
		Kind:     in.Kind,
		Command:  truncate(in.Command, 500),
		Path:     in.Path,
		Decision: d.Action,
		Rule:     d.Rule,
		Reason:   d.Reason,
		Enforced: enforced,
	}
	p := LogPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return err
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
