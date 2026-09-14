// Package hook adapts agent-specific hook payloads into Interlock's
// canonical Input. One adapter per agent; claude-code is the first.
package hook

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/hisourav4u/interlock/internal/gate"
)

// claudePreToolUse is the JSON Claude Code writes to a PreToolUse hook's stdin.
type claudePreToolUse struct {
	SessionID string          `json:"session_id"`
	CWD       string          `json:"cwd"`
	ToolName  string          `json:"tool_name"`
	ToolInput json.RawMessage `json:"tool_input"`
}

// ParseClaudeCode reads a PreToolUse payload and normalizes it.
func ParseClaudeCode(r io.Reader) (gate.Input, error) {
	var p claudePreToolUse
	if err := json.NewDecoder(r).Decode(&p); err != nil {
		return gate.Input{}, fmt.Errorf("parse hook payload: %w", err)
	}
	if p.ToolName == "" {
		return gate.Input{}, fmt.Errorf("hook payload has no tool_name")
	}

	in := gate.Input{
		Agent:   "claude-code",
		Session: p.SessionID,
		CWD:     p.CWD,
		Tool:    p.ToolName,
		Kind:    "other",
	}

	var ti map[string]any
	_ = json.Unmarshal(p.ToolInput, &ti)

	switch p.ToolName {
	case "Bash":
		in.Kind = "shell"
		in.Command, _ = ti["command"].(string)
	case "Write":
		in.Kind = "file_write"
		in.Path, _ = ti["file_path"].(string)
	case "Edit", "MultiEdit":
		in.Kind = "file_edit"
		in.Path, _ = ti["file_path"].(string)
	case "NotebookEdit":
		in.Kind = "file_edit"
		in.Path, _ = ti["notebook_path"].(string)
	}
	return in, nil
}
