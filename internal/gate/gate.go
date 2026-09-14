// Package gate is Interlock's decision point (PDP).
//
// It holds no credentials and executes nothing. Operation in,
// decision out: allow, deny, or ask. Pure function of operation + policy.
package gate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/open-policy-agent/opa/rego"
)

// Input is the canonical operation handed to policy, normalized from
// whatever agent adapter produced it.
type Input struct {
	Agent   string `json:"agent"`             // "claude-code", ...
	Session string `json:"session,omitempty"` // agent session id, if known
	CWD     string `json:"cwd,omitempty"`
	Tool    string `json:"tool"`              // raw tool name as the agent calls it
	Kind    string `json:"kind"`              // "shell" | "file_write" | "file_edit" | "other"
	Command string `json:"command,omitempty"` // for kind=shell
	Path    string `json:"path,omitempty"`    // for file kinds
}

// Decision is what policy returned for one operation.
type Decision struct {
	Action string `json:"action"` // "allow" | "deny" | "ask"
	Rule   string `json:"rule"`   // id of the rule that decided
	Reason string `json:"reason"`
}

// PolicyPath resolves the active policy file:
// $INTERLOCK_POLICY, then ~/.interlock/policy/interlock.rego,
// then ./policy/interlock.rego (repo checkout).
func PolicyPath() (string, error) {
	if p := os.Getenv("INTERLOCK_POLICY"); p != "" {
		return p, nil
	}
	if home, err := os.UserHomeDir(); err == nil {
		p := filepath.Join(home, ".interlock", "policy", "interlock.rego")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	if _, err := os.Stat("policy/interlock.rego"); err == nil {
		return "policy/interlock.rego", nil
	}
	return "", fmt.Errorf("no policy found: set INTERLOCK_POLICY or install to ~/.interlock/policy/interlock.rego")
}

// Evaluate runs the operation through policy. Fail closed: any error
// evaluating policy is a deny.
func Evaluate(ctx context.Context, policyPath string, in Input) Decision {
	r := rego.New(
		rego.Query("data.interlock.result"),
		rego.Load([]string{policyPath}, nil),
		rego.Input(map[string]any{
			"agent":   in.Agent,
			"session": in.Session,
			"cwd":     in.CWD,
			"tool":    in.Tool,
			"kind":    in.Kind,
			"command": in.Command,
			"path":    in.Path,
		}),
	)
	rs, err := r.Eval(ctx)
	if err != nil {
		return Decision{Action: "deny", Rule: "fail-closed", Reason: "policy evaluation error: " + err.Error()}
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return Decision{Action: "deny", Rule: "fail-closed", Reason: "policy returned no result"}
	}
	m, ok := rs[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return Decision{Action: "deny", Rule: "fail-closed", Reason: "policy result has unexpected shape"}
	}
	d := Decision{}
	d.Action, _ = m["action"].(string)
	d.Rule, _ = m["rule"].(string)
	d.Reason, _ = m["reason"].(string)
	switch d.Action {
	case "allow", "deny", "ask":
	default:
		return Decision{Action: "deny", Rule: "fail-closed", Reason: fmt.Sprintf("policy returned unknown action %q", d.Action)}
	}
	return d
}
