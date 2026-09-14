// interlock — a decision gate for AI coding agents.
// The agent does everything; Interlock only says yes or no.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/hisourav4u/interlock/internal/audit"
	"github.com/hisourav4u/interlock/internal/gate"
	"github.com/hisourav4u/interlock/internal/hook"
)

const version = "0.1.0-phase0"

// Modes:
//   observe (default, phase 0): log the would-be decision, never block.
//   enforce (phase 1):          deny/ask actually block the tool call.
func mode() string {
	m := strings.ToLower(os.Getenv("INTERLOCK_MODE"))
	if m == "enforce" {
		return "enforce"
	}
	return "observe"
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(64)
	}
	switch os.Args[1] {
	case "hook":
		if len(os.Args) < 3 || os.Args[2] != "claude-code" {
			fatal("usage: interlock hook claude-code   (reads the PreToolUse payload on stdin)")
		}
		runHook()
	case "eval":
		runEval()
	case "log":
		runLog()
	case "version":
		fmt.Println("interlock", version)
	default:
		usage()
		os.Exit(64)
	}
}

// runHook is the PreToolUse entry point. Contract with Claude Code:
// exit 0 lets the tool call proceed; exit 2 blocks it and feeds stderr
// back to the model as the reason.
func runHook() {
	in, err := hook.ParseClaudeCode(os.Stdin)
	if err != nil {
		// Fail closed on garbage — but only in enforce mode. In observe
		// mode a parse error must never break the user's session.
		if mode() == "enforce" {
			fmt.Fprintf(os.Stderr, "Interlock: unreadable operation, denied (fail closed): %v\n", err)
			os.Exit(2)
		}
		os.Exit(0)
	}

	pol, err := gate.PolicyPath()
	if err != nil {
		if mode() == "enforce" {
			fmt.Fprintf(os.Stderr, "Interlock: %v — denied (fail closed)\n", err)
			os.Exit(2)
		}
		os.Exit(0)
	}

	d := gate.Evaluate(context.Background(), pol, in)
	enforced := mode() == "enforce" && d.Action != "allow"
	if err := audit.Append(mode(), in, d, enforced); err != nil {
		fmt.Fprintf(os.Stderr, "interlock: audit write failed: %v\n", err)
	}

	if enforced {
		switch d.Action {
		case "deny":
			fmt.Fprintf(os.Stderr, "Interlock denied this operation [%s]: %s\n", d.Rule, d.Reason)
		case "ask":
			fmt.Fprintf(os.Stderr, "Interlock paused this operation [%s]: %s (approval channel arrives in phase 3; treated as deny)\n", d.Rule, d.Reason)
		}
		os.Exit(2)
	}
	os.Exit(0)
}

// runEval evaluates a canonical Input from stdin and prints the decision.
// For humans and tests; does not write the audit log.
func runEval() {
	var in gate.Input
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		fatal("eval: bad input JSON: " + err.Error())
	}
	pol, err := gate.PolicyPath()
	if err != nil {
		fatal(err.Error())
	}
	d := gate.Evaluate(context.Background(), pol, in)
	out, _ := json.MarshalIndent(d, "", "  ")
	fmt.Println(string(out))
	if d.Action == "deny" {
		os.Exit(1)
	}
}

// runLog prints the last N audit entries, newest last.
func runLog() {
	n := 20
	if len(os.Args) > 2 {
		fmt.Sscanf(os.Args[2], "%d", &n)
	}
	b, err := os.ReadFile(audit.LogPath())
	if err != nil {
		fatal("no audit log at " + audit.LogPath())
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	for _, l := range lines {
		var e audit.Entry
		if json.Unmarshal([]byte(l), &e) != nil {
			continue
		}
		op := e.Command
		if op == "" {
			op = e.Path
		}
		if op == "" {
			op = e.Tool
		}
		fmt.Printf("%s  %-7s  %-24s  %s\n", e.TS[:19], strings.ToUpper(e.Decision), e.Rule, op)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `interlock — a decision gate for AI coding agents

usage:
  interlock hook claude-code    PreToolUse entry point (payload on stdin)
  interlock eval                evaluate a canonical operation from stdin
  interlock log [n]             show the last n audit entries
  interlock version

mode: INTERLOCK_MODE=observe (default) | enforce`)
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "interlock:", msg)
	os.Exit(1)
}
