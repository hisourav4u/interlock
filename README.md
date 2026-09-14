# Interlock

**A decision gate for AI coding agents. The agent does everything; Interlock only says yes or no.**

Interlock is a local policy decision point for agent tool calls. It holds no
credentials and executes nothing. Before any operation runs, the agent's own
harness asks Interlock — via a hook the *harness* invokes, not the model — and
abides by the answer: `allow`, `deny`, or `ask`.

Full design: [docs/DESIGN.md](docs/DESIGN.md)

## Status: Phase 0 (observe)

The gate evaluates every tool call against policy and logs what it *would*
decide. Nothing is blocked. This proves the rule set on real sessions with
zero risk. Set `INTERLOCK_MODE=enforce` to flip to phase 1 behaviour
(deny/ask actually block).

## Quick start

```sh
make install        # builds and installs to ~/.interlock

# wire the Claude Code hook — in ~/.claude/settings.json:
{
  "hooks": {
    "PreToolUse": [
      { "hooks": [ { "type": "command", "command": "~/.interlock/bin/interlock hook claude-code" } ] }
    ]
  }
}

interlock log 20    # watch what policy would have decided
```

## How it decides

Policy is [OPA Rego](policy/interlock.rego): default-deny with explicit
rules. The starter set: protected-branch pushes and force pushes deny; edits
to Interlock's own config or the hook wiring deny (the gate protects the
gate); evasion primitives (`eval`, piping downloads to a shell, base64
decode-and-run) deny; terraform/kubectl/helm/aws mutations and ordinary git
pushes pause for a human; read-only tools and read-only shell flow through.

Fail closed: unreadable operation, missing policy, or evaluation error is a
deny (in enforce mode).

## Commands

```
interlock hook claude-code   PreToolUse entry point (payload on stdin)
interlock eval               evaluate a canonical operation from stdin
interlock log [n]            show the last n audit entries
interlock version
```

## Roadmap

| Phase | What | Status |
|---|---|---|
| 0 | Observe: log would-be decisions, no blocking | **this release** |
| 1 | Enforce: deny/ask block for real | built, behind `INTERLOCK_MODE=enforce` |
| 2 | Protect the gate + hash-chained audit log | — |
| 3 | Approval channel for `ask` | — |
| 4 | Out-of-band backstops (branch protection, SCPs) | — |
