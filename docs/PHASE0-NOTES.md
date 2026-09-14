# Phase 0 — status and what happens next

*Snapshot: 2026-09-14. Observe mode went live on Sourav's machine today.*

## Where things stand

| Thing | State |
|---|---|
| Gatekeeper (Go + embedded OPA) | Built. `allow`/`deny`/`ask`, fail-closed, 25 policy tests green |
| Claude Code adapter | `interlock hook claude-code`, PreToolUse contract (exit 0 / exit 2 + stderr) |
| Policy | `~/.interlock/policy/interlock.rego` (copy of `policy/interlock.rego`) |
| Hook wiring | Live in `~/.claude/settings.json` → every session, every tool call (backup: `settings.json.bak-pre-interlock`) |
| Mode | **observe** — decisions logged, nothing blocked. Enforce already implemented behind `INTERLOCK_MODE=enforce` |
| Audit log | `~/.interlock/audit.jsonl` · read with `interlock log [n]` |
| Repo | github.com/hisourav4u/interlock (private) |

## Findings from the first hour

1. **True positive** — the compound command that published this repo contained
   `git push -u origin main` and was correctly flagged `protect-branch-push`.
   Enforce mode would have required explicit human approval for the initial push. Working as intended.
2. **False-positive class: quoted strings.** A `printf '{"…git push origin main…"}' | interlock hook …`
   test command was flagged because the matcher reads the whole command string,
   including quoted payloads. Safe-side, but decide deliberately (see backlog #2).
3. The simulated hook payload itself denied correctly (that was the test).
4. **Policy gap** — `interlock log 30` fell through to `default-deny`. The gate
   would deny reading its own audit log in enforce mode. Needs an allow rule
   (backlog #1).

## The review session (after a few days of observations)

Run:

```sh
interlock log 200                                   # eyeball
jq -r 'select(.decision=="deny") | .rule' ~/.interlock/audit.jsonl | sort | uniq -c | sort -rn
jq -r 'select(.rule=="default-deny") | .command // .path // .tool' ~/.interlock/audit.jsonl | sort | uniq -c | sort -rn
jq -r 'select(.decision=="ask") | .command' ~/.interlock/audit.jsonl | sort | uniq -c | sort -rn
```

Look for:
- **Would-denies of normal daily work** → false positives to fix before enforce.
- **default-deny volume** → each distinct command class needs classifying into allow/ask/deny. This is the main tuning work.
- **ask volume** → in enforce mode (pre-phase-3) every `ask` behaves as deny. If asks fire dozens of times a day, enforce will be unbearable until the approval channel exists — tune accordingly or build phase 3 sooner.

## Backlog (in order)

1. **Allow interlock read-only subcommands.** `interlock log|version|eval` should be
   `allow`; writes to `~/.interlock` stay denied via `protect-the-gate`.
2. **Decide the quoted-string stance.** Options: (a) keep whole-string matching
   (safe, noisy), (b) strip quoted segments before matching dangerous verbs,
   (c) tokenize and match only command positions. Leaning (a) for deny rules +
   accepting noise, since under-matching is the worse failure. Decide with data.
3. **Compound commands.** One Bash call can chain many commands (`a && b; c`).
   Currently matched as one string — fine for deny (any bad part taints the call),
   but allowlist rules only match at string start (`^`), so `git status && rm -rf /`
   can't sneak an allow. Verify that property stays true as rules grow.
4. **Tune from audit data** (the review session above) until a week of normal
   work shows zero false would-denies.
5. **Flip to enforce (Phase 1).** Change the hook command in settings.json to:
   `INTERLOCK_MODE=enforce /Users/souravkundu/.interlock/bin/interlock hook claude-code`
   Expectations: denies block with reason fed to the model; asks block too
   (approval channel doesn't exist yet).
6. **Phase 2 — protect the gate.** Move `~/.interlock` + hook wiring out of the
   agent's writable scope (root-owned, or `chflags uchg`), hash-chain the audit
   log (Entry.Prev field is already reserved), and verify `protect-the-gate`
   denies every mutation path to them.
7. **Phase 3 — approval channel.** `ask` pauses and pages a human. Natural fit:
   the existing self-hosted `oncall` service (ntfy push + approve link), keeping
   Interlock itself credential-free — the hook blocks on a local answer file or
   socket, the pager is an external process.
8. **Phase 4 — out-of-band backstops.** GitHub branch protection on personal
   repos, and (for work) SCPs / permission boundaries. Survives a bypassed gate.
9. **Then**: §11 of the design doc — multi-agent adapters (Cursor, Codex CLI,
   aider) speaking to the same Gatekeeper. Adapter-per-agent, one PDP.

## Invariants to never break while iterating

- Interlock stores no credentials and executes nothing. Decide, don't do.
- Fail closed in enforce mode; fail *open* in observe mode (a broken gate must
  not brick sessions before it has earned trust).
- The gate protects the gate: config/policy edits are denied by policy.
