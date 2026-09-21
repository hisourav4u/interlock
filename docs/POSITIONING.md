# Interlock — product positioning

*Snapshot: 2026-09-17. Written after surveying the market. Interlock is being
built as a product, not just a personal tool. This doc captures the competitive
picture and the wedge — the technical direction lives in PHASE0-NOTES.md.*

## The honest situation

The core pattern Interlock is built on — a PreToolUse hook → local OPA/Rego →
allow/deny/ask, enforced by the harness (not the model) — is **no longer novel**.
As of 2026 it's the consensus pattern, with an open-source project that is nearly
identical to Interlock's architecture, plus commercial incumbents.

This is fine. Novelty is not required to have a product (Datadog vs New Relic,
Postman vs Insomnia, a dozen password managers). The second entrant needs a
**reason to exist for the customer** — better DX, a sharper niche, more trust,
or simply better execution — not a new mechanism.

## The landscape

| Who | What | Model |
|---|---|---|
| **agentjail** (agentjail.io) | The direct competitor. Hook + daemon over Unix socket, OPA Rego, ~8ms, deny>ask>allow, Claude Code/Cursor/Codex, Landlock+Seatbelt kernel sandboxing, transcript capture. v1.8, one-curl install. | Open source |
| secure-agent-gateway | Broader agent gateway: delegated identity, OPA authz, single-use approvals, redacted audit. | Open source |
| microsoft/agent-governance-toolkit | Enterprise "agent governance": policy + zero-trust identity + sandboxing, OWASP Agentic Top 10. | Open source |
| Assury Enforce, Cloudanix Coding Agent Guardrail, Willow | Commercial guardrail products, Rego/OPA underneath, sold on compliance/audit. | Commercial |
| Claude Code hooks, AI SDK policy-tool-approvals | The primitives Interlock builds on; the SDK now ships approval policies natively. | Built-in |

## Interlock vs agentjail (the one that matters)

| | Interlock (v0.1) | agentjail (v1.8) |
|---|---|---|
| Enforcement | PreToolUse hook | PreToolUse hook |
| Engine | OPA Rego | OPA Rego |
| Runtime | binary per call | daemon + Unix socket (~8ms) |
| Default verdict | deny (fail-closed) | ask (fail-safe) |
| Agents | Claude Code (adapter-ready) | Claude Code, Cursor, Codex |
| Sandboxing | none | Landlock + Seatbelt (kernel) |
| Observe/shadow mode | **yes** | not emphasized |
| Policy tuning from real logs | **yes (173→32 proven)** | write Rego blind |
| Maturity / distribution | phase 0, private | shipped, website, one-curl |

Behind on: daemon (perf), sandboxing, multi-agent, maturity, distribution.
All buildable — none are moats.

## The wedge — how Interlock wins as #2 (without changing what it is)

1. **Observe-then-tune is the headline, not a footnote.**
   Competitors make you either write Rego blind or drown in `ask` prompts.
   Interlock's loop — run in shadow, watch your real sessions, generate a policy
   tuned from your own audit log — is genuinely differentiated DX, and it works:
   we cut false-positives 81% (173→32 would-denies) from three days of real data.
   Nobody markets "your policy tunes itself from your sessions." That is the pitch.

2. **Opinionated ops rule-packs, not "14 generic patterns."**
   The differentiated content is the *rules*, and those are credible only from
   someone who has carried a pager. Ship curated, battle-tested packs:
   AWS prod-safety, protected-branch git, terraform/kubectl/helm approval,
   Cloudflare DNS guards. A generic mechanism is a commodity; the SRE rule-packs
   that map to how production teams actually work are not.

3. **"The gate, not the jail."**
   Deliberately *not* doing kernel sandboxing is a positioning strength: smaller,
   auditable, credential-free, one Go binary, decides-and-nothing-else. Compose
   with existing sandboxes (Landlock, containers) rather than competing with them.
   Purity and trust as the value, for people who don't want another always-root
   daemon inspecting their transcripts.

## Path to parity (product backlog, beyond the phase-0 technical roadmap)

- [ ] Daemon + socket runtime (perf; the phase-0 roadmap already heads here).
- [ ] `interlock tune` — generate a candidate policy diff from the audit log
      automatically (turn the manual 173→32 exercise into a command). This is
      the headline feature; build it first.
- [ ] Rule-pack system: shippable, versioned policy packs (aws-prod, git-protect,
      k8s, terraform, cloudflare) with tests. Seed from the author's CLAUDE.md.
- [ ] Multi-agent adapters (Cursor, Codex CLI, aider) — design §11.
- [ ] Distribution: one-command install, a landing page, a public repo, a name
      that isn't taken.
- [ ] Decide the sandbox stance explicitly: compose-don't-compete, and say so.

## What this doc does NOT change

Interlock stays what it is: a decision gate for AI coding agents — the agent does
everything; Interlock only says yes or no. The wedge is positioning, DX, and
content within the same category, not a pivot of the product.
