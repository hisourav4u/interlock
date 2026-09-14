# Interlock

**A decision gate for AI coding agents. The agent does everything; Interlock only says yes or no.**

| | |
|---|---|
| Status | Design draft (v0.1) |
| Stores | Nothing (no credentials) |
| Executes | Nothing |
| Enforcement | Claude Code PreToolUse hook |
| Policy | OPA (Rego) or Cedar |

![Interlock architecture](docs/architecture.png)

---

## 00 · Summary

Interlock is a gatekeeper, nothing more. The agent (Claude Code) keeps doing all the work with its own credentials. But before any operation runs, the runtime asks Interlock one question, allow or deny, and abides by the answer. Interlock holds no credentials and executes nothing. It only decides.

The reason this is a real control and not another polite request is *where* the question gets asked: the check is a **PreToolUse hook run by the harness**, before the tool call executes. The model does not choose to call it and cannot skip it, because the model is not the one calling it.

## 01 · The problem

System prompts and files like `CLAUDE.md` steer a model probabilistically. They lower the odds of a bad action; they do not remove it. Retries, context loss, prompt injection, and plain model error all produce the occasional confident, wrong, destructive command: a force-push to `main`, an `rm -rf`, a `terraform apply` against prod. A rule the actor can choose to ignore is advisory by definition. The fix is not a better-worded rule; it is a decision made somewhere the actor does not get a vote.

> **Core principle — decide, don't do.**
> Interlock never holds a secret or runs a command. It answers one question per operation: allow or deny. What makes the answer binding is that the harness enforces it: every tool call is routed through a PreToolUse hook that the runtime, not the model, invokes. The agent cannot route around a gate it never had the option to skip. That is the line between a suggestion and a control.

## 02 · Architecture

Three zones:

- **Claude Code (agent).** Proposes each tool call and, when allowed, runs it with its own credentials.
- **Interlock gate (no credentials, no execution).** The PreToolUse hook (enforcement point) hands each proposed operation to the Gatekeeper (decision point), which evaluates policy and returns allow / deny / ask, records the decision, and pages a human on `ask`.
- **Targets.** Git, cloud, filesystem. The agent acts on these directly; each should also carry its own out-of-band control (branch protection, SCPs, admission control).

Denied → blocked and returned to the agent. Allowed → the agent's own call proceeds.

## 03 · Threat model

**Defends against**

- An agent going off-instruction: hallucinated or mistaken destructive commands.
- Prompt injection that drives the agent's tools toward harm; the injected action still hits the gate.
- Scope creep: an agent quietly doing more than the task needed.
- Silent action: every proposed operation and its decision are logged.

**Does not defend against**

- **A human (or agent) who edits the gate.** If `settings.json` or the policy can be rewritten, the gate is off. So the gate config and policy must live where the agent cannot write them, and editing them must itself be a denied operation. This is the load-bearing assumption.
- **A permissive or evadable policy.** The gate sees the operation the harness hands it (for Bash, the command string) and must read intent. Chained/obfuscated commands (`eval`, `base64 | sh`, write-then-run) can slip a naive matcher, so the policy denies those evasion primitives or runs allowlist-first.
- **Anything outside the harness.** Interlock covers operations that flow through the agent's tools. Scope is one agent runtime, by design.

## 04 · Components

| Component | Role | Responsibility |
|---|---|---|
| **PreToolUse hook** | Enforcement point (PEP) | Provided by Claude Code, run by the harness before every tool call. Serialises the operation, asks the Gatekeeper, returns allow/deny to the runtime. The agent cannot skip it. |
| **Gatekeeper** | Decision point (PDP) | A small local service. Operation in, `allow`/`deny`/`ask` out. No credentials, no execution. Pure function of operation + policy. |
| **Policy** | The rules | OPA (Rego) or Cedar. Versioned, tested, default-deny. Your `CLAUDE.md`, made executable. |
| **Audit log** | Record | Append-only, hash-chained log of every operation and decision. |
| **Approval channel** | Human, on `ask` | Grey-area decisions pause and page a human (push, Slack, CLI). |
| **Out-of-band backstop** | Outside the host | Server-side controls for must-never operations: branch protection, SCPs, admission control. |

## 05 · Request lifecycle

1. **Propose** — the agent is about to run a tool call.
2. **Intercept** — the harness runs the PreToolUse hook first. Not optional, not the model's choice.
3. **Decide** — the hook hands the operation to the Gatekeeper: `allow`, `deny`, or `ask`. Default is `deny`.
4. **Approve** — on `ask`, pause and page a human, block on their answer.
5. **Enforce** — `deny`: the call is blocked and the reason returned to the agent. `allow`: the agent's own call proceeds with its own credentials.
6. **Record** — operation, decision, and any approver appended to the audit log.

> **Fail closed.** Gatekeeper unreachable, policy error, or an unrecognised operation: deny.

## 06 · Why it actually enforces

A gate the actor calls voluntarily is advisory. This one is not, for one reason: **the harness runs the hook, the model does not.** Claude Code invokes the PreToolUse hook before it executes any tool call. The model cannot decline the check, reorder it, or argue with it, because the model is never the one running it. Same shape as a Kubernetes validating admission controller: the API server asks the webhook before admitting a change; the client gets no say.

Two things the design leans on:

1. **Protect the gate.** The guarantee collapses if the agent can turn the gate off. The hook wiring and policy live where the agent cannot write them, and modifying them is itself a denied operation. Treat the gate config like the lock, not a file in the repo.
2. **Read intent, not just strings.** For shell, the gate gets a command string and must understand it. Deny the evasion primitives (`eval`, piping downloads into a shell, opaque write-then-run) and lean allowlist-first for the dangerous verbs, rather than blacklisting every spelling of `rm -rf`. Where a mistake would be unrecoverable, back the local gate with the out-of-band control.

## 07 · Policy model

Default-deny. Three outcomes: `allow`, `deny`, `ask`.

**policy.rego — Open Policy Agent**

```rego
package interlock

default decision = "deny"

protected := {"main", "master", "develop", "prod", "production", "staging"}

# read-only git is free
decision = "allow" {
  input.tool == "git"
  input.args[0] == "status"
}

# never write to a protected branch — hard deny
decision = "deny" {
  input.tool == "git"
  input.args[0] == "push"
  protected[input.context.branch]
}

# AWS mutations pause for a human
decision = "ask" {
  input.tool == "aws"
  regex.match(`^(create|update|delete|put|modify|terminate)-`, input.args[1])
}

# turning the gate off is itself denied
decision = "deny" {
  input.tool == "edit"
  endswith(input.args[0], "settings.json")
}
```

**policy.cedar — Cedar (alternative)**

```cedar
forbid(principal, action == Action::"git:push", resource)
when { resource.branch in ["main", "master", "prod"] };

permit(principal, action == Action::"aws:mutate", resource)
when { context.approved == true };
```

## 08 · Two planes of enforcement

- **Local plane** (hook + Gatekeeper): expressive, fast, sees every tool call, but it is software on the same host as the agent and only as strong as the protection around its own config.
- **Out-of-band plane**: controls enforced where the agent has no authority and so survive a bypassed gate. Branch protection (git), SCPs / permission boundaries (AWS), admission controllers (Kubernetes). Use both.

## 09 · Build roadmap

| Phase | What | Note |
|---|---|---|
| **0** | Observe: a PreToolUse hook logs every tool call and what policy *would* decide, no blocking. | Proves the rule set on real sessions, zero risk. ~1 day. |
| **1** | Enforce: flip the hook to deny; Gatekeeper returns allow/deny/ask. | The gate goes live. |
| **2** | Protect + record: move hook wiring and policy out of the agent's writable scope, deny edits to them, add the hash-chained audit log. | Integrity. |
| **3** | Approval: wire the `ask` channel. | Human loop. |
| **4** | Backstop: turn on the server-side controls for must-never operations. | Survives a bypassed gate. |

## 10 · Prior art

The shape is old; only the client is new. Kubernetes **validating admission controllers** (allow/deny before the fact, client gets no say), **OPA** and OPA Gatekeeper, AWS **Cedar**, the XACML **PDP/PEP** split, and **Sigstore** transparency logs for tamper-evident records. Interlock is that pattern pointed at an AI agent's tool calls, kept deliberately powerless: it decides, and nothing else.

---

*Interlock · design spec v0.1 · Sourav Kundu*
