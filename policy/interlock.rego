# Interlock starter policy · v1
#
# Default-deny, three outcomes: allow / deny / ask.
# Precedence: any deny wins, then any ask, then any allow, else default deny.
#
# Deny rules read the FULL command string (so a dangerous part anywhere taints
# the call). Allow rules read `core` — the command with leading `cd`/`VAR=`/
# `export` prefixes stripped — so ordinary work like `cd repo && git status`
# is recognised instead of falling through to default-deny.

package interlock

import rego.v1

# ---------------------------------------------------------------- helpers

protected_branch := `(^|[^A-Za-z0-9_-])(main|master|develop|dev|staging|prod|production)([^A-Za-z0-9_-]|$)`

# the raw command (deny rules use this)
cmd := c if {
	input.kind == "shell"
	c := input.command
}

# strip a leading run of  cd X &&  |  export ... &&  |  VAR=val  prefixes,
# leaving the real command (allow rules use this)
prefix_re := `^\s*((cd\s+[^\s&|;]+|export\s+[^&|;]+|[A-Za-z_][A-Za-z0-9_]*=(\$\([^)]*\)|"[^"]*"|'[^']*'|[^\s&|;]*))(\s*(&&|;)\s*|\s+|\s*$))+`

core := c if {
	input.kind == "shell"
	c := trim_space(regex.replace(input.command, prefix_re, ""))
}

is_mcp := startswith(input.tool, "mcp__")

mcp_write if {
	is_mcp
	regex.match(`(?i)(create|update|delete|add|edit|put|post|comment|transition|send|set|remove|archive|move|rename)`, input.tool)
}

mcp_read if {
	is_mcp
	not mcp_write
	regex.match(`(?i)(get|read|search|list|fetch|view|lookup|describe|status)`, input.tool)
}

# ---------------------------------------------------------------- denies

denies contains ["protect-branch-push", "pushes touching protected branches are denied by policy"] if {
	regex.match(`(?i)\bgit\s+push\b`, cmd)
	regex.match(protected_branch, cmd)
}

denies contains ["no-force-push", "force pushes are denied by policy"] if {
	regex.match(`(?i)\bgit\s+push\b`, cmd)
	regex.match(`(\s--force(-with-lease)?\b|\s-f\b)`, cmd)
}

denies contains ["protect-the-gate", "operations that modify Interlock's own config or the agent's hook wiring are denied"] if {
	regex.match(`(\.interlock/|\.claude/settings(\.local)?\.json|\.claude/hooks)`, cmd)
	regex.match(`(^|[|;&]\s*)(rm|mv|cp|tee|sed\s+-i|chmod|chown|truncate)\b|>{1,2}`, cmd)
}

denies contains ["protect-the-gate", "edits to Interlock's own config or the agent's hook wiring are denied"] if {
	input.kind in {"file_write", "file_edit"}
	regex.match(`(\.interlock/|\.claude/settings(\.local)?\.json|\.claude/hooks)`, input.path)
}

denies contains ["no-evasion-eval", "eval of dynamic strings is an evasion primitive; write the command plainly"] if {
	regex.match(`(^|[|;&]\s*)eval\b`, cmd)
}

denies contains ["no-evasion-pipe-to-shell", "piping downloads into a shell is denied"] if {
	regex.match(`(curl|wget)[^|;&]*\|\s*(ba|z|da)?sh\b`, cmd)
}

# A4: tightened — only fire when a base64 decode feeds straight into a shell,
# not on innocent strings that merely contain "base64" or "-vitals".
denies contains ["no-evasion-decode", "decoding an opaque payload straight into a shell is denied"] if {
	regex.match(`(?i)base64\s+(-d|--decode)[^\n|;&]*\|\s*\w*sh\b`, cmd)
}

denies contains ["rm-root", "recursive delete against / or the home directory is denied"] if {
	regex.match(`\brm\s+(-[A-Za-z]*r[A-Za-z]*\s+)+("?/"?|/\s|~/?(\s|$)|\$HOME)`, cmd)
}

# ---------------------------------------------------------------- asks

asks contains ["git-push", "pushing requires an explicit human instruction"] if {
	regex.match(`(?i)\bgit\s+push\b`, cmd)
	not regex.match(protected_branch, cmd)
	not regex.match(`(\s--force(-with-lease)?\b|\s-f\b)`, cmd)
}

asks contains ["rm-single-file", "deleting files pauses for a human"] if {
	regex.match(`(^|[|;&]\s*|\bdo\s+)rm\s+`, cmd)
}

asks contains ["rm-recursive", "recursive force delete pauses for a human"] if {
	regex.match(`\brm\s+-[A-Za-z]*[rR][A-Za-z]*f|\brm\s+-[A-Za-z]*f[A-Za-z]*[rR]`, cmd)
}

asks contains ["terraform-mutate", "terraform/terragrunt/tofu apply and destroy pause for a human"] if {
	regex.match(`\b(terraform|terragrunt|tofu)\s+(run-all\s+)?(apply|destroy)\b`, cmd)
}

asks contains ["kubectl-mutate", "cluster mutations pause for a human"] if {
	regex.match(`\bkubectl\s+(delete|apply|drain|cordon|scale|patch|edit)\b`, cmd)
}

asks contains ["helm-mutate", "helm release changes pause for a human"] if {
	regex.match(`\bhelm\s+(install|upgrade|uninstall|rollback)\b`, cmd)
}

asks contains ["gh-write", "GitHub write ops (pr merge/create, repo/secret changes) pause for a human"] if {
	regex.match(`\bgh\s+(pr\s+(create|merge|close|edit|review|ready)|repo\s+(create|delete|rename|edit|archive)|secret\s+(set|delete)|release\s+(create|delete|edit)|workflow\s+(run|disable|enable)|api\s+[^|;&]*-X\s+(POST|PUT|DELETE|PATCH))`, cmd)
}

asks contains ["aws-mutate", "AWS mutations pause for a human"] if {
	regex.match(`\baws\s+\S+\s+(create|update|delete|put|modify|terminate|reboot|start|stop|attach|detach|associate|disassociate|tag)\S*`, cmd)
}

asks contains ["aws-mutate", "AWS run-instances pauses for a human"] if {
	regex.match(`\baws\s+\S+\s+run-instances\b`, cmd)
}

# A5: anything carrying a prod profile marker AND touching AWS pauses — belt and
# suspenders over the generic aws-mutate rule, matching CLAUDE.md prod-safety.
asks contains ["prod-guard", "operations against a prod profile pause for a human"] if {
	regex.match(`(?i)(AWS_PROFILE|--profile)\s*=?\s*['"]?[\w.-]*prod`, cmd)
	regex.match(`\baws\s+\S+\s+(create|update|delete|put|modify|terminate|reboot|start|stop|attach|detach|associate|disassociate|tag|run-instances)`, cmd)
}

# A3: adb state changes pause; read-y adb flows through (below).
asks contains ["adb-mutate", "adb state changes (disable/uninstall/install/reboot/settings) pause for a human"] if {
	regex.match(`\badb\b`, core)
	regex.match(`\b(pm\s+(disable|uninstall|clear|install|enable)|settings\s+put|\brm\b|reboot|shell\s+su\b)`, core)
}

# A2: write-type MCP calls pause.
asks contains ["mcp-write", "MCP write operations pause for a human"] if {
	mcp_write
}

# An MCP call that is neither clearly read nor write pauses rather than allows.
asks contains ["mcp-unclassified", "unclassified MCP operation pauses for a human"] if {
	is_mcp
	not mcp_write
	not mcp_read
}

# ---------------------------------------------------------------- allows

readonly_tools := {
	"Read", "Grep", "Glob", "LS", "NotebookRead",
	"WebFetch", "WebSearch", "TodoWrite", "TodoRead",
	"Task", "AskUserQuestion", "ExitPlanMode",
	"ToolSearch", "TaskStop", "TaskOutput", "Skill",
}

allows contains ["readonly-tool", "read-only agent tool"] if {
	input.tool in readonly_tools
}

# A2: read-type MCP calls allowed.
allows contains ["mcp-read", "MCP read operation"] if {
	mcp_read
}

allows contains ["readonly-shell", "read-only or benign shell command"] if {
	regex.match(`^\s*(git\s+(status|log|diff|show|branch|remote|fetch|add|commit|checkout|switch|stash|restore|clone|init|config|rev-parse|rev-list|describe|cat-file|show-ref|ls-files|ls-remote|blame)\b|gh\s+(api|pr\s+(view|list|diff|checks|status)|repo\s+(view|list|clone)|issue\s+(view|list)|run\s+(view|list|watch)|auth\s+status|browse|search)\b|ls\b|cat\b|head\b|tail\b|grep\b|rg\b|find\b|pwd\b|echo\b|printf\b|which\b|whoami\b|df\b|du\b|ps\b|uptime\b|date\b|wc\b|stat\b|file\b|env\b|printenv\b|sort\b|uniq\b|jq\b|sed\b|awk\b|cut\b|tr\b|unzip\b|xxd\b|mkdir\b|touch\b|sleep\b|go\s+(build|test|vet|run)\b|npm\s+(test|run\s+lint|ci|install)\b|python3?\b|node\b|make\b)`, core)
}

# A1: a command that was ONLY leading prefixes (pure cd / var assignment) is benign.
allows contains ["benign-prefix", "cd / variable assignment with no command"] if {
	input.kind == "shell"
	core == ""
}

# read-only IaC (terraform/terragrunt/tofu plan/version/output/validate) flows through.
allows contains ["iac-readonly", "read-only IaC command"] if {
	regex.match(`\b(terraform|terragrunt|tofu)\s+(--version|version|plan|output|show|validate|init|fmt|providers|graph|state\s+(list|show))\b`, core)
	not regex.match(`\b(terraform|terragrunt|tofu)\s+(run-all\s+)?(apply|destroy)\b`, core)
}

# shell control-flow (for/while/until/if/case): allowed at the allow layer, but
# dangerous bodies are still caught because deny rules scan the FULL command.
allows contains ["shell-control-flow", "shell loop/conditional; dangerous bodies still hit deny rules"] if {
	input.kind == "shell"
	regex.match(`^\s*(for|while|until|if|case)\b`, core)
}

# read-only AWS (describe/list/get/head + sts/configure) flows through.
allows contains ["aws-readonly", "read-only AWS command"] if {
	regex.match(`\baws\s+`, core)
	regex.match(`\baws\s+(sts\s+get-caller-identity|configure\s+list|\S+\s+(describe|list|get|head|search|lookup)\S*)`, core)
}

# A3: read-y adb (connect, devices, pair, shell reads) flows through.
allows contains ["adb-readonly", "read-only adb command"] if {
	regex.match(`\badb\b`, core)
	not regex.match(`\b(pm\s+(disable|uninstall|clear|install|enable)|settings\s+put|\brm\b|reboot|shell\s+su\b)`, core)
}

# PHASE0-NOTES: interlock's own read commands are allowed.
allows contains ["interlock-readonly", "interlock's own read commands"] if {
	regex.match(`\binterlock\s+(log|version|eval)\b`, core)
}

allows contains ["file-edit", "file edits outside the gate's own config are allowed"] if {
	input.kind in {"file_write", "file_edit"}
	not regex.match(`(\.interlock/|\.claude/settings(\.local)?\.json|\.claude/hooks)`, input.path)
}

# ---------------------------------------------------------------- verdict

result := {"action": "deny", "rule": d[0], "reason": d[1]} if {
	count(denies) > 0
	d := sort([x | some x in denies])[0]
} else := {"action": "ask", "rule": a[0], "reason": a[1]} if {
	count(asks) > 0
	a := sort([x | some x in asks])[0]
} else := {"action": "allow", "rule": al[0], "reason": al[1]} if {
	count(allows) > 0
	al := sort([x | some x in allows])[0]
} else := {"action": "deny", "rule": "default-deny", "reason": "no rule matched; Interlock defaults to deny"}
