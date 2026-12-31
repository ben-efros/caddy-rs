# Documentation map — caddy-rs program repository

This page holds the full documentation index that used to live in AGENTS.md's "Documentation map — start here".
It is **optional reading**: AGENTS.md itself links only the entry points. Smaller agents can read AGENTS.md
first and open this page only when they need to locate a specific document.

| Need | Document |
|---|---|
| How agents work here (queue, worktrees, review, done) | [`docs/AGENT-WORKFLOW.md`](../AGENT-WORKFLOW.md) |
| Agent role prompts (who pushes, reviews, merges) | [`agents-prompts/`](../../agents-prompts/) |
| Subagent orchestration and model selection policy | [`docs/agents/subagent-policy.md`](subagent-policy.md) |
| Architecture, crate graph, request path, lifecycle | [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md) |
| Planning hierarchy L0–L4, gates G0–G6, RACI | [`docs/PLANNING-HIERARCHY.md`](../PLANNING-HIERARCHY.md) |
| Compatibility contract overview (read first) | [`docs/compatibility/README.md`](../compatibility/README.md) |
| JSON config matrix | [`docs/compatibility/CONFIGURATION.md`](../compatibility/CONFIGURATION.md) |
| Caddyfile directive matrix | [`docs/compatibility/CADDYFILE.md`](../compatibility/CADDYFILE.md) |
| Module parity (generated) | [`docs/compatibility/MODULE-PARITY.md`](../compatibility/MODULE-PARITY.md) |
| Adapt conformance (generated) | [`docs/compatibility/ADAPT-CONFORMANCE.md`](../compatibility/ADAPT-CONFORMANCE.md) |
| Every intentional difference (`DIV-NNNN`) | [`docs/compatibility/BEHAVIOR-DIVERGENCES.md`](../compatibility/BEHAVIOR-DIVERGENCES.md) |
| Acceptance scenarios | [`docs/compatibility/ACCEPTANCE.md`](../compatibility/ACCEPTANCE.md) |
| Testing / probes | [`docs/compatibility/TESTING.md`](../compatibility/TESTING.md) |
| Architecture decisions (0001–0051; 0021 and 0049 unused) | [`docs/adr/`](../adr/) |
| Upstream sync + review pipeline | [`docs/UPSTREAM-SYNC.md`](../UPSTREAM-SYNC.md), [`docs/UPSTREAM-REVIEW.md`](../UPSTREAM-REVIEW.md), journal index [`docs/upstream/journal/README.md`](../upstream/journal/README.md) |
| Review policy and CI gate | [`docs/REVIEW-POLICY.md`](../REVIEW-POLICY.md) |
| Operations docs index (start here for releases) | [`docs/operations/README.md`](../operations/README.md) |
| Release gates G0–G6, evidence, maintenance backlog | [`docs/operations/RELEASE-READINESS.md`](../operations/RELEASE-READINESS.md) |
| Release, cutover, drop-in, security, SBOM | [`docs/operations/`](../operations/) |
| Routine maintenance (plan/queue drift, repo hygiene, disk) | [`docs/operations/MAINTENANCE.md`](../operations/MAINTENANCE.md), `scripts/maintenance.sh` |
| Proxy manager operator docs | [`docs/proxy-manager/`](../proxy-manager/) |
| Research provenance (pre-plan findings) | [`docs/research/README.md`](../research/README.md) |
| Plugin ABI / protocol / authoring | [`docs/PLUGIN-ABI.md`](../PLUGIN-ABI.md), [`docs/PLUGIN-PROTOCOL.md`](../PLUGIN-PROTOCOL.md), [`docs/PLUGIN-DEVELOPMENT.md`](../PLUGIN-DEVELOPMENT.md) |
| Implementation crate guide | [`caddy-rs/README.md`](../../caddy-rs/README.md), [`caddy-rs/CONTRIBUTING.md`](../../caddy-rs/CONTRIBUTING.md) |

## Related

| Topic | Location |
|---|---|
| Program topology | AGENTS.md → "Topology" |
| Command hygiene | AGENTS.md → "Command hygiene (mandatory)" |
| Source of truth / generated artifacts | AGENTS.md → "Source of truth" |
| Isolation and review | AGENTS.md → "Isolation and review (mandatory)" |
| Queue workflow | AGENTS.md → "Queue workflow" |
| Compatibility rule | AGENTS.md → "Compatibility rule (mandatory)" |
| Verification before done | AGENTS.md → "Verification before done" |
| Scratch and submodules | AGENTS.md → "Scratch and submodules" |
| Optional operational backstories | [`docs/agents/operational-notes.md`](operational-notes.md) |
