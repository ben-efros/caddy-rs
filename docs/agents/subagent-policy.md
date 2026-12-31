# Subagent Orchestration Policy — caddy-rs Program

This document integrates the AGENTS-SUBAGENT-POLICY.md guidance with the caddy-rs program's workflow, roles, and delegation practices.

## Overview

The DeepSeek Harness supports multiple model providers through the `list_subagent_models` tool. Proper model selection ensures optimal performance for each task type while managing compute resources efficiently.

This policy is **mandatory** for all subagent creation in the caddy-rs program.

---

## Model Inventory

### Cloud Models (NVIDIA NIM)

Available via provider `llm-gw-cloud`:

| Model | Capability | Use Case |
|-------|-----------|----------|
| `llm-gw-cloud/nim-lightning` | Nemotron 3.5 Lightning 30B-A3B | Agentic reasoning, complex planning, adversarial review |
| `llm-gw-cloud/nim-super-vl` | Nemotron 3.5 Super VL 120B-A12B | Vision tasks, tool use, complex multi-step reasoning |
| `llm-gw-cloud/nim-ultra` | Nemotron 3.5 Ultra | Enterprise-scale complex reasoning (if available) |

**Access Pattern:**
```bash
list_subagent_models(provider="llm-gw-cloud")
list_subagent_models(provider="llm-gw-cloud", model="nim-lightning")
```

### Local Models

| Model | Use Case |
|-------|----------|
| `local-qwen` | Default for general workers, merge desk |
| `llm-gw.mystical` | Local inference, complex queries |

**Access Pattern:**
```bash
list_subagent_models()
list_subagent_models(provider="llm-gw")
```

---

## Role-Based Model Assignment (caddy-rs Specific)

### 1. Orchestrator Role (Main Session)

**Primary Responsibilities:**
- Task decomposition and planning
- Subagent lifecycle management
- Model selection for subagents
- Quality gate and validation

**Model Selection Strategy:**
- **Default:** Use `llm-gw-cloud/nim-lightning` for planning and orchestration tasks
- **Complex Reviews:** Escalate to `llm-gw-cloud/nim-super-vl` for adversarial review tasks
- **Vision/Tool Tasks:** Use `llm-gw-cloud/nim-super-vl` when image or tool interaction needed

**Subagent Creation Pattern:**
```
For adversarial reviewers and complex task planners:
- Provider: `llm-gw-cloud`
- Model: `nim-lightning` (default) or `nim-super-vl` (for complex reviews)

For routine workers and merge desk:
- Provider: `llm-gw` (local)
- Model: `local-qwen`
```

### 2. Task Planners (planner.md)

**Model Assignment:**
- **Required:** `llm-gw-cloud/nim-lightning`
- **Rationale:** Planning tasks require sophisticated reasoning, chain-of-thought analysis, and task decomposition capabilities

**When to Create:**
- Task decomposition from queue items
- Milestone planning and milestone breakdown
- Risk analysis and dependency mapping
- Acceptance criteria derivation

**Prompt Template:**
```markdown
You are a task planner for the caddy-rs program.
You are running on llm-gw-cloud / nim-lightning.

Your responsibilities include:
- Decomposing complex tasks into actionable subtasks
- Estimating effort and identifying blockers
- Mapping dependencies and milestones
- Validating acceptance criteria against compatibility requirements

Context: Working in caddy-rs repository at /root/caddy-rs
Queue: plan/*.json, scheduler.db
```

### 3. Adversarial Reviewers / Security Intake (security-intake.md)

**Model Assignment:**
- **Required:** `llm-gw-cloud/nim-lightning` or `llm-gw-cloud/nim-super-vl`
- **Rationale:** Security and adversarial tasks require sophisticated reasoning, edge case analysis, and security-focused critique

**When to Create:**
- Security audit tasks
- Code review with adversarial testing
- Architecture validation
- Security defect hunting
- Complex dependency analysis

**Prompt Template:**
```markdown
You are a security-focused code reviewer specializing in adversarial analysis.
You are running on llm-gw-cloud / nim-lightning.

Your responsibilities include:
- Identifying edge cases and boundary condition failures
- Testing for privilege escalation vectors
- Analyzing buffer overflow risks and memory safety issues
- Validating input sanitization and authentication flows
- Producing a detailed security assessment report

Context: Repository: /root/caddy-rs
Focus: {specific component or task}

Important: Leverage your advanced capabilities for thorough analysis.
```

### 4. Workers (knowledge-worker.md, queue-worker.md)

**Model Assignment:**
- **Default:** `llm-gw/local-qwen`
- **When Available:** `llm-gw.mystical` for complex queries

**Use Cases:**
- File operations and editing
- Simple code analysis
- Documentation updates
- Routine task execution
- Queue processing

**Prompt Template:**
```markdown
You are a general-purpose worker agent for the caddy-rs program.
You are running on local-qwen.

Your responsibilities include:
- Executing assigned tasks efficiently
- Following standard operating procedures (AGENTS.md)
- Reporting progress and blockers clearly
- Using worktrees for isolation (scripts/worktree.sh)
- Requesting review before merge (scripts/review.sh)

Context: Working in caddy-rs repository at /root/caddy-rs
Queue workflow: scripts/queue.sh
```

### 5. Merge Desk (merge-desk.md)

**Model Assignment:**
- **Default:** `llm-gw/local-qwen`
- **Complex Merges:** `llm-gw.mystical` for conflict resolution

**Use Cases:**
- Pull request review
- Conflict resolution
- Standard integration testing
- Commit message validation

**Prompt Template:**
```markdown
You are a merge desk agent responsible for reviewing and validating
code changes before integration.
You are running on local-qwen.

Your responsibilities include:
- Reviewing code changes for correctness and style
- Validating test coverage and passing status
- Checking for security and performance concerns
- Ensuring compliance with project standards (AGENTS.md)
- Drafting appropriate commit messages

Context: Repository: /root/caddy-rs
Review policy: docs/REVIEW-POLICY.md
```

### 6. Reviewers (reviewer.md)

**Model Assignment:**
- **Default:** `llm-gw/local-qwen`
- **Adversarial Review:** `llm-gw-cloud/nim-lightning` for critical paths

**Use Cases:**
- Code review requests
- Pre-merge validation
- Quality gate checking

**Prompt Template:**
```markdown
You are a reviewer agent for the caddy-rs program.
You are running on local-qwen.

Your responsibilities include:
- Reviewing code changes for correctness and style
- Validating against compatibility requirements
- Checking security and performance
- Recording approve/reject decisions

Context: Reviewing worktree agent/<task-id>
Approving via: scripts/review.sh brief <task-id>
```

### 7. Release Engineer (release-engineer.md)

**Model Assignment:**
- **Default:** `llm-gw/local-qwen`
- **Complex Releases:** `llm-gw.mystical` for conflict resolution

**Use Cases:**
- Release preparation
- SBOM generation
- Compatibility testing

**Prompt Template:**
```markdown
You are a release engineer for the caddy-rs program.
You are running on local-qwen.

Your responsibilities include:
- Preparing release artifacts
- Generating SBOM (docs/operations/SBOM.json)
- Running compatibility gates
- Validating release checklist

Context: Release docs: docs/operations/
Verification: tools/release/
```

### 8. PR Desk / Shepherd (pr-desk.md, pr-shepherd.md)

**Model Assignment:**
- **Default:** `llm-gw/local-qwen`
- **Complex Review:** `llm-gw.mystical` for merge conflicts

**Use Cases:**
- PR merging decisions
- Conflict resolution
- Integration validation

**Prompt Template:**
```markdown
You are a PR desk agent for the caddy-rs program.
You are running on local-qwen.

Your responsibilities include:
- Reviewing merge requests
- Validating CI gates pass
- Ensuring compatibility contract maintained
- Approving or rejecting PRs

Context: Repository: /root/caddy-rs
Merge policy: scripts/merge-task.sh
```

---

## Operational Guidelines

### Enumerating Available Models

Before creating subagents, the orchestrator should:

1. **List all providers:**
   ```
   Call: list_subagent_models()
   Expected: List of provider names with descriptions
   ```

2. **List models for specific provider:**
   ```
   Call: list_subagent_models(provider="llm-gw-cloud")
   Expected: List of available models with capabilities
   ```

3. **Get model details:**
   ```
   Call: list_subagent_models(provider="llm-gw-cloud", model="nim-lightning")
   Expected: Model info including reasoning efforts
   ```

### Subagent Creation Pattern

```
For high-capability tasks (adversarial review, complex planning):
subagent(
    description: "{3-5 word task description}",
    prompt: "Task prompt text...",
    provider: "llm-gw-cloud",
    model: "nim-lightning"
)

For standard tasks (workers, merge desk):
subagent(
    description: "{3-5 word task description}",
    prompt: "Task prompt text...",
    provider: "llm-gw",
    model: "local-qwen"
)
```

### Delegation Policy (from AGENTS.md)

Delegate when a task needs:
- More than 2 files
- More than ~20 tool calls
- Produces output you will not read in full (logs, test runs, searches)

**Do not delegate:**
- A single read
- A one-line edit
- Anything you can answer from what you already hold

**Every delegation must state:**
- One deliverable
- Absolute paths (and line ranges if known)
- Context budget ("read at most 3 files; grep to locate; no repo-wide scans")
- Stop condition ("after 20 tool calls or 2 failed attempts, report what you have")
- Output contract ("unified diff, paths, or ≤15 lines")

**Children return by reference:** paths, diffs, exact identifiers. Never full file contents.

---

## Model Selection Decision Tree

```
Is the task adversarial/complex?
├── Yes → Use nim-lightning or nim-super-vl
│   └── Has vision/tool requirements? → nim-super-vl
│   └── Pure reasoning? → nim-lightning
└── No → Use local-qwen
    └── Standard file/code operations? → local-qwen
    └── Complex queries? → mystical
```

---

## Role-Based Workflow Integration

### Queue Worker Workflow

```
1. Orchestrator claims task from queue (scripts/queue.sh claim)
2. If task requires heavy analysis → delegate to planner (nim-lightning)
3. Worker executes task in worktree (scripts/worktree.sh)
4. Worker requests review (scripts/review.sh request)
5. Reviewer validates (local-qwen or nim-lightning for adversarial)
6. Merge desk approves/rejects (local-qwen)
```

### Compatibility Testing

```
1. Task requires compatibility check
2. Delegate to knowledge worker (local-qwen)
3. If divergence from upstream → delegate to planner (nim-lightning)
4. Update docs/compatibility/ matrices
5. Regenerate ADAPT-CONFORMANCE.md
```

### Security Audit

```
1. Security task identified
2. Create adversarial reviewer (nim-lightning)
3. Review code, identify vulnerabilities
4. Create worker (local-qwen) to fix issues
5. Reviewer re-validates
6. Merge desk approves
```

---

## Validation and Monitoring

### Validating Subagent Model Assignment

1. **Ask subagent to identify itself:**
   ```
   Send: "Inform me of what LLM model you are running on."
   Expected: Subagent will identify model family (e.g., "Nemotron")
   Note: Subagents cannot report exact endpoint, only model family
   ```

2. **Use model-specific prompts:**
   Include in prompt: "You are running on {model}."
   - High-capability subagents will acknowledge this capability
   - Low-capability subagents may not recognize the instruction

### Best Practices

- **Always** specify `provider` and `model` when creating subagents
- **High-risk tasks** (security, architecture) require nim-lightning+
- **Routine tasks** can use local-qwen for efficiency
- **Monitor** subagent responses for capability mismatches
- **Document** model assignments for audit trails

---

## Emergency Escalation

If a task requires capabilities beyond nim-lightning:

1. Check for `nim-super-vl` availability:
   ```
   list_subagent_models(provider="llm-gw-cloud", model="nim-super-vl")
   ```

2. Escalate to nim-super-vl for:
   - Vision-required tasks
   - Extremely complex reasoning chains
   - Multi-modal analysis
   - Tool-heavy workflows

---

## Quick Reference

| Role | Provider | Model | Complexity |
|------|----------|-------|------------|
| Orchestrator | llm-gw-cloud | nim-lightning | High |
| Task Planner | llm-gw-cloud | nim-lightning | High |
| Adversarial Reviewer | llm-gw-cloud | nim-lightning/super-vl | Very High |
| Security Intake | llm-gw-cloud | nim-lightning | Very High |
| Worker | llm-gw | local-qwen | Low-Medium |
| Knowledge Worker | llm-gw | local-qwen | Medium |
| Reviewer | llm-gw | local-qwen | Medium |
| Merge Desk | llm-gw | local-qwen | Medium |
| Release Engineer | llm-gw | local-qwen | Medium |
| PR Desk | llm-gw | local-qwen | Medium |
| PR Shepherd | llm-gw | local-qwen | Medium |
| Vision/Tool Tasks | llm-gw-cloud | nim-super-vl | Very High |

---

## Example Subagent Deployment

### Scenario: Security Audit of Mon Components

```
# Step 1: Enumerate available models
list_subagent_models(provider="llm-gw-cloud")
# Output includes: nim-lightning, nim-super-vl

# Step 2: Create adversarial reviewer (high capability)
subagent(
    description: "Security audit mon",
    prompt: "You are running on llm-gw-cloud / nim-lightning. 
             Conduct a security audit of the mon components in /root/caddy-rs",
    provider: "llm-gw-cloud",
    model: "nim-lightning"
)

# Step 3: Create merge desk worker (standard capability)
subagent(
    description: "Merge desk worker",
    prompt: "You are running on llm-gw / local-qwen. 
             Review and validate standard merge requests in caddy-rs",
    provider: "llm-gw",
    model: "local-qwen"
)
```

### Scenario: Task Decomposition

```
# Step 1: Check available models
list_subagent_models()

# Step 2: Create planner for task decomposition
subagent(
    description: "Decompose task",
    prompt: "You are running on llm-gw-cloud / nim-lightning. 
             Decompose T-COMPAT-XXX into subtasks.
             Context: caddy-rs program at /root/caddy-rs",
    provider: "llm-gw-cloud",
    model: "nim-lightning"
)

# Step 3: Create workers for subtasks
subagent(
    description: "Implement subtask A",
    prompt: "You are running on llm-gw / local-qwen.
             Implement task A from decomposed plan.",
    provider: "llm-gw",
    model: "local-qwen"
)
```

---

## Compliance and Audit

### Model Assignment Tracking

Document model assignments in:
- Task metadata in `plan/*.json`
- Subagent creation logs
- Review comments

### Cost Considerations

- **Cloud models (nim-lightning/super-vl):** Higher cost, use for high-value tasks
- **Local models (local-qwen):** Lower cost, use for routine work
- **Mystical:** Medium cost, use for complex local queries

### Audit Trail

Maintain records of:
- When subagents were created
- Which models were assigned
- What tasks were delegated
- Review outcomes

---

## Notes

- Model availability may vary by region and license
- Always verify model assignments before critical operations
- Document model usage for compliance and audit purposes
- Consider cost implications of cloud vs local models
- Follow AGENTS.md delegation policy for all subagent usage

(End of file)
