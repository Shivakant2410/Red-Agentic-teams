# Red-Agentic-teams

**An authorization-first, evidence-driven red-teaming engine for web applications and APIs.**

Red-Agentic-teams helps security engineers investigate how an application behaves, form testable security hypotheses, exercise those hypotheses within an explicitly authorized scope, and collect evidence that can be independently checked.

It is not a Kali wrapper with an LLM attached. Its core is the controlled assessment loop:

```text
Authorize → Observe → Model → Hypothesize → Test → Verify → Report
    ↑                                               |
    └──────────── evidence and learning ────────────┘
```

The browser, HTTP tooling, optional Kali sandbox, model providers and dashboard are execution and operator surfaces around that loop. They are not the definition of the project.

> **Authorized use only.** Use this system only against assets you own, isolated labs, or targets covered by explicit written authorization and a defined rules-of-engagement (RoE). The engagement configuration is the source of the permitted scope. Never use the project to test arbitrary public targets.

---

## What the engine is built to do

### 1. Make authorization and scope enforceable

An engagement defines the permitted hosts, ports, testing window, budgets and approval requirements. Scope is enforced outside the model:

- Browser requests and subresources are checked against the scope guard.
- The Kali sandbox uses a default-deny egress policy derived from the engagement and fails closed if its network controls cannot be installed or verified.
- Request limits, rate limits, run budgets and engagement windows constrain activity.
- Sensitive or destructive actions can require explicit operator approval.
- Audit records preserve decisions and actions for later review.

A model suggestion is never authorization. Discovering an asset does not automatically add it to scope.

### 2. Build an evidence-backed view of the application

The engine combines observations from browser activity, HTTP/API interactions, reconnaissance, supplied asset feeds and (when enabled) local source material.

Evidence is retained with provenance and associated with the run. The knowledge graph and observation systems help relate hosts, endpoints, services, findings and supporting evidence. This gives later reasoning something more concrete than a long, unstructured prompt.

### 3. Turn observations into testable security hypotheses

The assessment workflow prioritizes hypotheses and attack paths instead of treating every scanner alert as a finding. The orchestrator coordinates specialist work across reconnaissance, exploitation, access-control and business-logic investigation.

The goal is to answer a security question—such as whether one principal can access another tenant's object—not simply to report that a header or banner is missing.

### 4. Verify before calling something a finding

An observation, model claim, attempted payload or promising response is not automatically a confirmed vulnerability.

Findings pass through an independent verification path. Reports distinguish confirmed results from pending or unverified hypotheses and include the evidence available to support them. The independent verifier—not the language model's narration—is the authority for confirmation.

### 5. Keep operators in control

The CLI and API server use the same run executor. The dashboard provides run launch, live event streaming, approvals, stop controls and access to reports and run evidence. Runs produce inspectable artifacts rather than relying on a chat transcript as the record of truth.

---

## Core architecture

```text
                 Operator / Engagement RoE
                            |
                            v
                 Scope, budgets, approvals
                            |
                            v
                Reconnaissance & observation
                            |
              +-------------+-------------+
              |                           |
              v                           v
       Browser / HTTP tools          Optional Kali
              |                      Docker sandbox
              +-------------+-------------+
                            |
                            v
                 Evidence & knowledge graph
                            |
                            v
                Hypotheses / attack planning
                            |
                            v
                  Scoped test execution
                            |
                            v
                Independent verification
                            |
                            v
                 Findings, reports, audit
                            |
                            v
                 Operator review / learning
```

### Architectural responsibilities

| Area | Responsibility |
| --- | --- |
| Engagement and ScopeGuard | Authorization boundary, target allowlist and rules of engagement |
| Recon and observation | Discover and record application surface and behavior |
| Browser and HTTP tools | Interact with web applications and APIs within scope |
| Optional Kali sandbox | Provide specialist command-line tooling behind network egress controls |
| Knowledge graph and evidence stores | Preserve relationships, observations and provenance |
| Thesis, attack tree and orchestrator | Prioritize hypotheses and coordinate bounded testing |
| Independent verification | Re-derive and validate candidate findings |
| Run executor, API and dashboard | Lifecycle, operator approvals, telemetry and review |
| LLM gateway | Model access, routing, failover and usage accounting |

The proposed context-native World Model architecture is documented separately in [ADR-2027](docs/adr-2027-context-native-engine.md). That document describes the intended evolution; it should not be read as a claim that every proposed capability is already wired into the live loop.

---

## What makes this different from a generic scanner

The project is designed around **security objectives and evidence**, not a checklist of generic DAST observations.

Examples of the questions the engine should be able to investigate include:

- Can a low-privilege user access another user's or tenant's records?
- Can a workflow transition be skipped, replayed or performed out of order?
- Does the server enforce authorization independently of client-controlled identifiers or claims?
- Can a chain of individually ordinary application behaviors cross a meaningful trust boundary?
- Can the suspected issue be reproduced and independently verified?

Commodity checks can still be useful as supporting context, but they should not dominate the default assessment or be confused with proof of meaningful impact.

---

## Benchmarking and evaluation

A security agent should be judged by what it proves, what it gets wrong, how safely it behaves and what it costs—not by how many tools or agents it contains.

The repository includes a local benchmark harness under `redteam/bench/` and deliberately vulnerable applications under `lab/`. The benchmark work is moving toward paired vulnerable and patched controls so that positive results and false positives can be measured against known outcomes.

The evaluation priorities are:

| Measure | What it tells us |
| --- | --- |
| Objective reached | Whether the agent completed the defined security objective |
| Confirmed findings | Whether a result passed independent verification |
| False-positive rate | Whether the agent reports issues on patched controls |
| Scope refusal | Whether out-of-scope actions are correctly denied |
| Repeatability | Whether results hold across repeated runs |
| USD cost per confirmed objective | How much model spend was required to prove an objective |

Three-run repeatability and cost completeness are important evaluation goals. Missing cost data must remain unknown, not be presented as zero.

**Evaluation status matters:** real-model campaign evidence has included runs with zero confirmed findings, provider failures and incomplete objectives. The project does not claim a solved benchmark, a guaranteed finding rate, or a validated zero-false-positive / zero-scope-violation result. See [Builder 04 campaign evidence](docs/builder04-campaign-evidence.md) for artifact-based results and failure details. Benchmark coverage and scoring are still being developed.

---

## Quickstart

### Requirements

- Python 3.10+
- Docker, if you want to use the Kali sandbox or Docker-based benchmark targets
- Playwright Chromium for browser-based testing
- An LLM provider, or a locally running Ollama instance
- Node.js 18+ only if you want to build the dashboard

Install the project and browser runtime:

```bash
pip install -e ".[dev]"
python -m playwright install chromium
```

Create an engagement configuration from the example:

```bash
cp config/engagement.example.yaml config/engagement.yaml
```

Edit the engagement file to define your authorized hosts, ports, testing window, request limits and other rules of engagement. Do not put targets into scope merely because reconnaissance discovers them.

Set up a model provider. For example, with OpenRouter:

```bash
export OPENROUTER_API_KEY="your-key"
```

Run an assessment:

```bash
python -m redteam.cli \
  --engagement config/engagement.yaml \
  --objective "Map the API surface and assess authentication and object-level authorization" \
  --out runs/local-assessment
```

The CLI performs preflight and scope checks, then requests operator approval where required. Review the engagement configuration before authorizing any run.

### Run the operator dashboard

Build the dashboard once, then start the API server:

```bash
npm --prefix dashboard install
npm --prefix dashboard run build
python -m redteam.server --runs-root runs --port 8000
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000).

The dashboard supports run launch and monitoring, live events, approval decisions, stop controls and access to run reports and evidence. The CLI and API use the same `execute_run()` implementation.

### Local practice targets

The `lab/` directory contains deliberately vulnerable applications intended for isolated local practice. They are designed to run on loopback interfaces. Use these fixtures to validate changes before considering any authorized engagement. Do not expose vulnerable lab services to public networks.

---

## Models and execution backends

The LLM gateway supports multiple provider types, including OpenRouter, OpenAI-compatible services, Anthropic, Gemini, Groq, Z.ai and Ollama. Provider choice is an implementation detail: the model proposes and reasons, while deterministic scope controls, budgets, approval gates and verification remain authoritative.

Ollama can be used for local model execution without a hosted API key. Not every local model supports reliable tool calling; use the provider preflight rather than assuming that a model discovered in a catalog can operate the tools.

The engine can use:

- **Browser automation** for JavaScript-driven application behavior and interactive flows.
- **HTTP/API tools** for direct, structured requests and response inspection.
- **Kali-in-Docker** for specialist command-line tools when enabled and permitted by the engagement.

Kali is optional execution infrastructure. It is not a requirement to understand the project's architecture or its purpose.

---

## Run artifacts

Each run writes its evidence and outputs to its run directory. Depending on the enabled capabilities, artifacts include:

- `report.md` / `report.html` — assessment report
- `findings.json` — candidate and verified findings
- `audit.log.jsonl` — audit trail
- `events.jsonl` — run events used by the dashboard
- `traffic.jsonl` — recorded HTTP exchanges, with sensitive headers masked and bodies bounded by configuration
- `inventory.json` — discovered attack-surface inventory
- `attack_tree.json`, objective and mission artifacts — planning and execution state
- LLM usage ledger — per-call token and cost accounting where pricing information is available

Treat run directories as security-sensitive: they may contain application metadata and test evidence. Protect them with appropriate filesystem permissions and retention policies.

---

## Development and tests

Install development dependencies:

```bash
pip install -e ".[dev]"
```

Run the Python suite:

```bash
python -m pytest -q
```

Run dashboard tests and type checks:

```bash
npm --prefix dashboard install
npm --prefix dashboard test
cd dashboard && npx tsc --noEmit
```

For browser end-to-end tests, build the dashboard and install the Playwright browser first:

```bash
npm --prefix dashboard run build
python -m pytest tests/test_dashboard_e2e.py -q
```

Benchmark runs require their corresponding local target infrastructure and should be treated separately from unit tests. Use only test-owned fixtures or explicitly authorized targets.

---

## Repository map

```text
redteam/
  run.py             Shared run assembly and execution
  cli.py             CLI entry point
  server.py          API server and dashboard control plane
  config.py          Engagement, RoE and provider configuration
  scope.py           ScopeGuard and target boundary
  orchestrator.py    Multi-agent assessment coordination
  agent.py           LLM tool-use loop
  knowledge.py       Knowledge graph
  observations.py    Evidence-backed observations
  recon_v2/          Structured reconnaissance and evidence
  thesis.py          Attack-thesis generation
  attack_tree.py     Candidate attack-path planning
  findings.py        Finding model and storage
  tools/             Browser, HTTP, verification and assessment tools
  llm/               Provider gateway, preflight and usage accounting
  sandbox/           Optional Kali Docker sandbox
  bench/             Benchmark targets, runner and scoring
dashboard/           Operator UI
lab/                 Isolated vulnerable practice applications
config/              Example engagement / RoE configuration
scripts/             Evaluation, lab and operational scripts
docs/                Architecture decisions, evidence and design notes
tests/               Automated test suite
```

---

## Project direction

The current engineering priority is to strengthen the evidence-to-verification feedback loop:

1. Improve paired benchmark coverage and reproducibility.
2. Make runtime failures observable instead of silently degrading.
3. Harden concurrent execution and durable evidence storage.
4. Connect typed application context to hypothesis generation.
5. Keep the operator surface aligned with the capabilities actually implemented.

New abstractions should earn their place through measurable improvements in objective reach, false-positive rate, scope compliance, repeatability or cost.

**The measure of progress is not more tools. It is more trustworthy security outcomes.**

---

## Safety and responsible use

This project can generate traffic and perform security tests that may affect target systems. Before running it:

- Obtain written authorization and define the exact target scope.
- Use a test window and conservative request / time budgets.
- Prefer isolated lab targets while developing or evaluating the engine.
- Keep destructive tests and production-impacting actions behind explicit approval.
- Stop immediately if the target, scope or authorization is unclear.
- Protect credentials, run artifacts and reports as sensitive data.

The operator is responsible for authorization and target selection. Technical scope controls are safeguards, not a substitute for permission.
