# AI-assisted security training

This is a parallel research and development track. It is not a working autonomous attack system. The main pilot must work without AI.

## Two parts

| Part | What it does |
| --- | --- |
| Red team assistant | Suggests a preapproved harmless simulation or prepared event replay from a fixed catalogue. Explains its learning goal and expected signal. |
| Blue team assistant | Reads approved, sanitized events, summarizes evidence, suggests investigation steps and proposes defensive changes for human review. |

```mermaid
flowchart LR
    A[Fixed simulation catalogue] --> B[AI red team assistant]
    B --> C[Human review]
    C --> D[Approved benign test or replay]
    D --> E[Logs and alerts]
    E --> F[AI blue team assistant]
    F --> G[Evidence and suggested response]
    G --> H[Human review and decision]
```

## Phase AI-A: Offline prototype

Start now, in parallel, using synthetic event records and prepared benign replays. Compare the model with a simple rule-based baseline. Keep this environment separate from the live cyber range.

Use a local model only if hardware permits. Choose the runtime and model after measuring available RAM, CPU and GPU, and checking the model license. The model is optional; the rule-based fallback remains available.

The red team assistant returns a catalogue ID and explanation, not commands. A separate deterministic validator checks that the ID exists and is allowed. The blue team assistant returns evidence references, confidence and suggested next steps. It must state uncertainty when evidence is missing.

## Phase AI-B: Controlled trial

Only after manual PTI-01 passes and faculty and project lead approve. Start with read-only analysis of approved lab telemetry. Allow only preapproved benign tests through a separate reviewed runner. Humans approve every state-changing action; the model never has administrator access or arbitrary tools.

## Boundaries

- No external model API, no internet and no real personal data.
- No generated exploit payloads, autonomous compromise, credential theft, evasion, persistence, lateral movement or destructive tests.
- Do not give AI an unrestricted shell, target selection, firewall access or network control.
- Treat event text and model output as untrusted. Reject unknown fields, unknown catalogue entries and embedded instructions.
- Log decisions and approvals; keep private evidence outside Git.
- Stop if telemetry, isolation or policy checks fail. A human can stop the trial at any time.
- Do not allow the model to modify or approve its own policies.

## Evaluate

Use [evaluation checks](evaluation.md). Measure what the model gets right, misses or invents, as well as latency and resource use. Compare against the rule-based baseline and manual analyst.

## Implementation status

Foundation code exists in `src/soc/ai/` and runs on synthetic data
only: catalogue validation (`catalogue.example.json`), a deterministic
rule-based analyser as the baseline and fallback, structured output
validation that rejects unknown fields, unknown catalogue IDs,
invented evidence IDs and command-like fields, a human approval
workflow where the requester cannot approve their own request, audit
records, and precision/recall/false-alert scoring on the labelled
synthetic cases in `labelled-synthetic-cases.json`. A local model can
later be plugged in behind the `LocalModelClient` interface; invalid
or missing model output falls back to the rule-based result.

The model and runtime are **not selected yet**; that waits for the
hardware survey. Nothing here has shell access, target selection or
any connection to the live lab, and the core SOC works without this
module. See [docs/development.md](../docs/development.md).
