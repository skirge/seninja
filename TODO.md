# TODO - Bug Bounty Workflow Improvements for SENinja

Scope: authorized security testing and bug bounty targets only.
Goal: make SENinja faster at finding high-impact, reproducible vulnerabilities with less manual effort.

## North Star
- Reduce time-to-first-interesting-state (TTFIS).
- Increase true-positive rate for exploitable findings.
- Improve reproducibility (same target, same settings, same result).

## Quick Wins (1-2 days)

### 1) Add ready-made "hunting profiles" in docs
Priority: P0
Outcome: users can choose stable settings without trial-and-error.

Tasks:
- Add profile table to README with explicit settings combinations:
  - Fast triage profile (speed-first)
  - Memory-corruption profile (precision on writes/ret paths)
  - Parser/input-validation profile (symbolic IO emphasis)
- Include when to enable:
  - seninja.memory.symb_address_mode
  - seninja.memory.limit_pages_limit
  - seninja.check_division_by_zero
  - seninja.save_unsat
  - seninja.single_llil_step
  - seninja.exploration_timeout

Acceptance:
- A user can copy one profile and start from a known-good baseline.

### 2) Add a "first 30 minutes" bug bounty runbook
Priority: P0
Outcome: consistent process for new targets.

Tasks:
- Document a 7-step workflow:
  1. choose entrypoint,
  2. seed argv/stdin symbolic buffers,
  3. place target/avoid tags,
  4. run DFS first then BFS fallback,
  5. inspect exploitable/errored buckets,
  6. concretize PoC bytes,
  7. preserve path constraints and state metadata.
- Provide copy-paste snippets using apis.py helpers.

Acceptance:
- New user can reproduce one guided finding without code changes.

### 3) Add exploitability triage labels in UI comments
Priority: P1
Outcome: faster queue sorting when many errored states exist.

Tasks:
- Add lightweight labels in state comments/highlights for:
  - controlled write candidate,
  - controlled PC candidate,
  - unmapped read/write,
  - div-by-zero,
  - unconstrained IP.
- Reuse current categories from fringe (errored/exploitable/unsat/deferred).

Acceptance:
- At a glance, the user can identify top-priority states to inspect.

### 4) Add reproducibility checklist artifact
Priority: P1
Outcome: easier report-quality output for bug bounty submissions.

Tasks:
- Create a markdown template with:
  - binary hash,
  - architecture/platform,
  - SENinja settings snapshot,
  - target/avoid addresses,
  - triggering input bytes,
  - final crashing/exploitable state details.

Acceptance:
- Every finding can be rerun and validated from one checklist.

## Quick Wins (1 week)

### 5) Expand default function model coverage for common bug classes
Priority: P0
Why: missed models reduce path quality around risky sinks.

Tasks:
- Extend models/function_models.py coverage for frequently abused functions around:
  - format handling,
  - memory movement,
  - allocator wrappers,
  - string parsing wrappers.
- Ensure return semantics and side-effects are modeled enough to keep control-flow realistic.

Acceptance:
- Fewer UnimplementedModel interruptions on real-world targets.

### 6) Add "interesting state" ranking heuristic
Priority: P0
Why: all paths are not equally valuable for bounty outcomes.

Tasks:
- Score states using cheap heuristics:
  - symbolic influence over PC/SP/return address,
  - symbolic write address/value,
  - proximity to imported dangerous sinks,
  - new basic-block coverage.
- Prefer high-score states when selecting deferred states.

Acceptance:
- Search reaches exploitable classes faster on representative samples.

### 7) Improve unconstrained IP handling UX
Priority: P1
Why: unconstrained IP often indicates high value but noisy signals.

Tasks:
- Add dedicated bucket metadata:
  - min/max candidate destinations,
  - source expression summary,
  - preceding branch conditions.
- Emit concise guidance in UI for next-step filtering.

Acceptance:
- Analysts can quickly separate real control-flow hijack leads from noise.

## Engineering Improvements (2-4 weeks)

### 8) Implement missing/weak behavior that blocks bug discovery
Priority: P0
Targets from analysis:
- os_models/linux.py merge methods are TODO.
- os_models/null.py merge has TODO behavior.
- Some arch/OS operations still raise NotImplementedError and can cut feasible paths.
- sym_visitor.py includes unimplemented symbolic JUMP path (assert false branch).

Tasks:
- Implement conservative merge behavior for OS file-descriptor state.
- Replace hard aborts with safe fallbacks where possible.
- Add explicit diagnostics for each fallback to preserve analyst trust.

Acceptance:
- Fewer hard stops during long explorations.

### 9) Add targeted search strategies beyond DFS/BFS
Priority: P0
Why: bug bounty hunting is often sink-driven.

Tasks:
- Add weighted/best-first searcher using the ranking score.
- Add "sink-directed" mode toward user-tagged APIs/basic blocks.
- Add "loop escape" strategy when the same IP repeats beyond threshold.

Acceptance:
- Better time-to-reach for deep vulnerable code paths.

### 10) Add state snapshot and replay support
Priority: P1
Why: expensive analysis should be resumable.

Tasks:
- Serialize key state components (constraints, registers, symbolic buffers, exploration metadata).
- Reload snapshots across sessions with compatibility checks.

Acceptance:
- User can pause and resume complex hunts without restarting from scratch.

## Detection-Focused Enhancements

### 11) Add bug-class detectors (lightweight, low false-positive)
Priority: P0
Detectors:
- controlled write (already partially present, improve reporting payload),
- likely stack smash path,
- dangerous memcpy/memmove length mismatch,
- out-of-bounds candidate from symbolic index + bounded object,
- path to privileged action guarded by weak input checks.

Acceptance:
- Each detector emits a structured event with repro context.

### 12) Improve symbolic IO workflows
Priority: P1
Tasks:
- Add helper APIs for common input layouts (length-prefixed, delimiter-separated, argv/env combos).
- Include convenience constraints (printable, base64-ish, protocol-safe sets).

Acceptance:
- Faster setup for parser and protocol attack surface testing.

## Testing and Quality Gates

### 13) Add regression tests for hunt-critical behavior
Priority: P0
Tasks:
- Add tests for:
  - branch fork correctness,
  - unconstrained IP classification,
  - exploitable bucket routing,
  - model behavior for high-risk libc functions,
  - searcher selection behavior.

Acceptance:
- CI catches regressions that would silently reduce bug-finding effectiveness.

### 14) Add benchmark corpus and KPI tracking
Priority: P1
KPIs:
- time to first exploitable state,
- number of unique interesting states in N minutes,
- solver query count and average solve time,
- crash/finding reproducibility rate.

Acceptance:
- Release-to-release comparisons are objective and actionable.

## Documentation Deliverables

### 15) Add bug bounty playbook section
Priority: P0
Tasks:
- Add a dedicated playbook in README or docs with:
  - target selection strategy,
  - sink selection,
  - input shaping,
  - triage and reporting templates,
  - legal/scope reminders.

Acceptance:
- New users can move from setup to actionable findings quickly and safely.

## Suggested execution order
1. Items 1, 2, 5, 11, 13.
2. Items 6, 9, 8.
3. Items 7, 10, 12, 14, 15.

## Nice-to-have stretch ideas
- Coverage heatmap overlay in UI.
- Auto-generated minimal PoC bytes from satisfiable models.
- Import a known sink list per target type (CLI parser, network daemon, firmware handler).
- Batch mode for nightly target sweeps with saved artifacts.
