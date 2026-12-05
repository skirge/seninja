# SENinja Architecture

## Purpose
SENinja is a Binary Ninja plugin that performs symbolic execution over LLIL instructions using Z3. It behaves like a debugger-oriented execution engine:
- one active state is stepped forward,
- additional branch outcomes are deferred,
- searchers (DFS/BFS) drive exploration toward target addresses while avoiding selected addresses.

## High-level design
The system is layered around an execution core and Binary Ninja UI integration:

1. Plugin bootstrap and command registration
2. UI/session manager
3. Symbolic execution engine
4. Symbolic state (memory, registers, solver, OS/ABI context)
5. LLIL visitor semantics
6. Multipath fringe and search strategies
7. Function/syscall/OS models
8. Target abstraction (arch, ABI, syscall ABI, data layout)

## Main modules and responsibilities

### Entry and plugin wiring
- __init__.py
- Registers sidebar widget and plugin commands.
- Exposes helper imports for shell/API usage.
- Commands are session-aware through uimanager_registry.

### Session and UI orchestration
- globals.py
- Maintains UIManagerRegistry keyed by Binary Ninja session id.
- Exposes a global logger.

- ui/ui_manager.py
- Owns lifecycle of a single symbolic execution session for a BinaryView.
- Starts/stops execution, triggers stepping/continuous runs/searches.
- Synchronizes state to widgets and Binary Ninja highlights/comments.
- Runs long operations in BackgroundTaskThread wrappers.

### Public API surface
- apis.py
- User-facing helpers for scripting from Python console:
  - current state retrieval,
  - constraints injection,
  - symbolic buffer creation,
  - stdin/stdout symbolic extraction,
  - user hooks/loggers registration,
  - settings cache reload.

### Core symbolic executor
- sym_executor.py
- Central coordinator for execution:
  - resolves target context,
  - initializes memory from segments,
  - initializes stack/registers/local vars,
  - invokes LLIL visitor for instruction semantics,
  - updates instruction pointer and LLIL index,
  - handles path outcomes (deferred/errored/exited/unsat/exploitable),
  - supports user hooks and user loggers.
- Contains one active State plus a Fringe of non-active states.

### Symbolic state container
- sym_state.py
- State aggregates:
  - mem: symbolic paged memory,
  - regs: register file abstraction,
  - solver: path-constraint solver,
  - os/abi/syscall_abi/layout from target context,
  - execution metadata (history/events/symbolic buffers).
- Supports copy and merge operations for path forking/convergence.

### Instruction semantics engine
- sym_visitor.py
- BNILVisitor dispatches by LLIL operation.
- SymbolicVisitor implements LLIL semantics including:
  - arithmetic/logical ops,
  - register/flag operations,
  - memory load/store,
  - call/tailcall/jump/jump table/if/return,
  - stack operations,
  - syscall dispatch through OS syscall table.
- Branching logic forks new states when multiple outcomes are satisfiable.

### Solver layer
- sym_solver.py
- Wraps z3.Solver (or z3.Optimize).
- Maintains path assertions and caches for min/max/eval/symbolic checks.
- Adds lazy memory-page constraints when memory objects appear in formulas.
- Supports model queries, satisfiability checks, evaluate_upto, copy, and merge.

### Memory subsystem
- memory/sym_memory.py
- Paged symbolic memory model with lazy page initialization and copy-on-write behavior.
- Handles symbolic addressing policies:
  - concretization,
  - limit_pages,
  - fully_symbolic.
- Detects dangerous behaviors (unmapped accesses, potential controlled write targets).
- Supports memory hooks and page assertions integration with solver.

### Path management and search
- multipath/fringe.py
- Organizes states by category:
  - deferred, unsat, errored, avoided, exited, exploitable.
- Deferred states are indexed by instruction pointer.

- multipath/searcher.py
- DFS and BFS exploration strategies over executor/fringe.
- Integrates target and avoid address logic.

### Target abstraction and platform resolution
- target/context.py
- Builds TargetContext containing arch, os, abi, syscall_abi, and data layout.

- target/registry.py
- Registers built-in arch adapters and OS models for common platforms.
- Falls back to generic Binary Ninja arch adapter if no specific mapping.

- target/arch.py
- Generic BnArchAdapter over Binary Ninja architecture object.

- target/abi.py and target/syscall.py
- Call-convention argument/return extraction.
- Register-based syscall ABI abstraction.

### Models
- models/function_models.py
- Registry of modeled library functions for calls/imports.
- Maps names to handler implementations in libc/string/unistd/others/teensy modules.

- os_models/*
- OS behavior and syscall mapping abstractions.
- Linux/Windows/Mac specializations with platform-specific syscall ABI mapping.

### Configuration
- settings.py
- Registers Binary Ninja settings under seninja.* for memory behavior, stepping mode, unsat saving, timeout, model limits, and initialization policy.

## Runtime flow

1. User starts SENinja from UI command.
2. UIManager creates SymbolicExecutor at current address.
3. Executor resolves target context and initializes State.
4. Memory is mapped from Binary Ninja segments; stack/registers are initialized.
5. Executor steps:
   - fetch LLIL expression,
   - SymbolicVisitor evaluates semantics,
   - solver/memory/state mutate,
   - branch forks are deferred,
   - IP/LLIL index updates.
6. UI synchronizes highlights and views for active/deferred/errored states.
7. Optional DFS/BFS searchers iterate until target/stop/timeout.

## Core data structures
- Active state: executor.state
- Deferred states: fringe._deferred[address] -> list[state]
- Path constraints: state.solver.assertions
- Symbolic memory: state.mem.pages
- Target context: state.target (arch/os/abi/syscall_abi/layout)

## Extension points

1. Architecture support
- Add/register an arch adapter in target/registry.py.
- Implement special handlers and calling-convention behaviors in arch/*.py.

2. OS and syscall support
- Add OS model in os_models/ and register in target/registry.py.
- Provide syscall ABI via get_syscall_abi and syscall handlers.

3. Library function modeling
- Add handlers in models/* and register names in models/function_models.py.

4. User runtime hooks
- register_hook(address, callback) and register_logger(address, callback) from apis.py.

5. Memory policy tuning
- Configure seninja.memory.* settings to trade precision/performance.

## Notable behavior and trade-offs
- Precision/performance is policy-driven (symbolic address handling, unsat storage, checks).
- Path explosion is managed by single active state + deferred fringe + search strategies.
- Certain symbolic control-flow cases are capped and may be classified as unconstrained IP.
- Several OS merge implementations are placeholders (merge methods in os_models/linux.py are TODO).

## Testing
- tests/ contains focused module tests for memory, file descriptors, and OS behavior.
- Current tests are useful as regression checks for core primitives and OS file abstractions.

## Suggested reading order for contributors
1. sym_executor.py
2. sym_state.py
3. sym_visitor.py
4. memory/sym_memory.py
5. sym_solver.py
6. multipath/fringe.py and multipath/searcher.py
7. target/* and os_models/*
8. models/function_models.py and model implementations
