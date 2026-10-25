# SENinja - Symbolic Execution Plugin for Binary Ninja
![](media/pictures/screenshot.png)
This is a binary ninja plugin that implements a symbolic execution engine based only on z3, highly inspired by the _angr framework_ (https://angr.io/). 
The plugin is implemented as an emulator of LLIL instructions that builds and manipulates z3 formulas. 

SENinja simulates a debugger: the execution is _path driven_, only one state is _active_ and executes instructions. The other states, generated at branches, are saved in a _deferred queue_. At any time, the active state can be changed with a deferred one.

### UI Widgets

SENinja comes with a side-panel widget that can be used to start and control the execution using the following buttons:

- <img src="media/icons/start.svg" alt="" width="10"/>: start the execution
- <img src="media/icons/stepinto.svg" alt="" width="10"/>: step the current state
- <img src="media/icons/run_branch.svg" alt="" width="10"/>: run until branch
- <img src="media/icons/run_addr.svg" alt="" width="10"/>: execute the current state until the currently selected address
- <img src="media/icons/run_dfs.svg" alt="" width="10"/>: start a DFS search
- <img src="media/icons/run_bfs.svg" alt="" width="10"/>: start a BFS search
- <img src="media/icons/set_target.svg" alt="" width="10"/>: set the currently selected address as the target of the search
- <img src="media/icons/set_avoid.svg" alt="" width="10"/>: avoid the currently selected address during a search
- <img src="media/icons/reset_searchers.svg" alt="" width="10"/>: reset targets and avoid addresses
- <img src="media/icons/stop.svg" alt="" width="10"/>: stop a search
- <img src="media/icons/cancel.svg" alt="" width="10"/>: reset SENinja

#### Register View
![](media/pictures/registers.png)

The Register View can be used to visualize the value of the registers of the active state. The value of a register can be modifyied by double-clicking on it. The right-click menu allows to:
- Copy the content of the register
- Concretize the value of the register
- Evaluate the value of the register using the solver
- Inject symbols
- Show the register expression
- Set the register to the address of a buffer created with the buffer view

#### Memory View
![](media/pictures/memory.png)

The Memory View can be used to visualize the value of a portion of memory of the active state. By clicking on "monitor memory", the user can specify a memory address to monitor. The widget will show 512 bytes starting from that address. 
The memory view is splitted in two sections: an hexview and an ascii view. The hexview shows the hex value of each byte only if the byte is mapped and concrete. If the byte is unmapped, the characted `_` is shown; if the byte is symbolic, the widget shows the character `.`. 

The right-click menu allows to:
- Copy the selection (in various format, e.g. little-endian, binary, etc.)
- Concretize the value of the selection
- Evaluate the value of the selection using the solver
- Inject symbols

#### Buffers View
![](media/pictures/buffers.png)
This widget allows the creation of buffers containing symbolic data.

### Command Line APIs

More APIs can be executed through the python shell. For example, we can use the solver to _prove_ a condition for the current state:
``` python
>>> import borzacchiello_seninja as seninja
>>> s = seninja.get_current_state()
>>> s.solver.satisfiable(extra_constraints=[s.regs.eax == 3])
```
the code will check the satisfiablity of `eax == 3` given the path constraint of the active state.

Consult the [wiki](https://github.com/borzacchiello/seninja/wiki) to have more info about the commands.

### Binary Ninja MCP Tools

On Binary Ninja builds that provide the native `binaryninja.mcp` API, SENinja
registers `seninja_*` tools with the Binary Ninja MCP server. The tools cover
session lifecycle, concrete register and memory setup, opt-in symbolic buffers,
bounded stepping and DFS/BFS exploration, state selection and merging, solver
models, coverage, and resource health.

The MCP interface is concrete-first. `seninja_start` concretizes otherwise
uninitialized registers and flags by default, while `seninja_run` requires hard
step, time, retained-state, constraint, and process-RSS budgets. `seninja_health` reports state
and constraint growth before a run becomes unmanageable. Symbolic buffers are an
explicit choice and are capped at 1024 bytes per buffer.

A typical probe is:

1. Call `seninja_health`, then `seninja_start` at an analyzed instruction.
2. Set exact arguments with `seninja_set_register` and allocate a concrete input
   with `seninja_create_buffer`, binding its address to the argument register.
3. Use `seninja_run` with a small budget and a specific stopping condition.
4. Inspect `seninja_states`, registers, memory, and `seninja_coverage`.
5. Introduce only the smallest symbolic field needed by the hypothesis, then
   concretize and replay any solver-produced candidate.

The `bn-seninja` Codex skill contains the security-assessment, bug-hunting,
coverage, and reverse-engineering playbook for these tools.

### Settings

SENinja gives to the user the possibility to configure many parts of the symbolic engine (e.g. dimension of pages, symbolic memory access strategy, etc.). 
All the available settings can be accessed and modified by clicking on `Edit/Preferences/Settings` and selecting `SENinja` in the left widget.

#### Hunting Profiles (Quick Presets)

The following profiles are practical starting points for authorized vulnerability research. Use them as defaults and then tune as needed for your target.

| Profile | `seninja.memory.symb_address_mode` | `seninja.memory.limit_pages_limit` | `seninja.check_division_by_zero` | `seninja.save_unsat` | `seninja.single_llil_step` | `seninja.exploration_timeout` |
| --- | --- | --- | --- | --- | --- | --- |
| Fast triage (speed-first) | `concretization` | `3` | `false` | `false` | `false` | `30` |
| Memory-corruption focus | `limit_pages` | `8` | `true` | `true` | `true` | `0` |
| Parser/input-validation focus | `fully_symbolic` | `4` | `true` | `true` | `false` | `120` |

When to use each profile:

- Fast triage (speed-first): first pass on large binaries, quick reachability mapping, rough vulnerability signal collection.
- Memory-corruption focus: when analyzing write-what-where patterns, return/control-flow corruption, or suspicious memory primitives.
- Parser/input-validation focus: when chasing deep input-dependent logic, protocol/parser edge cases, and validation bypasses.

Notes:

- `seninja.memory.limit_pages_limit` is used mainly with `limit_pages`; for other modes, keep the value as a harmless default.
- `seninja.single_llil_step=true` increases precision and visibility at the cost of speed.
- `seninja.exploration_timeout=0` means no timeout.
- If path explosion becomes severe, reduce symbolic scope first (`fully_symbolic` -> `limit_pages` -> `concretization`).

#### First 30 Minutes Runbook

Use this workflow for authorized targets to get from setup to first high-signal states quickly.

1. Choose an entrypoint
- Navigate to a parser, command handler, or externally reachable function.
- Start SENinja at that address and pick one profile from the table above.

2. Seed symbolic inputs (argv and/or stdin)
- For argv-like inputs, use the UI command: `SENinja\Setup argv...`.
- For scripting and buffer-based input seeding:

```python
import borzacchiello_seninja as seninja

s = seninja.get_current_state()
assert s is not None

# Create a 64-byte symbolic input buffer
sym_input = seninja.mk_symb_buffer(s, "input0", 64)

# Optional: constrain to printable ASCII to improve readability and solver behavior
for b in seninja.split_bv_in_list(sym_input, 8):
	seninja.constraint_bv([b], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_{}-:. ")
```

3. Place target/avoid tags
- Mark likely sink blocks as target (copy loops, auth checks, dangerous calls).
- Mark noise/error handlers as avoid to reduce wasted exploration.

4. Run DFS first, then BFS fallback
- Start with DFS to reach deep paths fast.
- If DFS stalls in loops or low-value branches, switch to BFS to widen exploration.

5. Inspect exploitable and errored queues
- Prioritize states that indicate:
  - controlled write,
  - controlled instruction pointer,
  - unmapped read/write,
  - unconstrained return/jump behavior.

6. Concretize candidate PoC bytes
- Extract concrete examples from symbolic expressions when a promising state is found:

```python
import borzacchiello_seninja as seninja

s = seninja.get_current_state()
assert s is not None

# Example: inspect first 16 bytes from stdin stream if modeled by the target
stdin_bv = seninja.get_stdin_bv(s)
if stdin_bv is not None:
	for i, b in enumerate(seninja.split_bv_in_list(stdin_bv, 8)[:16]):
		v = s.solver.evaluate(b)
		print(i, hex(v.value), chr(v.value) if 32 <= v.value < 127 else ".")
```

7. Preserve reproducibility metadata
- Save the exact settings profile and any manual overrides.
- Record target/avoid addresses, entrypoint, and observed interesting state addresses.
- Save the extracted concrete bytes used for replay.

Tip: use `register_logger` and `register_hook` to instrument hot addresses without modifying the binary.

```python
import borzacchiello_seninja as seninja

def log_state(state):
	print("hit", hex(state.get_ip()))

def hook_passthrough(state):
	# Return (new_active_state, deferred_states, errored_states)
	return state, [], []

seninja.register_logger(0x401000, log_state)
seninja.register_hook(0x401050, hook_passthrough)
```


#### Version and Dependencies
Tested with 
- binary ninja `4.0` with personal license
- python `3.11`
- z3 `4.8.14`

To make it work, you need to install z3 with pip:
`$ pip3 install z3-solver`
