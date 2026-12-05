"""Bounded symbolic-execution operations for Binary Ninja's native MCP server."""

from __future__ import annotations

import os
import sys
import time
from typing import Annotated, Literal

try:
    import resource
except ImportError:  # Windows
    resource = None

from binaryninja import mcp

from .expr import BVS, BVV
from .globals import uimanager_registry
from .multipath import searcher
from .sym_executor import SymbolicExecutor
from .utility.expr_wrap_util import symbolic
from .utility.string_util import constraint_alphanumeric_string, constraint_ascii_string


MAX_MEMORY_BYTES = 4096
MAX_SYMBOLIC_BYTES = 1024
MAX_EXPRESSION_CHARS = 4096


def _error(code: str, message: str, details=None):
    raise mcp.ToolError(code, message, details)


def _require_view(call):
    bv = call.binary_view
    if bv is None:
        _error("no_active_binary_view", "Select a BinaryView first.")
    if getattr(bv, "file", None) is None or bv.file.session_id is None:
        _error("no_session", "The selected BinaryView has no file session.")
    return bv


def _manager_for(call, *, started: bool = False):
    bv = _require_view(call)
    manager = uimanager_registry.get_or_create(bv.file.session_id)
    if manager is None:
        _error("no_session", "Unable to create a SENinja session for this BinaryView.")
    if manager.executor is not None:
        expected_view = getattr(manager.executor.view, "view_type", None)
        actual_view = getattr(bv, "view_type", None)
        if expected_view != actual_view:
            _error(
                "wrong_binary_view",
                f"The SENinja session targets the {expected_view} view, not {actual_view}.",
            )
    # MCP calls are already scoped to a BinaryView and need not depend on the active UI tab.
    manager._bv = bv
    if started and manager.executor is None:
        _error("not_started", "Start SENinja for this binary before using this operation.")
    return bv, manager


def _require_idle(manager):
    if manager.running:
        _error("busy", "SENinja is already running an operation for this binary.")


def _active_state(manager):
    state = manager.executor.state
    if state is None:
        _error(
            "no_active_state",
            "The session has no active state; inspect queues, select a deferred state, or reset.",
        )
    return state


def _rss_mb() -> float:
    try:
        with open("/proc/self/statm", "r", encoding="ascii") as statm:
            resident_pages = int(statm.read().split()[1])
        return resident_pages * os.sysconf("SC_PAGE_SIZE") / (1024 * 1024)
    except (OSError, ValueError, IndexError):
        if resource is None:
            try:
                import ctypes
                from ctypes import wintypes

                class ProcessMemoryCounters(ctypes.Structure):
                    _fields_ = [
                        ("cb", wintypes.DWORD),
                        ("PageFaultCount", wintypes.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t),
                        ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t),
                        ("PeakPagefileUsage", ctypes.c_size_t),
                    ]

                counters = ProcessMemoryCounters()
                counters.cb = ctypes.sizeof(counters)
                process = ctypes.windll.kernel32.GetCurrentProcess()
                if ctypes.windll.psapi.GetProcessMemoryInfo(
                    process, ctypes.byref(counters), counters.cb
                ):
                    return counters.WorkingSetSize / (1024 * 1024)
            except (AttributeError, OSError):
                return 0.0
            return 0.0
        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        divisor = 1024 * 1024 if sys.platform == "darwin" else 1024
        return usage / divisor


def _state_counts(executor) -> dict:
    fringe = executor.fringe
    return {
        "active": 1 if executor.state is not None else 0,
        "deferred": sum(len(states) for states in fringe._deferred.values()),
        "errored": len(fringe.errored),
        "exploitable": len(fringe.exploitable),
        "avoided": len(fringe.avoided),
        "exited": len(fringe.exited),
        "unsat": len(fringe.unsat),
    }


def _last_error(executor) -> dict | None:
    error = executor.last_error
    if error is None:
        return None
    result = {
        "type": type(error).__name__,
        "message": str(error),
    }
    if hasattr(error, "pc"):
        result["address"] = hex(error.pc)
    return result


def _retained_states(executor):
    seen = set()
    if executor.state is not None:
        seen.add(id(executor.state))
        yield executor.state
    queues = (
        (state for states in executor.fringe._deferred.values() for state in states),
        iter(executor.fringe.avoided),
        iter(executor.fringe.exited),
        iter(executor.fringe.unsat),
        (state for _, state in executor.fringe.errored),
        (state for _, state in executor.fringe.exploitable),
    )
    for queue in queues:
        for state in queue:
            if id(state) not in seen:
                seen.add(id(state))
                yield state


def _health(manager, max_states: int, max_constraints: int, max_rss_mb: int) -> dict:
    executor = manager.executor
    rss_mb = round(_rss_mb(), 1)
    if executor is None:
        return {
            "started": False,
            "running": manager.running,
            "rss_mb": rss_mb,
            "healthy": rss_mb < max_rss_mb,
            "warnings": (["process_rss_limit"] if rss_mb >= max_rss_mb else []),
        }

    counts = _state_counts(executor)
    state = executor.state
    constraints = len(state.solver.assertions) if state is not None else 0
    state_count = 0
    max_path_constraints = 0
    total_constraints = 0
    symbolic_bytes = 0
    for item in _retained_states(executor):
        state_count += 1
        item_constraints = len(item.solver.assertions)
        max_path_constraints = max(max_path_constraints, item_constraints)
        total_constraints += item_constraints
        symbolic_bytes += sum(buffer.size // 8 for buffer, _, _ in item.symbolic_buffers)
    regions = state.mem.get_regions() if state is not None else []
    warnings = []
    if state_count >= max_states:
        warnings.append("state_limit")
    if max_path_constraints >= max_constraints:
        warnings.append("constraint_limit")
    if rss_mb >= max_rss_mb:
        warnings.append("process_rss_limit")
    if symbolic_bytes > MAX_SYMBOLIC_BYTES:
        warnings.append("large_symbolic_input")

    return {
        "started": True,
        "running": manager.running,
        "healthy": not warnings,
        "warnings": warnings,
        "active_address": hex(state.get_ip()) if state is not None else None,
        "states": counts,
        "retained_state_count": state_count,
        "active_constraints": constraints,
        "max_path_constraints": max_path_constraints,
        "retained_state_constraints": total_constraints,
        "symbolic_buffer_bytes": symbolic_bytes,
        "memory_region_count": len(regions),
        "visited_instruction_count": len(manager.highlighted_state_history),
        "rss_mb": rss_mb,
        "limits": {
            "states": max_states,
            "constraints": max_constraints,
            "rss_mb": max_rss_mb,
        },
    }


def _bounded_health(
    manager, max_states: int, max_constraints: int, max_rss_mb: int
) -> str | None:
    health = _health(manager, max_states, max_constraints, max_rss_mb)
    if "process_rss_limit" in health["warnings"]:
        return "rss_limit"
    if "state_limit" in health["warnings"]:
        return "state_limit"
    if "constraint_limit" in health["warnings"]:
        return "constraint_limit"
    return None


def _expr_result(expr, solver, solutions: int, include_expression: bool = False) -> dict:
    is_symbolic = symbolic(expr)
    values = solver.evaluate_upto(expr, solutions) if is_symbolic else [expr]
    result = {
        "bits": expr.size,
        "symbolic": is_symbolic,
        "values": [hex(value.value) for value in values],
        "solutions_truncated": is_symbolic and len(values) == solutions,
    }
    if include_expression and is_symbolic:
        text = str(expr.z3obj.sexpr())
        result["expression"] = text[:MAX_EXPRESSION_CHARS]
        result["expression_truncated"] = len(text) > MAX_EXPRESSION_CHARS
    return result


def _register_expr(state, register: str):
    if not state.regs.has_reg(register):
        _error("invalid_register", f"Unknown register '{register}'.")
    return getattr(state.regs, register)


def _concretize_initial_registers(state) -> list[str]:
    concretized = []
    ip_register = state.arch.getip_reg()
    for register in state.arch.regs_data():
        if register == ip_register:
            continue
        value = getattr(state.regs, register)
        if symbolic(value):
            concrete = state.solver.evaluate(value)
            setattr(state.regs, register, concrete)
            concretized.append(register)
    for flag, value in state.regs.flags.items():
        if symbolic(value):
            state.regs.flags[flag] = state.solver.evaluate(value)
            concretized.append(f"flag:{flag}")
    return concretized


def _decode_hex(data_hex: str) -> bytes:
    compact = "".join(data_hex.split())
    if compact.startswith("0x"):
        compact = compact[2:]
    try:
        data = bytes.fromhex(compact)
    except ValueError as exc:
        _error("invalid_hex", f"Invalid hexadecimal byte string: {exc}")
    if not data:
        _error("empty_data", "Provide at least one byte.")
    if len(data) > MAX_MEMORY_BYTES:
        _error("input_too_large", f"A single memory write is limited to {MAX_MEMORY_BYTES} bytes.")
    return data


def _store_bytes(state, address: int, data: bytes):
    try:
        state.mem.store_list(address, [BVV(byte, 8) for byte in data])
    except Exception as exc:
        _error("memory_write_failed", str(exc))


def _memory_value(value: int, size: int) -> dict:
    data = value.to_bytes(size, "big")
    return {"hex": data.hex(), "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in data)}


def _run_summary(manager, steps: int, started_at: float, stopped_reason: str, reached: bool,
                 max_states: int, max_constraints: int, max_rss_mb: int) -> dict:
    return {
        "steps": steps,
        "elapsed_ms": round((time.monotonic() - started_at) * 1000, 1),
        "stopped_reason": stopped_reason,
        "reached_target": reached,
        "health": _health(manager, max_states, max_constraints, max_rss_mb),
    }


def _run_direct(call, manager, mode: str, target: int | None, max_steps: int,
                timeout_ms: int, max_states: int, max_constraints: int,
                max_rss_mb: int) -> dict:
    executor = manager.executor
    started_at = time.monotonic()
    initial_deferred = sum(len(states) for states in executor.fringe._deferred.values())
    steps = 0
    stopped_reason = "step_limit"
    reached = target is not None and executor.state.get_ip() == target

    while steps < max_steps and not reached:
        if call.is_cancelled:
            stopped_reason = "cancelled"
            break
        if (time.monotonic() - started_at) * 1000 >= timeout_ms:
            stopped_reason = "timeout"
            break
        limit = _bounded_health(manager, max_states, max_constraints, max_rss_mb)
        if limit is not None:
            stopped_reason = limit
            break
        if executor.state is None:
            stopped_reason = "no_active_state"
            break

        active_state = executor.state
        executor.execute_one()
        steps += 1
        if steps % 100 == 0:
            call.report_progress(steps, max_steps, "SENinja bounded execution")
        if executor.state is None:
            stopped_reason = "no_active_state"
            break
        if executor.state is not active_state:
            stopped_reason = "active_path_ended"
            break
        reached = target is not None and executor.state.get_ip() == target
        if reached:
            stopped_reason = "target"
            break
        deferred_count = sum(len(states) for states in executor.fringe._deferred.values())
        if mode == "branch" and deferred_count != initial_deferred:
            stopped_reason = "branch"
            break

    return _run_summary(
        manager, steps, started_at, stopped_reason, reached,
        max_states, max_constraints, max_rss_mb
    )


def _run_search(call, manager, strategy: str, target: int, avoid: list[int], max_steps: int,
                timeout_ms: int, max_states: int, max_constraints: int,
                max_rss_mb: int) -> dict:
    runner = manager.dfs_searcher if strategy == "dfs" else manager.bfs_searcher
    runner.set_target(target)
    runner.avoid = list(dict.fromkeys(avoid))
    started_at = time.monotonic()
    steps = 0
    stopped_reason = "search_exhausted"

    def callback(state):
        nonlocal steps, stopped_reason
        steps += 1
        if steps % 100 == 0:
            call.report_progress(steps, max_steps, f"SENinja {strategy.upper()} search")
        if call.is_cancelled:
            stopped_reason = "cancelled"
            return False
        if steps >= max_steps:
            stopped_reason = "step_limit"
            return False
        if (time.monotonic() - started_at) * 1000 >= timeout_ms:
            stopped_reason = "timeout"
            return False
        limit = _bounded_health(manager, max_states, max_constraints, max_rss_mb)
        if limit is not None:
            stopped_reason = limit
            return False
        return state is not None

    result = runner.run(callback)
    reached = result is not None and result.get_ip() == target
    if reached:
        stopped_reason = "target"
    elif manager.executor.state is None and stopped_reason == "search_exhausted":
        stopped_reason = "no_active_state"
    return _run_summary(
        manager, steps, started_at, stopped_reason, reached,
        max_states, max_constraints, max_rss_mb
    )


def register_tools():
    @mcp.tool(read_only=True, idempotent=True)
    def seninja_health(
        call: mcp.ToolCall,
        max_states: Annotated[int, mcp.Minimum(1), mcp.Maximum(100000)] = 128,
        max_constraints: Annotated[int, mcp.Minimum(1), mcp.Maximum(1000000)] = 10000,
        max_rss_mb: Annotated[int, mcp.Minimum(128), mcp.Maximum(1048576)] = 4096,
    ) -> dict:
        """Report SENinja state, resource pressure, and path-explosion warnings.

        :param max_states: Retained active, deferred, and terminal-state warning threshold.
        :param max_constraints: Per-retained-path constraint warning threshold.
        :param max_rss_mb: Binary Ninja process RSS warning threshold in MiB.
        """
        _, manager = _manager_for(call)
        with manager.lock:
            return _health(manager, max_states, max_constraints, max_rss_mb)

    @mcp.tool()
    def seninja_start(
        call: mcp.ToolCall,
        address: mcp.Address,
        concretize_uninitialized: bool = True,
    ) -> dict:
        """Start a path-driven SENinja simulation at an address.

        Concrete initialization is the safe default: unconstrained general-purpose
        registers are fixed to one solver model to reduce forks and solver pressure.

        :param address: Instruction address or symbol at which to start execution.
        :param concretize_uninitialized: Replace initially symbolic registers with concrete model values.
        """
        bv, manager = _manager_for(call)
        with manager.lock:
            _require_idle(manager)
            if manager.executor is not None:
                _error("already_started", "Reset the existing SENinja session before starting another.")
            try:
                executor = SymbolicExecutor(bv, address, manager)
            except Exception as exc:
                _error("start_failed", str(exc))
            manager.executor = executor
            manager.dfs_searcher = searcher.DFSSearcher(executor)
            manager.bfs_searcher = searcher.BFSSearcher(executor)
            manager.searcher_tags = {}
            manager.highlighted_state_history = {address}
            concretized = (
                _concretize_initial_registers(executor.state)
                if concretize_uninitialized
                else []
            )
            return {
                "started": True,
                "address": hex(executor.state.get_ip()),
                "architecture_bits": executor.arch.bits(),
                "concretized_registers": concretized,
                "health": _health(manager, 128, 10000, 4096),
            }

    @mcp.tool(destructive=True)
    def seninja_reset(call: mcp.ToolCall) -> dict:
        """Discard the current SENinja simulation and all queued states."""
        _, manager = _manager_for(call)
        with manager.lock:
            _require_idle(manager)
            existed = manager.executor is not None
            cleanup_warnings = []
            if existed:
                try:
                    manager._set_colors(reset=True)
                except Exception as exc:
                    cleanup_warnings.append(str(exc))
                try:
                    manager.reset_state_history_highlight()
                except Exception as exc:
                    cleanup_warnings.append(str(exc))
                for address, (tag, function) in manager.searcher_tags.items():
                    try:
                        function.remove_auto_address_tags_of_type(address, tag)
                    except Exception as exc:
                        cleanup_warnings.append(str(exc))
            manager.executor = None
            manager.dfs_searcher = None
            manager.bfs_searcher = None
            manager.searcher_tags = {}
            manager.highlighted_state_history.clear()
            manager.stop = False
            manager._bv = None
            return {"reset": existed, "cleanup_warnings": cleanup_warnings}

    @mcp.tool()
    def seninja_set_register(
        call: mcp.ToolCall,
        register: Annotated[str, mcp.NonEmpty()],
        value: mcp.IntegerExpression,
    ) -> dict:
        """Set a register to a concrete value in the active state.

        :param register: Architecture register name, such as rdi, eax, or x0.
        :param value: Unsigned concrete value or Binary Ninja integer expression.
        """
        _, manager = _manager_for(call, started=True)
        with manager.lock:
            _require_idle(manager)
            state = _active_state(manager)
            old = _register_expr(state, register)
            concrete = BVV(value, old.size)
            setattr(state.regs, register, concrete)
            return {"register": register, "value": hex(concrete.value), "bits": concrete.size}

    @mcp.tool()
    def seninja_write_memory(
        call: mcp.ToolCall,
        address: mcp.Address,
        data_hex: Annotated[str, mcp.NonEmpty()],
    ) -> dict:
        """Write concrete hexadecimal bytes to mapped memory in the active state.

        :param address: Destination address.
        :param data_hex: Hexadecimal bytes, with optional whitespace or a 0x prefix.
        """
        _, manager = _manager_for(call, started=True)
        data = _decode_hex(data_hex)
        with manager.lock:
            _require_idle(manager)
            _store_bytes(_active_state(manager), address, data)
            return {"address": hex(address), "size": len(data), "hex": data.hex()}

    @mcp.tool()
    def seninja_create_buffer(
        call: mcp.ToolCall,
        size: Annotated[int, mcp.Minimum(1), mcp.Maximum(MAX_MEMORY_BYTES)],
        kind: Literal["concrete", "symbolic"] = "concrete",
        name: str = "mcp_input",
        data_hex: str = "",
        charset: Literal["any", "ascii", "alphanumeric"] = "any",
        bind_register: str | None = None,
        zero_terminate: bool = False,
    ) -> dict:
        """Allocate an input buffer, concrete by default, and optionally bind its pointer.

        Symbolic buffers are capped more tightly because their cost grows with each
        branch and string/model operation.

        :param size: Buffer payload size in bytes.
        :param kind: Use concrete bytes or explicitly opt into symbolic bytes.
        :param name: Unique symbolic-buffer name when kind is symbolic.
        :param data_hex: Initial concrete bytes; remaining bytes are zero-filled.
        :param charset: Optional constraint for symbolic bytes.
        :param bind_register: Register that receives the allocated buffer address.
        :param zero_terminate: Allocate and write one trailing NUL byte.
        """
        _, manager = _manager_for(call, started=True)
        with manager.lock:
            _require_idle(manager)
            state = _active_state(manager)
            if kind == "symbolic" and size > MAX_SYMBOLIC_BYTES:
                _error(
                    "symbolic_input_too_large",
                    f"Symbolic buffers are limited to {MAX_SYMBOLIC_BYTES} bytes; split or concretize the input.",
                )
            if kind == "concrete" and charset != "any":
                _error("invalid_params", "charset applies only to symbolic buffers.")
            data = _decode_hex(data_hex) if kind == "concrete" and data_hex else b""
            if len(data) > size:
                _error("input_too_large", "Concrete data exceeds the requested buffer size.")
            if kind == "symbolic":
                if not name:
                    _error("invalid_name", "A symbolic buffer needs a non-empty name.")
                if any(buffer.name == name for buffer, _, _ in state.symbolic_buffers):
                    _error("duplicate_symbol", f"A symbolic buffer named '{name}' already exists.")
            total_size = size + (1 if zero_terminate else 0)
            address = state.mem.allocate(total_size)
            if kind == "concrete":
                payload = data.ljust(size, b"\x00") + (b"\x00" if zero_terminate else b"")
                _store_bytes(state, address, payload)
            else:
                buffer = BVS(name, size * 8)
                state.mem.store(address, buffer)
                if zero_terminate:
                    state.mem.store(address + size, BVV(0, 8))
                if charset == "ascii":
                    constraint_ascii_string(buffer, state)
                elif charset == "alphanumeric":
                    constraint_alphanumeric_string(buffer, state)
                state.symbolic_buffers.append((buffer, address, charset if charset != "any" else ""))
            if bind_register is not None:
                register_expr = _register_expr(state, bind_register)
                setattr(state.regs, bind_register, BVV(address, register_expr.size))
            return {
                "address": hex(address),
                "size": size,
                "allocated_size": total_size,
                "kind": kind,
                "name": name if kind == "symbolic" else None,
                "charset": charset if kind == "symbolic" else None,
                "bound_register": bind_register,
            }

    @mcp.tool(read_only=True, idempotent=True)
    def seninja_read_registers(
        call: mcp.ToolCall,
        registers: list[str] | None = None,
        solutions: Annotated[int, mcp.Minimum(1), mcp.Maximum(16)] = 1,
        include_expressions: bool = False,
    ) -> dict:
        """Read concrete values or bounded solver models for active-state registers.

        :param registers: Register names; omit to read architecture top-level registers.
        :param solutions: Maximum model values returned per symbolic register.
        :param include_expressions: Include bounded SMT expressions for symbolic values.
        """
        _, manager = _manager_for(call, started=True)
        with manager.lock:
            state = _active_state(manager)
            names = registers if registers is not None else list(state.arch.regs_data())
            if len(names) > 128:
                _error("too_many_registers", "At most 128 registers may be read at once.")
            return {
                "registers": {
                    name: _expr_result(
                        _register_expr(state, name), state.solver, solutions, include_expressions
                    )
                    for name in names
                }
            }

    @mcp.tool(read_only=True, idempotent=True)
    def seninja_read_memory(
        call: mcp.ToolCall,
        address: mcp.Address,
        size: Annotated[int, mcp.Minimum(1), mcp.Maximum(MAX_MEMORY_BYTES)],
        solutions: Annotated[int, mcp.Minimum(1), mcp.Maximum(16)] = 1,
        include_expression: bool = False,
    ) -> dict:
        """Read mapped memory and return bounded concrete solver models.

        :param address: First byte to read.
        :param size: Number of bytes, capped to bound response and solver work.
        :param solutions: Maximum distinct models for symbolic memory.
        :param include_expression: Include a bounded SMT expression when symbolic.
        """
        _, manager = _manager_for(call, started=True)
        with manager.lock:
            state = _active_state(manager)
            try:
                expr = state.mem.load(address, size)
                result = _expr_result(expr, state.solver, solutions, include_expression)
            except Exception as exc:
                _error("memory_read_failed", str(exc))
            result["models"] = [
                _memory_value(int(value, 16), size) for value in result["values"]
            ]
            result["address"] = hex(address)
            result["size"] = size
            return result

    @mcp.tool()
    def seninja_concretize_register(
        call: mcp.ToolCall,
        register: Annotated[str, mcp.NonEmpty()],
    ) -> dict:
        """Fix a symbolic register to one satisfiable concrete model.

        :param register: Register name to concretize.
        """
        _, manager = _manager_for(call, started=True)
        with manager.lock:
            _require_idle(manager)
            state = _active_state(manager)
            expr = _register_expr(state, register)
            concrete = state.solver.evaluate(expr) if symbolic(expr) else expr
            if symbolic(expr):
                state.solver.add_constraints(expr == concrete)
                setattr(state.regs, register, concrete)
            return {"register": register, "value": hex(concrete.value), "bits": concrete.size}

    @mcp.tool()
    def seninja_concretize_memory(
        call: mcp.ToolCall,
        address: mcp.Address,
        size: Annotated[int, mcp.Minimum(1), mcp.Maximum(MAX_SYMBOLIC_BYTES)],
        charset: Literal["any", "ascii", "alphanumeric"] = "any",
    ) -> dict:
        """Fix symbolic memory to one satisfiable model, optionally constrained to text.

        :param address: First byte to concretize.
        :param size: Number of bytes to concretize.
        :param charset: Temporary model constraint applied before fixing the bytes.
        """
        _, manager = _manager_for(call, started=True)
        with manager.lock:
            _require_idle(manager)
            state = _active_state(manager)
            try:
                expr = state.mem.load(address, size)
            except Exception as exc:
                _error("memory_read_failed", str(exc))
            extra = []
            if charset != "any":
                for index in range(size):
                    byte = expr.Extract(index * 8 + 7, index * 8)
                    if charset == "ascii":
                        extra.extend((byte >= 0x20, byte <= 0x7E))
                    else:
                        from .expr import And, Or

                        extra.append(
                            Or(
                                And(byte >= ord("a"), byte <= ord("z")),
                                And(byte >= ord("A"), byte <= ord("Z")),
                                And(byte >= ord("0"), byte <= ord("9")),
                            )
                        )
                if not state.solver.satisfiable(extra_constraints=extra):
                    _error("unsatisfiable", f"No {charset} model exists for this memory range.")
            concrete = state.solver.evaluate(expr, extra_constraints=extra or None)
            if symbolic(expr):
                state.solver.add_constraints(expr == concrete)
                state.mem.store(address, concrete)
            return {
                "address": hex(address),
                "size": size,
                **_memory_value(concrete.value, size),
            }

    @mcp.tool()
    def seninja_run(
        call: mcp.ToolCall,
        mode: Literal["steps", "branch", "address", "dfs", "bfs"] = "steps",
        target: mcp.Address | None = None,
        avoid: list[mcp.Address] | None = None,
        max_steps: Annotated[int, mcp.Minimum(1), mcp.Maximum(100000)] = 1000,
        timeout_ms: Annotated[int, mcp.Minimum(1), mcp.Maximum(60000)] = 5000,
        max_states: Annotated[int, mcp.Minimum(1), mcp.Maximum(10000)] = 128,
        max_constraints: Annotated[int, mcp.Minimum(1), mcp.Maximum(1000000)] = 10000,
        max_rss_mb: Annotated[int, mcp.Minimum(128), mcp.Maximum(1048576)] = 4096,
    ) -> dict:
        """Run a simulation with hard work and health budgets.

        Address mode follows only the active path. DFS/BFS use SENinja's queued-state
        searchers; BFS is the plugin's branch-fair randomized deferred-state policy.

        :param mode: Stop after steps, the next fork, an address, or a queued-state search.
        :param target: Required destination for address, dfs, and bfs modes.
        :param avoid: Addresses excluded during dfs or bfs search.
        :param max_steps: Maximum executed instructions before returning.
        :param timeout_ms: Wall-clock budget in milliseconds.
        :param max_states: Stop when retained active, deferred, or terminal states reach this count.
        :param max_constraints: Stop when any retained path reaches this constraint count.
        :param max_rss_mb: Stop when Binary Ninja process RSS reaches this MiB threshold.
        """
        _, manager = _manager_for(call, started=True)
        if mode in {"address", "dfs", "bfs"} and target is None:
            _error("target_required", f"Mode '{mode}' requires a target address.")
        with manager.lock:
            _require_idle(manager)
            _active_state(manager)
            initial_limit = _bounded_health(
                manager, max_states, max_constraints, max_rss_mb
            )
            if initial_limit is not None:
                _error(
                    "resource_limit",
                    f"Cannot start: current session already meets the {initial_limit.replace('_', ' ')}.",
                    _health(manager, max_states, max_constraints, max_rss_mb),
                )
            manager.running = True
            try:
                if mode in {"dfs", "bfs"}:
                    result = _run_search(
                        call, manager, mode, target, avoid or [], max_steps, timeout_ms,
                        max_states, max_constraints, max_rss_mb,
                    )
                else:
                    direct_target = target if mode == "address" else None
                    result = _run_direct(
                        call, manager, mode, direct_target, max_steps, timeout_ms,
                        max_states, max_constraints, max_rss_mb,
                    )
            finally:
                manager.running = False
                manager.stop = False
            # _run_direct and _run_search build their summaries while execution is
            # still marked active. Refresh the final snapshot after clearing that
            # transient flag so callers do not see a completed run as still running.
            result["health"] = _health(
                manager, max_states, max_constraints, max_rss_mb
            )
            return result

    @mcp.tool(read_only=True, idempotent=True)
    def seninja_states(
        call: mcp.ToolCall,
        max_items: Annotated[int, mcp.Minimum(1), mcp.Maximum(1000)] = 128,
    ) -> dict:
        """List the active state and bounded deferred/error/exploitable queues.

        :param max_items: Maximum entries returned from each queue.
        """
        _, manager = _manager_for(call, started=True)
        with manager.lock:
            executor = manager.executor
            deferred = []
            for address, states in executor.fringe._deferred.items():
                for index, state in enumerate(states):
                    deferred.append(
                        {
                            "address": hex(address),
                            "index": index,
                            "constraints": len(state.solver.assertions),
                        }
                    )
            def messages(items):
                return [
                    {"message": str(message), "address": hex(state.get_ip())}
                    for message, state in items[:max_items]
                ]

            return {
                "active": (
                    {
                        "address": hex(executor.state.get_ip()),
                        "constraints": len(executor.state.solver.assertions),
                    }
                    if executor.state is not None
                    else None
                ),
                "deferred": deferred[:max_items],
                "deferred_truncated": len(deferred) > max_items,
                "errored": messages(executor.fringe.errored),
                "exploitable": messages(executor.fringe.exploitable),
                "last_error": _last_error(executor),
                "counts": _state_counts(executor),
            }

    @mcp.tool()
    def seninja_select_state(
        call: mcp.ToolCall,
        address: mcp.Address,
        index: Annotated[int, mcp.Minimum(0)] = 0,
    ) -> dict:
        """Make one deferred state active and defer the previous active state.

        :param address: Deferred-state instruction address.
        :param index: Zero-based state index at that address.
        """
        _, manager = _manager_for(call, started=True)
        with manager.lock:
            _require_idle(manager)
            state = manager.executor.fringe.get_deferred_by_address(address, index)
            if state is None:
                _error("state_not_found", "No deferred state exists at that address and index.")
            manager.executor.set_current_state(state)
            return {"active_address": hex(state.get_ip())}

    @mcp.tool()
    def seninja_save_state(call: mcp.ToolCall) -> dict:
        """Copy the active state into the deferred queue for later comparison or replay."""
        _, manager = _manager_for(call, started=True)
        with manager.lock:
            _require_idle(manager)
            state = _active_state(manager).copy()
            manager.executor.put_in_deferred(state)
            return {
                "saved_address": hex(state.get_ip()),
                "deferred_count": sum(
                    len(states) for states in manager.executor.fringe._deferred.values()
                ),
            }

    @mcp.tool()
    def seninja_merge_states(
        call: mcp.ToolCall,
        max_merge: Annotated[int, mcp.Minimum(1), mcp.Maximum(64)] = 8,
    ) -> dict:
        """Merge compatible deferred states at the active address with a strict cap.

        :param max_merge: Maximum compatible states merged in this call.
        """
        _, manager = _manager_for(call, started=True)
        with manager.lock:
            _require_idle(manager)
            executor = manager.executor
            active_state = _active_state(manager)
            address = active_state.get_ip()
            queued = executor.fringe.get_all_deferred_by_address(address) or []
            if not queued:
                return {"address": hex(address), "merged": 0, "remaining": 0}
            candidates, overflow = queued[:max_merge], queued[max_merge:]
            mergeable, not_mergeable = executor.extract_mergeable_with_current_state(candidates)
            for state in not_mergeable + overflow:
                executor.put_in_deferred(state)
            for state in mergeable:
                active_state.merge(state)
            return {
                "address": hex(address),
                "merged": len(mergeable),
                "remaining": len(not_mergeable) + len(overflow),
                "capped": bool(overflow),
            }

    @mcp.tool()
    def seninja_set_ip(call: mcp.ToolCall, address: mcp.Address) -> dict:
        """Move the active state to an explicit instruction address.

        This is a simulation override, not evidence that the original path can reach it.

        :param address: New active instruction address.
        """
        _, manager = _manager_for(call, started=True)
        with manager.lock:
            _require_idle(manager)
            executor = manager.executor
            state = _active_state(manager)
            function_name = executor.bncache.get_function_name(address)
            if function_name is None:
                _error("address_not_in_function", f"No analyzed function contains {address:#x}.")
            state.set_ip(address)
            state.llil_ip = executor.bncache.get_llil_address(function_name, address)
            executor.state = None
            executor.set_current_state(state)
            return {"active_address": hex(state.get_ip()), "forced": True}

    @mcp.tool(read_only=True, idempotent=True)
    def seninja_coverage(
        call: mcp.ToolCall,
        function: mcp.Address | None = None,
        max_addresses: Annotated[int, mcp.Minimum(1), mcp.Maximum(10000)] = 1000,
    ) -> dict:
        """Return instruction addresses observed by this simulation, grouped by function.

        This is observed symbolic-execution coverage, not proof that unvisited code is
        unreachable. It does not report a percentage because analysis and path bounds
        may omit instructions.

        :param function: Optional address restricting results to one containing function.
        :param max_addresses: Maximum visited instruction addresses returned.
        """
        bv, manager = _manager_for(call, started=True)
        with manager.lock:
            selected = None
            if function is not None:
                functions = bv.get_functions_containing(function)
                selected = functions[0] if len(functions) == 1 else bv.get_function_at(function)
                if selected is None:
                    _error("function_not_found", f"No unambiguous function contains {function:#x}.")
            grouped = {}
            for address in sorted(manager.highlighted_state_history):
                functions = bv.get_functions_containing(address)
                current = functions[0] if functions else None
                if selected is not None and current != selected:
                    continue
                key = hex(current.start) if current is not None else "unmapped"
                entry = grouped.setdefault(
                    key,
                    {
                        "name": current.name if current is not None else None,
                        "function_address": key if current is not None else None,
                        "addresses": [],
                    },
                )
                entry["addresses"].append(hex(address))
            total = sum(len(entry["addresses"]) for entry in grouped.values())
            remaining = max_addresses
            result_groups = []
            for entry in grouped.values():
                if remaining <= 0:
                    break
                clipped = {**entry, "addresses": entry["addresses"][:remaining]}
                result_groups.append(clipped)
                remaining -= len(clipped["addresses"])
            return {
                "visited_instruction_count": total,
                "functions": result_groups,
                "truncated": total > max_addresses,
            }

    return (
        seninja_health,
        seninja_start,
        seninja_reset,
        seninja_set_register,
        seninja_write_memory,
        seninja_create_buffer,
        seninja_read_registers,
        seninja_read_memory,
        seninja_concretize_register,
        seninja_concretize_memory,
        seninja_run,
        seninja_states,
        seninja_select_state,
        seninja_save_state,
        seninja_merge_states,
        seninja_set_ip,
        seninja_coverage,
    )

