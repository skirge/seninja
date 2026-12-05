"""Exercise SENinja's MCP adapter without loading the Binary Ninja UI."""

import importlib.util
import sys
import threading
import types
import unittest
from pathlib import Path
from unittest.mock import patch


class ToolError(Exception):
    def __init__(self, code, message, details=None):
        super().__init__(message)
        self.code = code
        self.details = details


class Marker:
    def __init__(self, *values):
        self.values = values


class Expr:
    def __init__(self, value, size, *, symbolic=False, name=None):
        self.value = value
        self.size = size
        self.symbolic = symbolic
        self.name = name
        self.z3obj = self

    def sexpr(self):
        return self.name or hex(self.value)

    def Extract(self, high, low):
        width = high - low + 1
        return Expr((self.value >> low) & ((1 << width) - 1), width, symbolic=self.symbolic)

    def __eq__(self, other):
        return ("eq", self, other)

    def __ge__(self, other):
        return ("ge", self, other)

    def __le__(self, other):
        return ("le", self, other)


def bvv(value, size):
    return Expr(value & ((1 << size) - 1), size)


def bvs(name, size):
    return Expr(0, size, symbolic=True, name=name)


class FakeSolver:
    def __init__(self):
        self.assertions = []

    def evaluate(self, expr, extra_constraints=None):
        return bvv(expr.value, expr.size)

    def evaluate_upto(self, expr, count, extra_constraints=None):
        return [bvv(expr.value, expr.size)]

    def add_constraints(self, *constraints):
        self.assertions.extend(constraints)

    def satisfiable(self, extra_constraints=None):
        return True


class FakeArch:
    def bits(self):
        return 64

    def getip_reg(self):
        return "rip"

    def regs_data(self):
        return {"rax": {}, "rip": {}}


class FakeRegs:
    def __init__(self):
        self.rax = bvs("rax_init", 64)
        self.rip = bvv(0x1000, 64)
        self.flags = {"zf": bvs("zf", 1)}

    def has_reg(self, name):
        return name in {"rax", "rip"}


class FakeMemory:
    def __init__(self):
        self.next_address = 0x8000
        self.allocations = []
        self.values = {}

    def get_regions(self):
        return [(0x1000, 0x1000)]

    def allocate(self, size):
        address = self.next_address
        self.next_address += size
        self.allocations.append((address, size))
        return address

    def store_list(self, address, values):
        for offset, value in enumerate(values):
            self.values[address + offset] = value

    def store(self, address, value):
        self.values[address] = value

    def load(self, address, size):
        value = 0
        is_symbolic = False
        for offset in range(size):
            byte = self.values.get(address + offset, bvv(0, 8))
            value = (value << 8) | byte.value
            is_symbolic |= byte.symbolic
        return Expr(value, size * 8, symbolic=is_symbolic)


class FakeState:
    def __init__(self, executor, address):
        self.executor = executor
        self.arch = FakeArch()
        self.regs = FakeRegs()
        self.regs.rip = bvv(address, 64)
        self.solver = FakeSolver()
        self.mem = FakeMemory()
        self.symbolic_buffers = []

    def get_ip(self):
        return self.regs.rip.value

    def copy(self):
        return self


class FakeFringe:
    def __init__(self):
        self._deferred = {}
        self.errored = []
        self.exploitable = []
        self.avoided = []
        self.exited = []
        self.unsat = []

    @property
    def deferred(self):
        return [state for states in self._deferred.values() for state in states]


class FakeExecutor:
    def __init__(self, view, address, manager):
        self.view = view
        self.manager = manager
        self.arch = FakeArch()
        self.fringe = FakeFringe()
        self.state = FakeState(self, address)
        self._last_error = None

    @property
    def last_error(self):
        return self._last_error

    def execute_one(self):
        self.state.regs.rip = bvv(self.state.get_ip() + 1, 64)
        self.manager.highlighted_state_history.add(self.state.get_ip())


class FakeSearcher:
    def __init__(self, executor):
        self.executor = executor
        self.target = None
        self.avoid = []

    def set_target(self, target):
        self.target = target


class FakeManager:
    def __init__(self):
        self.lock = threading.RLock()
        self.executor = None
        self.dfs_searcher = None
        self.bfs_searcher = None
        self.searcher_tags = {}
        self.highlighted_state_history = set()
        self.running = False
        self.stop = False
        self._bv = None

    def _set_colors(self, reset=False):
        pass

    def reset_state_history_highlight(self):
        self.highlighted_state_history.clear()


class FakeRegistry:
    def __init__(self):
        self.managers = {}

    def get_or_create(self, session_id):
        return self.managers.setdefault(session_id, FakeManager())


def load_adapter():
    registry = {}
    mcp = types.ModuleType("binaryninja.mcp")
    mcp.ToolError = ToolError
    mcp.ToolCall = object
    mcp.Address = int
    mcp.IntegerExpression = int
    mcp.Minimum = Marker
    mcp.Maximum = Marker
    mcp.NonEmpty = Marker

    def tool(**annotations):
        def decorate(function):
            registry[function.__name__] = (function, annotations)
            return function

        return decorate

    mcp.tool = tool
    binaryninja = types.ModuleType("binaryninja")
    binaryninja.mcp = mcp

    package_name = "seninja_mcp_test"
    package = types.ModuleType(package_name)
    package.__path__ = []
    expr = types.ModuleType(f"{package_name}.expr")
    expr.BVS = bvs
    expr.BVV = bvv
    expr.And = lambda *values: ("and", values)
    expr.Or = lambda *values: ("or", values)
    globals_module = types.ModuleType(f"{package_name}.globals")
    globals_module.uimanager_registry = FakeRegistry()
    searcher_module = types.ModuleType(f"{package_name}.multipath.searcher")
    searcher_module.DFSSearcher = FakeSearcher
    searcher_module.BFSSearcher = FakeSearcher
    multipath = types.ModuleType(f"{package_name}.multipath")
    multipath.searcher = searcher_module
    executor_module = types.ModuleType(f"{package_name}.sym_executor")
    executor_module.SymbolicExecutor = FakeExecutor
    utility = types.ModuleType(f"{package_name}.utility")
    wrap = types.ModuleType(f"{package_name}.utility.expr_wrap_util")
    wrap.symbolic = lambda expr_value: expr_value.symbolic
    strings = types.ModuleType(f"{package_name}.utility.string_util")
    strings.constraint_alphanumeric_string = lambda buffer, state: None
    strings.constraint_ascii_string = lambda buffer, state: None

    modules = {
        "binaryninja": binaryninja,
        "binaryninja.mcp": mcp,
        package_name: package,
        f"{package_name}.expr": expr,
        f"{package_name}.globals": globals_module,
        f"{package_name}.multipath": multipath,
        f"{package_name}.multipath.searcher": searcher_module,
        f"{package_name}.sym_executor": executor_module,
        f"{package_name}.utility": utility,
        f"{package_name}.utility.expr_wrap_util": wrap,
        f"{package_name}.utility.string_util": strings,
    }
    path = Path(__file__).resolve().parents[1] / "mcp_tools.py"
    spec = importlib.util.spec_from_file_location(f"{package_name}.mcp_tools", path)
    adapter = importlib.util.module_from_spec(spec)
    modules[spec.name] = adapter
    with patch.dict(sys.modules, modules):
        spec.loader.exec_module(adapter)
        adapter.register_tools()
    return adapter, registry, globals_module.uimanager_registry


class FakeCall:
    def __init__(self):
        self.binary_view = types.SimpleNamespace(
            file=types.SimpleNamespace(session_id=7),
            get_functions_containing=lambda address: [],
        )
        self.is_cancelled = False

    def report_progress(self, progress, total, message=""):
        pass


class McpToolsTest(unittest.TestCase):
    def setUp(self):
        self.adapter, self.tools, self.manager_registry = load_adapter()
        self.call = FakeCall()

    def invoke(self, suffix, **arguments):
        return self.tools[f"seninja_{suffix}"][0](self.call, **arguments)

    def test_registration_and_annotations(self):
        self.assertEqual(len(self.tools), 17)
        self.assertTrue(self.tools["seninja_health"][1]["read_only"])
        self.assertTrue(self.tools["seninja_coverage"][1]["idempotent"])
        self.assertTrue(self.tools["seninja_reset"][1]["destructive"])

    def test_start_concretizes_registers_and_flags(self):
        result = self.invoke("start", address=0x1000, concretize_uninitialized=True)
        self.assertEqual(result["address"], "0x1000")
        self.assertEqual(set(result["concretized_registers"]), {"rax", "flag:zf"})
        self.assertTrue(result["health"]["healthy"])
        with self.assertRaises(ToolError) as caught:
            self.invoke("start", address=0x2000, concretize_uninitialized=True)
        self.assertEqual(caught.exception.code, "already_started")

    def test_concrete_setup_and_bounded_run(self):
        self.invoke("start", address=0x1000, concretize_uninitialized=True)
        self.invoke("set_register", register="rax", value=0x4142)
        registers = self.invoke(
            "read_registers", registers=["rax"], solutions=1, include_expressions=False
        )
        self.assertEqual(registers["registers"]["rax"]["values"], ["0x4142"])
        result = self.invoke(
            "run",
            mode="steps",
            target=None,
            avoid=None,
            max_steps=3,
            timeout_ms=1000,
            max_states=128,
            max_rss_mb=4096,
        )
        self.assertEqual(result["steps"], 3)
        self.assertEqual(result["stopped_reason"], "step_limit")
        self.assertEqual(result["health"]["active_address"], "0x1003")
        self.assertFalse(result["health"]["running"])

    def test_invalid_buffer_does_not_allocate(self):
        self.invoke("start", address=0x1000, concretize_uninitialized=True)
        state = self.manager_registry.get_or_create(7).executor.state
        with self.assertRaises(ToolError) as caught:
            self.invoke(
                "create_buffer",
                size=1,
                kind="concrete",
                name="input",
                data_hex="4142",
                charset="any",
                bind_register=None,
                zero_terminate=False,
            )
        self.assertEqual(caught.exception.code, "input_too_large")
        self.assertEqual(state.mem.allocations, [])

    def test_health_counts_terminal_states_and_constraints(self):
        self.invoke("start", address=0x1000, concretize_uninitialized=True)
        manager = self.manager_registry.get_or_create(7)
        terminal = FakeState(manager.executor, 0x2000)
        terminal.solver.assertions.extend([1, 2, 3])
        manager.executor.fringe.errored.append(("test", terminal))
        health = self.invoke(
            "health", max_states=2, max_constraints=3, max_rss_mb=4096
        )
        self.assertEqual(health["retained_state_count"], 2)
        self.assertEqual(health["max_path_constraints"], 3)
        self.assertIn("state_limit", health["warnings"])
        self.assertIn("constraint_limit", health["warnings"])

    def test_states_reports_last_executor_error(self):
        self.invoke("start", address=0x1000, concretize_uninitialized=True)
        executor = self.manager_registry.get_or_create(7).executor
        error = RuntimeError("unmapped write at 0x401000")
        error.pc = 0x401000
        executor._last_error = error

        states = self.invoke("states", max_items=128)

        self.assertEqual(
            states["last_error"],
            {
                "type": "RuntimeError",
                "message": "unmapped write at 0x401000",
                "address": "0x401000",
            },
        )

    def test_direct_run_stops_when_engine_switches_state(self):
        self.invoke("start", address=0x1000, concretize_uninitialized=True)
        executor = self.manager_registry.get_or_create(7).executor

        def switch_state():
            executor.state = FakeState(executor, 0x2000)

        executor.execute_one = switch_state
        result = self.invoke(
            "run",
            mode="address",
            target=0x3000,
            avoid=None,
            max_steps=10,
            timeout_ms=1000,
            max_states=128,
            max_constraints=10000,
            max_rss_mb=4096,
        )
        self.assertEqual(result["steps"], 1)
        self.assertEqual(result["stopped_reason"], "active_path_ended")

    def test_reset_discards_session(self):
        self.invoke("start", address=0x1000, concretize_uninitialized=True)
        result = self.invoke("reset")
        self.assertTrue(result["reset"])
        self.assertEqual(result["cleanup_warnings"], [])
        self.assertIsNone(self.manager_registry.get_or_create(7).executor)

    def test_exhausted_session_remains_inspectable(self):
        self.invoke("start", address=0x1000, concretize_uninitialized=True)
        self.manager_registry.get_or_create(7).executor.state = None
        states = self.invoke("states", max_items=10)
        self.assertIsNone(states["active"])
        with self.assertRaises(ToolError) as caught:
            self.invoke("set_register", register="rax", value=1)
        self.assertEqual(caught.exception.code, "no_active_state")


if __name__ == "__main__":
    unittest.main()
