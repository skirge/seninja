from types import SimpleNamespace
from unittest.mock import patch

from ..expr import BVV, BVS
from ..memory.registers import Regs
from ..memory.sym_memory import Memory, Page
from ..os_models.null import NullOS
from ..sym_state import State


class CloneArch:
    def bits(self):
        return 64

    def getip_reg(self):
        return "ip"

    def regs_data(self):
        return {"ip": {"addr": 0, "size": 8, "sub": {}}}

    def flags_data(self):
        return ["z"]

    def flags_default(self, name):
        return 0


class CloneTarget(SimpleNamespace):
    def clone_with(self, os_model):
        fields = dict(vars(self))
        fields["os"] = os_model
        return CloneTarget(**fields)


def test_state_clone_preserves_values_and_isolates_mutations():
    target = CloneTarget(arch=CloneArch(), os=NullOS(), abi=object(),
                         syscall_abi=object(), layout=object())
    state = State(SimpleNamespace(init_with_zero=False), target)
    state.regs.ip = BVV(0x1000, 64)
    state.regs.temp0 = BVS("clone_temp", 8) + BVV(1, 8)
    state.events.append("original")
    state.insn_history.add(0x1000)
    state.llil_ip = 3
    state.symbolic_buffers.append(("buffer", 0x2000, None))
    state.mem.mmap(0x2000, 0x1000)
    state.mem.store(BVV(0x2000, 64), BVV(7, 8))
    hook = lambda *args: None
    state.mem.load_hooks.append(hook)
    state.mem.store_hooks.append(hook)
    symbol = BVS("clone_constraint", 8)
    state.solver.add_constraints(symbol == 9)

    # A fork must not initialize and discard fresh state resources or pages.
    with patch.object(State, "__init__", side_effect=AssertionError("State init")), \
         patch.object(Memory, "__init__", side_effect=AssertionError("Memory init")), \
         patch.object(Regs, "__init__", side_effect=AssertionError("Regs init")), \
         patch.object(Page, "__init__", side_effect=AssertionError("Page init")):
        child = state.copy()

    assert set(vars(child)) == set(vars(state))
    assert set(vars(child.mem)) == set(vars(state.mem))
    assert set(vars(child.regs)) == set(vars(state.regs))
    assert child.os is child.target.os and child.os is not state.os
    assert child.arch is state.arch
    assert child.abi is state.abi
    assert child.syscall_abi is state.syscall_abi
    assert child.layout is state.layout
    assert child.executor is state.executor
    assert child.mem.state is child and child.regs.state is child
    assert child.regs._mem.state is child and child.solver.state is child
    assert child.mem.symb_init is True
    assert child.mem.load_hooks == [hook] and child.mem.store_hooks == [hook]
    assert child.llil_ip == 3 and child.get_ip() == 0x1000
    assert child.symbolic_buffers == state.symbolic_buffers
    assert child.solver.evaluate(symbol).value == 9
    assert child.mem.pages[2] is state.mem.pages[2]

    child.mem.store(BVV(0x2000, 64), BVV(8, 8))
    child.regs.ip = BVV(0x3000, 64)
    child.regs.flags["z"] = BVV(1, 1)
    child.regs.temp0.interval.low = 5
    child.events.append("child")
    child.insn_history.add(0x3000)
    child.symbolic_buffers.clear()
    child.mem.load_hooks.clear()
    child.mem.store_hooks.clear()
    child.solver.add_constraints(symbol == 10)
    assert state.mem.load(BVV(0x2000, 64), 1).value == 7
    assert child.mem.load(BVV(0x2000, 64), 1).value == 8
    assert state.get_ip() == 0x1000
    assert state.regs.flags["z"].value == 0
    assert state.regs.temp0.interval.low == 0
    assert state.events == ["original"] and state.insn_history == {0x1000}
    assert len(state.symbolic_buffers) == 1
    assert state.mem.load_hooks == [hook] and state.mem.store_hooks == [hook]
    assert state.solver.satisfiable() and not child.solver.satisfiable()
