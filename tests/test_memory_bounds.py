from types import SimpleNamespace

import pytest

from ..expr import BVV
from ..memory.sym_memory import Memory
from ..utility import exceptions


def _memory(size):
    state = SimpleNamespace(get_ip=lambda: 0x401000)
    memory = Memory(state, page_size=0x1000, bits=64)
    address = memory.allocate(size)
    return memory, address >> memory.index_bits


def test_last_allocated_byte_is_accessible():
    memory, page = _memory(2)

    memory._store(page, BVV(1, memory.index_bits), BVV(0x41, 8))

    assert memory._load(page, BVV(1, memory.index_bits)).value == 0x41


def test_first_byte_after_allocation_rejects_store():
    memory, page = _memory(2)

    with pytest.raises(exceptions.UnmappedWrite) as caught:
        memory._store(page, BVV(2, memory.index_bits), BVV(0x41, 8))

    assert caught.value.pc == 0x401000


def test_first_byte_after_allocation_rejects_load():
    memory, page = _memory(2)

    with pytest.raises(exceptions.UnmappedRead) as caught:
        memory._load(page, BVV(2, memory.index_bits))

    assert caught.value.pc == 0x401000
