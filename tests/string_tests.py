from types import SimpleNamespace
from unittest.mock import patch

from ..expr import BVS, BVV
from ..memory.sym_flat_memory_not_paged import MemoryConcreteFlatNotPaged
from ..memory.sym_memory import Memory
from ..models import libc, string


class StringMemory(MemoryConcreteFlatNotPaged):
    store_list = Memory.store_list


def _format(fmt, args, expected, string_data=b"hello"):
    dst, fmt_ptr, str_ptr = (BVV(addr, 64) for addr in (0x1000, 0x2000, 0x3000))
    mem = StringMemory("sprintf")
    for address, data in ((fmt_ptr, fmt), (str_ptr, string_data)):
        mem.store_list(address, [BVV(c, 8) for c in data + b"\0"])
    # Sentinels detect missing termination and writes outside the result.
    for offset in range(-1, len(expected) + 2):
        mem.store(dst + offset, BVV(0xAA, 8))
    state = SimpleNamespace(
        mem=mem, arch=SimpleNamespace(bits=lambda: 64), events=[],
        executor=SimpleNamespace(bncache=SimpleNamespace(get_setting=lambda key: "64")),
    )
    arguments = [dst, fmt_ptr] + args

    def get_arg(state, index, size, view):
        value = arguments[index - 1]
        assert value.size == size * 8
        return value

    with patch.object(string, "get_arg_k", side_effect=get_arg), \
         patch.object(libc, "get_arg_k", side_effect=get_arg):
        result = string.sprintf_handler(state, None)

    assert result.size == 32 and result.value == len(expected)
    for offset, value in enumerate(expected):
        assert mem.load(dst + offset, 1).simplify().eq(value)
    assert mem.load(dst + len(expected), 1).value == 0
    assert mem.load(dst + -1, 1).value == 0xAA
    assert mem.load(dst + len(expected) + 1, 1).value == 0xAA


def test_sprintf_empty_and_literal_formats():
    for fmt, expected in ((b"", b""), (b"plain text", b"plain text"),
                          (b"%%d %%", b"%d %")):
        _format(fmt, [], [BVV(c, 8) for c in expected])


def test_sprintf_conversions_and_trailing_text():
    expected = b"% -1 4294967295 ab AB A hello tail"
    _format(
        b"%% %d %u %x %X %c %s tail",
        [BVV(0xFFFFFFFF, 32), BVV(0xFFFFFFFF, 32), BVV(0xAB, 32),
         BVV(0xAB, 32), BVV(ord("A"), 8), BVV(0x3000, 64)],
        [BVV(c, 8) for c in expected],
    )


def test_sprintf_preserves_symbolic_character():
    character = BVS("sprintf_character", 8)
    _format(b"[%c]", [character], [BVV(ord("["), 8), character, BVV(ord("]"), 8)])
