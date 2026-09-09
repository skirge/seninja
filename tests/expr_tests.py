import z3

from ..expr import BVV, BVS


def _prove_equal(a_z3, b_z3):
    # Returns True iff a_z3 == b_z3 is valid (i.e. their negation is UNSAT).
    s = z3.Solver()
    s.add(a_z3 != b_z3)
    return s.check() == z3.unsat


def test_bvv_byteswap_16():
    r = BVV(0x1234, 16).ByteSwap()
    assert r.size == 16
    assert r.value == 0x3412


def test_bvv_byteswap_32():
    r = BVV(0x11223344, 32).ByteSwap()
    assert r.size == 32
    assert r.value == 0x44332211


def test_bvv_byteswap_64():
    r = BVV(0x0123456789abcdef, 64).ByteSwap()
    assert r.size == 64
    assert r.value == 0xefcdab8967452301


def test_bvv_byteswap_8_identity():
    r = BVV(0xab, 8).ByteSwap()
    assert r.size == 8
    assert r.value == 0xab


def test_bvv_byteswap_involution():
    for value, size in [(0xdeadbeef, 32), (0x1122334455667788, 64), (0xfeed, 16)]:
        r = BVV(value, size).ByteSwap().ByteSwap()
        assert r.size == size
        assert r.value == value


def test_bvv_byteswap_zero_and_max():
    r = BVV(0, 32).ByteSwap()
    assert r.value == 0
    r = BVV(0xffffffff, 32).ByteSwap()
    assert r.value == 0xffffffff


def test_bvv_byteswap_invalid_size_raises():
    try:
        BVV(0x1, 7).ByteSwap()
    except ValueError:
        return
    assert False, "expected ValueError on non-byte-aligned size"


def test_bvs_byteswap_size_preserved():
    x = BVS("x", 32)
    r = x.ByteSwap()
    assert r.size == 32


def test_bvs_byteswap_matches_bvv_16():
    x = BVS("x16", 16)
    swapped = x.ByteSwap()
    concrete_in = 0xabcd
    expected = BVV(concrete_in, 16).ByteSwap().value

    substituted = z3.substitute(swapped.z3obj, (x.z3obj, z3.BitVecVal(concrete_in, 16)))
    assert _prove_equal(substituted, z3.BitVecVal(expected, 16))


def test_bvs_byteswap_matches_bvv_32():
    x = BVS("x32", 32)
    swapped = x.ByteSwap()
    concrete_in = 0xdeadbeef
    expected = BVV(concrete_in, 32).ByteSwap().value

    substituted = z3.substitute(swapped.z3obj, (x.z3obj, z3.BitVecVal(concrete_in, 32)))
    assert _prove_equal(substituted, z3.BitVecVal(expected, 32))


def test_bvs_byteswap_matches_bvv_64():
    x = BVS("x64", 64)
    swapped = x.ByteSwap()
    concrete_in = 0x0123456789abcdef
    expected = BVV(concrete_in, 64).ByteSwap().value

    substituted = z3.substitute(swapped.z3obj, (x.z3obj, z3.BitVecVal(concrete_in, 64)))
    assert _prove_equal(substituted, z3.BitVecVal(expected, 64))


def test_bvs_byteswap_involution_symbolic():
    # Prove for all symbolic x: ByteSwap(ByteSwap(x)) == x
    for size in (16, 32, 64):
        x = BVS("y%d" % size, size)
        r = x.ByteSwap().ByteSwap()
        assert r.size == size
        assert _prove_equal(r.z3obj, x.z3obj)


def test_bvs_byteswap_equivalent_to_z3_bswap_32():
    # Cross-check against z3's own byte-permutation via Concat/Extract.
    x = BVS("z32", 32)
    swapped = x.ByteSwap()
    ref = z3.Concat(
        z3.Extract(7, 0, x.z3obj),
        z3.Extract(15, 8, x.z3obj),
        z3.Extract(23, 16, x.z3obj),
        z3.Extract(31, 24, x.z3obj),
    )
    assert _prove_equal(swapped.z3obj, ref)


def test_bvs_byteswap_invalid_size_raises():
    x = BVS("bad", 12)
    try:
        x.ByteSwap()
    except ValueError:
        return
    assert False, "expected ValueError on non-byte-aligned size"
