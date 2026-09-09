"""Shared helpers for SENinja testcase snippets.

Usage in Binary Ninja Python console:
    from bin.snippets import tc_01_stack_overflow
    tc_01_stack_overflow.setup()
"""

import borzacchiello_seninja as seninja
from borzacchiello_seninja.globals import uimanager_registry


def _find_function_start(bv, names):
    for f in bv.functions:
        for n in names:
            if f.name == n or f.name.endswith(n):
                return f.start
    return None


def _ensure_symbolic_buffer(state, name, size, constraint_name):
    existing = {b[0].name for b in state.symbolic_buffers}
    if name in existing:
        return

    buff = seninja.mk_symb_buffer(state, name, size)
    if constraint_name == "ASCII string":
        seninja.constraint_ascii_string(buff, state)
    elif constraint_name == "Alphanumeric string":
        seninja.constraint_alphanumeric_string(buff, state)


def apply_testcase(
    testcase_name,
    profile_name,
    entry_candidates,
    target_candidates,
    avoid_candidates,
    buffer_name,
    buffer_size,
    buffer_constraint,
):
    uim = uimanager_registry.get_active()
    assert uim is not None, "No active Binary Ninja UI context"
    bv = uim.bv
    assert bv is not None, "No active BinaryView"

    if hasattr(uim, "apply_hunting_profile"):
        uim.apply_hunting_profile(profile_name)

    if not uim.symbolic_started():
        uim.start_se()

    # Move active state to desired entry if available.
    entry = _find_function_start(bv, entry_candidates)
    if entry is not None:
        uim.async_change_active_state_ip(entry)

    # Configure search target/avoid from function names.
    for target_name in target_candidates:
        addr = _find_function_start(bv, [target_name])
        if addr is not None:
            uim.set_run_target(addr)

    for avoid_name in avoid_candidates:
        addr = _find_function_start(bv, [avoid_name])
        if addr is not None:
            uim.set_run_avoid(addr)

    state = seninja.get_current_state()
    assert state is not None, "No active symbolic state"
    _ensure_symbolic_buffer(state, buffer_name, buffer_size, buffer_constraint)

    print("SENinja testcase setup complete:")
    print("  testcase:", testcase_name)
    print("  profile:", profile_name)
    print("  entry:", hex(entry) if entry is not None else "not found")
    print("  target candidates:", target_candidates)
    print("  avoid candidates:", avoid_candidates)
    print("  symbolic buffer:", buffer_name, buffer_size, buffer_constraint)
