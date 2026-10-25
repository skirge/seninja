import traceback
import os

from binaryninjaui import Sidebar
from binaryninja import PluginCommand
from binaryninja import log_warn
from .utility.expr_wrap_util import split_bv_in_list
from .utility.bninja_util import get_address_after_merge
from .utility.string_util import (
    int_to_str,
    str_to_int,
    as_bytes,
    get_byte,
    str_to_bv_list,
    str_to_bv,
    constraint_alphanumeric_string,
    constraint_ascii_string
)
from .models import function_models as seninja_models
from .expr import BVV, BVS, BV, And, Or, ITE
from . import settings
from .apis import (
    get_current_state,
    register_hook,
    register_logger,
    get_stdin_bv,
    get_stdout_bv,
    reload_settings
)

from .globals import uimanager_registry
from .ui.ui_manager import UIManager
from .ui.seninja_widget import SENinjaWidgetType

import sys
sys.set_int_max_str_digits(0)

Sidebar.addSidebarWidgetType(SENinjaWidgetType())

PluginCommand.register(
    "SENinja\\Setup argv...",
    "Setup argv for the current function",
    lambda bv: uimanager_registry.get_or_create(bv.file.session_id).launch_argv_dialog() if bv.file else None
)
PluginCommand.register(
    "SENinja\\Export setup snippet",
    "Generate and copy a Python snippet that restores current SENinja setup",
    lambda bv: uimanager_registry.get_or_create(bv.file.session_id).export_session_setup_snippet() if bv.file else None
)
PluginCommand.register_for_address(
    "SENinja\\Select state",
    "Select the state at the current address",
    lambda bv, addr: uimanager_registry.get_or_create(bv.file.session_id).async_change_current_state(addr) if bv.file else None
)
PluginCommand.register_for_address(
    "SENinja\\Set ip",
    "Set the instruction pointer of the current state to the selected address",
    lambda bv, addr: uimanager_registry.get_or_create(bv.file.session_id).async_change_active_state_ip(addr) if bv.file else None
)
PluginCommand.register_for_address(
    "SENinja\\Merge states",
    "Merge all the states at the current address",
    lambda bv, addr: uimanager_registry.get_or_create(bv.file.session_id).async_merge_states(addr) if bv.file else None
)
PluginCommand.register_for_address(
    "SENinja\\Mark as address to reach",
    "Set the destination address",
    lambda bv, addr: uimanager_registry.get_or_create(bv.file.session_id).set_run_target(addr) if bv.file else None
)
PluginCommand.register_for_address(
    "SENinja\\Mark as address to avoid",
    "Set the avoid address",
    lambda bv, addr: uimanager_registry.get_or_create(bv.file.session_id).set_run_avoid(addr) if bv.file else None
)


try:
    import binaryninja.mcp  # noqa: F401 -- Probe for the optional native plugin API.
except ModuleNotFoundError as exc:
    if exc.name != "binaryninja.mcp":
        raise
    log_warn("SENinja MCP tools require a Binary Ninja build with binaryninja.mcp.")
else:
    from .mcp_tools import register_tools

    _mcp_tools = register_tools()
