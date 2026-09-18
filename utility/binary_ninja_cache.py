import json

from binaryninja import Settings
from .bninja_util import (
    get_function
)

BOOLEAN_SETTINGS = {
    "memory.concretize_unconstrained",
    "memory.use_heuristic_find_base",
    "memory.check_unmapped",
    "use_bn_jumptable_targets",
    "check_division_by_zero",
    "dont_use_special_handlers",
    "save_unsat",
    "single_llil_step",
    "save_state_history",
    "models.use_atox_slow_model",
    "init_reg_mem_with_zero",
}
NUMBER_SETTINGS = {
    "memory.limit_pages_limit",
    "stack_size",
    "exploration_timeout",
    "models.max_size_symb_string",
}


def _migrate_legacy_setting(settings, name: str):
    key = "seninja." + name
    try:
        value = json.loads(settings.get_json(key))
    except (TypeError, ValueError):
        return

    if not isinstance(value, str):
        return

    if name in BOOLEAN_SETTINGS:
        normalized = value.lower()
        if normalized in {"true", "false"}:
            settings.set_bool(key, normalized == "true")
    elif name in NUMBER_SETTINGS:
        try:
            settings.set_integer(key, int(value))
        except ValueError:
            return


def migrate_legacy_settings():
    settings = Settings()
    for name in BOOLEAN_SETTINGS | NUMBER_SETTINGS:
        _migrate_legacy_setting(settings, name)


def get_seninja_setting(name: str):
    settings = Settings()
    key = "seninja." + name
    _migrate_legacy_setting(settings, name)
    if name in BOOLEAN_SETTINGS:
        return "true" if settings.get_bool(key) else "false"
    if name in NUMBER_SETTINGS:
        return str(settings.get_integer(key))
    return settings.get_string(key)


def set_seninja_setting(name: str, value):
    settings = Settings()
    key = "seninja." + name
    if name in BOOLEAN_SETTINGS:
        return settings.set_bool(key, str(value).lower() == "true")
    if name in NUMBER_SETTINGS:
        return settings.set_integer(key, int(value))
    return settings.set_string(key, str(value))


class BNCache(object):
    def __init__(self, bv):
        self.bv = bv
        self.addr_to_func_cache = dict()
        self.name_to_func_cache = dict()
        self.func_name_cache = dict()
        self.llil_cache = dict()
        self.llil_addr_cache = dict()
        self.addr_cache = dict()
        self.disasm_cache = dict()
        self.instruction_len_cache = dict()
        self.settings = dict()

    def reset(self):
        self.addr_to_func_cache = dict()
        self.name_to_func_cache = dict()
        self.func_name_cache = dict()
        self.llil_cache = dict()
        self.llil_addr_cache = dict()
        self.addr_cache = dict()
        self.disasm_cache = dict()
        self.instruction_len_cache = dict()
        self.settings = dict()

    def get_function(self, address):
        if address in self.addr_to_func_cache:
            return self.addr_to_func_cache[address]
        function = get_function(self.bv, address)
        self.addr_to_func_cache[address] = function
        return function

    def get_function_name(self, address):
        if address in self.func_name_cache:
            return self.func_name_cache[address]
        function = self.get_function(address)
        if function is None:
            return None
        function_name = function.name
        if function_name[0] == "_":
            function_name = function_name[1:]
        self.func_name_cache[address] = function_name
        self.name_to_func_cache[function_name] = function
        return function_name

    def get_llil(self, func_name, llil_addr):
        if (func_name, llil_addr) in self.llil_cache:
            return self.llil_cache[
                (func_name, llil_addr)
            ]
        func = self.name_to_func_cache[func_name]
        expr = func.llil[llil_addr]
        self.llil_cache[
            (func_name, llil_addr)
        ] = expr
        return expr

    def get_llil_address(self, func_name, address):
        if (func_name, address) in self.llil_addr_cache:
            return self.llil_addr_cache[
                (func_name, address)
            ]
        func = self.name_to_func_cache[func_name]
        llil_addr = func.llil.get_instruction_start(address, func.arch)
        self.llil_addr_cache[
            (func_name, address)
        ] = llil_addr
        return llil_addr

    def get_address(self, func_name, llil_addr):
        if (func_name, llil_addr) in self.addr_cache:
            return self.addr_cache[
                (func_name, llil_addr)
            ]
        addr = self.get_llil(func_name, llil_addr).address
        self.addr_cache[
            (func_name, llil_addr)
        ] = addr
        return addr

    def get_disasm(self, address):
        if address in self.disasm_cache:
            return self.disasm_cache[address]
        func = self.get_function(address)
        disasm = self.bv.get_disassembly(address, func.arch)
        self.disasm_cache[address] = disasm
        return disasm

    def get_instruction_len(self, address):
        if address in self.instruction_len_cache:
            return self.instruction_len_cache[address]

        ret_len = self.bv.get_instruction_length(address)
        self.instruction_len_cache[address] = ret_len
        return ret_len

    def get_setting(self, name: str):
        if name in self.settings:
            return self.settings[name]

        val = get_seninja_setting(name)
        self.settings[name] = val
        return val
