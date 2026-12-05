import math
from collections import namedtuple
from ..utility.expr_wrap_util import symbolic, split_bv, heuristic_find_base
from ..utility.string_util import str_to_bv
from ..utility import exceptions
from ..utility import bninja_util
from ..expr import BV, BVV, Bool, Or, ITE
from .memory_object import MemoryObj
from .memory_abstract import MemoryAbstract
from ..globals import logger

# bytes: byte array; index: int
InitData = namedtuple('InitData', ['bytes', 'index'])


class Page(object):
    def __init__(self, addr: int, size: int = 0x1000, bits: int = 12, init: InitData = None, writable = True, real_size = 0):
        self.addr = addr
        self.size = size
        self.bits = bits
        self.dirty = False
        self.writable = writable
        self.mo = MemoryObj("%Xh" % addr, bits)
        self._init = init
        self._lazycopy = 0
        self.real_size = real_size if real_size > 0 else size


    def lazy_init(self):
        if self._init is not None:
            start = BVV(self._init.index, self.bits)
            val = self._init.bytes
            assert len(val) + self._init.index <= self.size
            for i in range(len(val)):
                subval = val[i]
                self.mo.store(start + i, BVV(subval, 8))
            self._init = None

    def store(self, index: BV, value: BV, condition: Bool = None):
        if not self.writable:
            logger.log_debug(f"Writing to not writable page at index = {index}")
        self.dirty = True

        self.lazy_init()
        if self._lazycopy > 0:
            self._lazycopy -= 1
            new_page = Page(self.addr, self.size, self.bits)
            new_page.mo = self.mo.copy()
            return new_page.store(index, value)

        index = index.simplify()
        self.mo.store(index, value, condition)
        return self

    def load(self, index: BV):
        self.lazy_init()
        return self.mo.load(index)

    def copy(self):
        self._lazycopy += 1
        return self


class Memory(MemoryAbstract):
    CHECK_SYMB_ADDR_WITH_SOLVER = False

    def __init__(self, state, page_size=0x1000, bits=64, symb_uninitialized=False, is_arm=False):
        # page_size must be a power of 2
        assert (page_size & (page_size - 1)) == 0, f"page_size must be power of 2, got 0x{page_size:x}"
        self.bits = bits
        self.state = state
        self.pages = dict()
        self.page_size = page_size
        self.index_bits = math.ceil(math.log(page_size, 2))
        self.pages[0xDEADC0DE] = Page(0xDEADC0DE, 2*self.page_size, self.index_bits)
        self.pages[0x0] = Page(0x0, 2*self.page_size, self.index_bits)
        self.symb_init = symb_uninitialized
        self.load_hooks = []
        self.store_hooks = []
        self.mmap(0xDEAD0000, 0x10000)
        if is_arm:
            # ARM Memory Map
            self.mmap(0x40000000, (0x400FFFFF - 0x40000000)+1)
            self.mmap(0x42000000, (0x43FFFFFF - 0x42000000)+1)
            self.mmap(0x30000000, 0x00800000)
            self.mmap(0x20250000, 0x00080000)
            self.mmap(0x80000000, 0x02000000)
            self.mmap(0x20380000, 0x00080000)
            self.mmap(0x20000000, 0x00040000)
            self.mmap(0x202c0000, 0x00008000)
            self.mmap(0x202c8000, 0x00008000)

    def __str__(self):
        return "<SymMemory, %d pages>" % len(self.pages)

    def __repr__(self):
        return self.__str__()

    def get_assertions_for_page(self, page_addr):
        if page_addr not in self.pages:
            return None

        return self.pages[page_addr].mo.bvarray.get_assertions()

    def mmap(self, address: int, size: int, init: InitData = None, writable = True, real_size = 0):
        assert address % self.page_size == 0, f"mmap: address 0x{address:x} not aligned to page_size 0x{self.page_size:x}"
        assert size % self.page_size == 0, f"mmap: size 0x{size:x} not multiple of page_size 0x{self.page_size:x}"
        assert size >= real_size, f"size {hex(size)} too small when real_size={hex(real_size)}"



        init_val = None
        init_index = None
        if init is not None:
            init_val = init.bytes
            init_index = init.index
            data_index_i = 0
            data_index_f = self.page_size - init_index

        if not self.symb_init:
            # zero initialize
            if init_val is None:
                init_val = b"\x00" * size
                init_index = 0
            init_val = b"\x00" * init_index + init_val  # fill begin
            init_val = init_val + b"\x00" * \
                (self.page_size % len(init_val))  # fill end
            init_index = 0
            data_index_i = 0
            data_index_f = self.page_size

        i = 0
        for a in range(
            address // self.page_size,
            address // self.page_size + size // self.page_size,
            1
        ):
            if True:
                init_data = None
                if init_index is not None:
                    init_data = InitData(
                        init_val[data_index_i: data_index_f],
                        init_index)
                    init_index = 0  # only the first page has a starting index
                    data_index_i = data_index_f
                    data_index_f = data_index_i + self.page_size
            if a not in self.pages:
                self.pages[a] = Page(
                    a, self.page_size, self.index_bits, init_data, writable, self.page_size if real_size > self.page_size else real_size)
            else:
                logger.log_info("remapping the same page '%s'" % hex(a))
                if self.pages[a].writable != writable:
                    logger.log_info("changing writable flag for page '%s'" % hex(a))
                    self.pages[a].writable = writable
            if real_size > 0:
                real_size -= self.page_size
            i += 1

    def is_mapped(self, address: int):
        return address >> self.index_bits in self.pages

    def _handle_symbolic_address(self, address: BV, size: int, op_type: str):

        if isinstance(address, BVV):
            return address, None, None
        if Memory.CHECK_SYMB_ADDR_WITH_SOLVER and not self.state.solver.symbolic(address):  # check with solver
            return self.state.solver.evaluate(address), None, None

        logger.log_warn("WARNING: memory %s, symbolic memory access" % op_type)
        symb_access_mode = self.state.executor.bncache.get_setting(
            "memory.symb_address_mode")
        page_limit = int(self.state.executor.bncache.get_setting(
            "memory.limit_pages_limit"))
        concretize_unconstrained = self.state.executor.bncache.get_setting(
            "memory.concretize_unconstrained") == 'true'
        use_heuristic_find_base = self.state.executor.bncache.get_setting(
            "memory.use_heuristic_find_base") == 'true'
        min_addr = None
        max_addr = None
        min_addr_approx = address.interval.low
        max_addr_approx = address.interval.high
        heuristic_base = None

        if concretize_unconstrained:
            min_addr_approx = address.interval.low
            max_addr_approx = address.interval.high

            if max_addr_approx - min_addr_approx == 2**self.state.arch.bits() - 1:
                # slow path. let's use the solver to validate
                min_addr = self.state.solver.min(address)
                max_addr = self.state.solver.max(address)

                if max_addr - min_addr == 2**self.state.arch.bits() - 1:
                    # unconstrained case
                    logger.log_warn(
                        "WARNING: memory %s, concretizing mem access to a newly allocated address (\"concretize_unconstrained\" policy)" % op_type)
                    address_conc = self.get_unmapped(
                        size // self.page_size + 1, from_end=False) * self.page_size
                    self.mmap(address_conc,
                              (size // self.page_size + 1) * self.page_size)
                    self.state.solver.add_constraints(address == address_conc)
                    address = BVV(address_conc, address.size)
                    return address, min_addr, max_addr

        if symb_access_mode == "concretization":
            logger.log_warn(
                "WARNING: memory %s, concretizing mem access (\"concretization\" policy)" % op_type)
            heuristic_base = heuristic_find_base(
                address) if heuristic_base is None else heuristic_base
            if use_heuristic_find_base and heuristic_base != -1 and self.state.solver.satisfiable([address == heuristic_base]):
                logger.log_warn("WARNING: memory %s, heuristic address 0x%x" %
                      (op_type, heuristic_base))
                address_conc = BVV(heuristic_base, address.size)
            else:
                address_conc = self.state.solver.evaluate(address)
            self.state.solver.add_constraints(address == address_conc)
            return address_conc, None, None

        if symb_access_mode == "fully_symbolic":
            return (
                address,
                min_addr_approx if min_addr is None else min_addr,
                max_addr_approx if max_addr is None else max_addr
            )

        assert symb_access_mode == "limit_pages", f"symb_access_mode: expected 'limit_pages', got {repr(symb_access_mode)}"
        assert page_limit > 0, f"page_limit must be > 0, got {page_limit}"

        if max_addr_approx - min_addr_approx == 2**self.state.arch.bits() - 1:
            # slow path. let's use the solver to validate
            min_addr = self.state.solver.min(
                address) if min_addr is None else min_addr
            max_addr = self.state.solver.max(
                address) if max_addr is None else max_addr
            if max_addr - min_addr > page_limit * self.page_size:
                logger.log_warn(
                    "WARNING: memory %s, limiting memory access (\"limit_pages\" policy)" % op_type)

                min_addr_page = min_addr >> self.index_bits
                max_addr_page = max_addr >> self.index_bits
                page_address, _ = split_bv(address, self.index_bits)

                heuristic_base = heuristic_find_base(
                    address) if heuristic_base is None else heuristic_base
                heuristic_base_page = heuristic_base >> self.index_bits

                if (
                    use_heuristic_find_base and
                    heuristic_base != -1 and
                    heuristic_base_page >= min_addr_page and
                    heuristic_base_page <= max_addr_page - page_limit and
                    self.state.solver.satisfiable([address == heuristic_base])
                ):
                    logger.log_warn("WARNING: memory %s, heuristic address 0x%x" %
                          (op_type, heuristic_base))
                    pivot = heuristic_base_page
                else:
                    # make it more efficient! (interval tree?)
                    pages_in_range = [page for page in self.pages if (
                        page >= min_addr_page and page <= max_addr_page)]

                    if pages_in_range:
                        pivot = min(pages_in_range)
                    else:
                        logger.log_warn(
                            "WARNING: memory %s, allocating pages (\"limit_pages\" policy)" % op_type)
                        pivot = self.get_unmapped(
                            self.page_size * page_limit, from_end=False)
                        self.mmap(pivot << self.index_bits,
                                  page_limit * self.page_size)

                condition = None
                for i in range(page_limit):
                    condition = (page_address == pivot + i) if condition is None else (
                        Or(condition, page_address == pivot + i))

                # I am not checking the satisfiability of every page, but at least the first one is satisfiable
                self.state.solver.add_constraints(condition)
                return address, min_addr, max_addr

        return (
            address,
            min_addr_approx if min_addr is None else min_addr,
            max_addr_approx if max_addr is None else max_addr
        )

    def _store(self, page_address: int, page_index: BV, value: BV, condition: Bool = None):
        assert page_address in self.pages, f"_store: page 0x{page_address:x} not mapped"
        assert value.size == 8, f"_store: value size must be 8, got {value.size}"
        if isinstance(page_index, int) or isinstance(page_index, BVV):
            pi = page_index if isinstance(page_index, int) else page_index.value
            if pi >= self.pages[page_address].real_size:
                logger.log_error(f"Writing past allocated buffer, index = {hex(pi)}, buffer real_size = {hex(self.pages[page_address].real_size)} @ {hex(self.state.get_ip())}")
                raise exceptions.UnmappedWrite(self.state.get_ip())
        value = value.simplify()
        self.pages[page_address] = self.pages[page_address].store(
            page_index, value, condition)

    def store_list(self, address, data, endness='big'):
        assert data, "Data should not be empty!"
        offset = 0
        for el in data:
            self.store(address + offset, el, endness)
            offset += el.size // 8
        return offset

    def get_target_value(self):
        return str_to_bv('A'*(self.state.arch.bits()//8))

    def store(self, address, value: BV, endness='big'):
        if isinstance(address, int):
            address = BVV(address, self.state.arch.bits())
        else:
            if self.state.solver.satisfiable(extra_constraints=[
                address == self.state.mem.get_target_value()
            ]):
                logger.log_error(f"EXPLOITABLE: found controlled write address: {address} min: {hex(self.state.solver.min(address))} max: {hex(self.state.solver.max(address))} @ {hex(self.state.get_ip())}")
                self.state.executor.put_in_exploitable(
                    self.state, "memory corruption"
                )
        assert address.size == self.bits, f"store: address size must be {self.bits}, got {address.size}"

        for f in self.store_hooks:
            f(address, value.size)

        address, min_addr, max_addr = self._handle_symbolic_address(
            address, value.size, "store")

        conditions = list()
        size = value.size
        assert size % 8 == 0
        for i in range(size // 8 - 1, -1, -1):
            if endness == 'little':
                page_address, page_index = split_bv(
                    address + i, self.index_bits)
            else:
                page_address, page_index = split_bv(
                    address + size // 8 - i - 1, self.index_bits)

            # syntactic check + check with path constraint
            if not symbolic(page_address) or not self.state.solver.symbolic(page_address):
                if symbolic(page_address):
                    page_address = self.state.solver.evaluate(page_address)
                page_address = page_address.value
                if page_address not in self.pages:
                            self.state.executor.put_in_errored(
                                self.state, "write unmapped"
                            )
                            logger.log_error("Unmapped write address:%s @ %s" % (page_address, hex(self.state.get_ip())))
                            raise exceptions.UnmappedWrite(self.state.get_ip())
                self._store(page_address, page_index,
                            value.Extract(8*(i+1)-1, 8*i))
            else:  # symbolic access
                conditions = list()
                for p in self.pages:  # can be improved?
                    at_least_one_page = False
                    if p < (min_addr >> self.index_bits) or p > (max_addr >> self.index_bits):
                        continue
                    if self.state.solver.satisfiable(extra_constraints=[
                        page_address == p
                    ]):
                        at_least_one_page = True
                        condition = p == page_address
                        conditions.append(condition)
                        self._store(p, page_index, value.Extract(
                            8*(i+1)-1, 8*i), condition)
                if not at_least_one_page:
                    self.state.executor.put_in_errored(
                        self.state, "write unmapped"
                    )
                    logger.log_error("Unmapped write address:%s @ %s" % (page_address, hex(self.state.get_ip())))
                    raise exceptions.UnmappedWrite(self.state.get_ip())
            if conditions:
                check_unmapped = self.state.executor.bncache.get_setting(
                    "memory.check_unmapped") == 'true'
                if check_unmapped and self.state.solver.satisfiable(extra_constraints=[
                    Or(*conditions).Not()
                ]):
                    errored_state = self.state.copy()
                    errored_state.solver.add_constraints(Or(*conditions).Not())
                    self.state.executor.put_in_errored(
                        errored_state, "write unmapped"
                    )
                self.state.solver.add_constraints(Or(*conditions))

    def _load(self, page_address: int, page_index: BV):
        assert page_address in self.pages, f"_load: page 0x{page_address:x} not mapped"
        if isinstance(page_index, int) or isinstance(page_index, BVV):
            pi = page_index if isinstance(page_index, int) else page_index.value
            if pi >= self.pages[page_address].real_size:
                logger.log_error(f"Reading past allocated buffer, index = {hex(pi)}, buffer real_size = {hex(self.pages[page_address].real_size)} @ {hex(self.state.get_ip())}")
                raise exceptions.UnmappedRead(self.state.get_ip())
        return self.pages[page_address].load(page_index)

    def load(self, address, size: int, endness='big'):
        if isinstance(address, int):
            address = BVV(address, self.state.arch.bits())
        else:
            if self.state.solver.satisfiable(extra_constraints=[
                address == self.get_target_value()
            ]):
                logger.log_error(f"EXPLOITABLE: found controlled load address: {address} min: {hex(self.state.solver.min(address))} max: {hex(self.state.solver.max(address))} @ {hex(self.state.get_ip())}")
                self.state.executor.put_in_exploitable(
                    self.state, "memory disclosure"
                )
        assert address.size == self.bits, f"load: address size must be {self.bits}, got {address.size}"

        for f in self.load_hooks:
            f(address, size)

        address, min_addr, max_addr = self._handle_symbolic_address(
            address, size, "load")

        res = None
        conditions = list()
        ran = range(size - 1, -1, -1) if endness == 'little' else range(size)
        #print(f"read:address={address}, endness={endness}")
        for i in ran:
            page_address, page_index = split_bv(address + i, self.index_bits)
            #print(f"read:page_address={page_address}, page_index={page_index}")
            # syntactic check + check with path constraint
            if not symbolic(page_address) or not self.state.solver.symbolic(page_address):
                if symbolic(page_address):
                    page_address = self.state.solver.evaluate(page_address)
                page_address = page_address.value
                if page_address not in self.pages:
                    self.state.executor.put_in_errored(
                        self.state, "read unmapped"
                    )
                    raise exceptions.UnmappedRead(self.state.get_ip())
                tmp = self._load(page_address, page_index)
                # print(f"tmp={tmp}")
            else:  # symbolic access
                conditions = list()
                tmp = None
                for p in self.pages:  # can be improved?
                    if p < (min_addr >> self.index_bits) or p > (max_addr >> self.index_bits):
                        continue
                    if self.state.solver.satisfiable(extra_constraints=[
                        page_address == p
                    ]):
                        condition = p == page_address
                        conditions.append(condition)
                        tmp = ITE(condition,
                                  self._load(p, page_index),
                                  tmp
                                  ) if tmp is not None else self._load(p, page_index)

                if tmp is None:
                    self.state.executor.put_in_errored(
                        self.state, "read unmapped"
                    )
                    raise exceptions.UnmappedRead(self.state.get_ip())
            res = tmp if res is None else res.Concat(tmp)

        if conditions:
            check_unmapped = self.state.executor.bncache.get_setting(
                "memory.check_unmapped") == 'true'
            if check_unmapped and self.state.solver.satisfiable(extra_constraints=[
                Or(*conditions).Not()
            ]):
                errored_state = self.state.copy()
                errored_state.solver.add_constraints(Or(*conditions).Not())
                self.state.executor.put_in_errored(
                    errored_state, "read unmapped"
                )
            self.state.solver.add_constraints(Or(*conditions))

        assert res is not None
        assert res.size // 8 == size

        return res.simplify()

    def get_unmapped(self, size: int, start_from: int = None, from_end: int = True):
        start_from = start_from >> self.index_bits if start_from is not None else None
        last_page = 2**(self.bits - self.index_bits) - 4
        first_page = 2

        if from_end:
            res = last_page if start_from is None else start_from
            count = 0

            while res >= first_page:
                if res not in self.pages:
                    count += 1
                    if count == size:
                        return res
                else:
                    count = 0
                res -= 1

            return -1

        else:
            idx = first_page if start_from is None else start_from
            res = first_page if start_from is None else start_from
            count = 0

            while idx <= last_page:
                if idx not in self.pages:
                    count += 1
                    if count == size:
                        return res
                else:
                    count = 0
                    idx += count+1
                    res = idx

            return -1

    def allocate(self, size: int, init: InitData = None):
        assert size > 0
        num_pages = (size + self.page_size - 1) >> self.index_bits
        page_addr = self.get_unmapped(num_pages)
        full_addr = page_addr << self.index_bits
        self.mmap(full_addr, num_pages * self.page_size, init, real_size=size)

        return full_addr

    def copy(self, state):
        # Default mappings would immediately be replaced by the shared pages.
        new_memory = object.__new__(Memory)
        new_memory.state = state
        new_memory.bits = self.bits
        new_memory.page_size = self.page_size
        new_memory.index_bits = self.index_bits
        new_memory.symb_init = self.symb_init
        new_memory.load_hooks = list(self.load_hooks)
        new_memory.store_hooks = list(self.store_hooks)
        new_pages = dict()
        for page_addr in self.pages:
            new_pages[page_addr] = self.pages[page_addr].copy()
        new_memory.pages = new_pages
        return new_memory

    def merge(self, other, merge_condition: Bool):
        assert isinstance(other, Memory)
        for page_addr in other.pages:
            other_page = other.pages[page_addr]

            if (
                page_addr in self.pages and
                self.pages[page_addr].mo.bvarray.z3obj.eq(
                    other_page.mo.bvarray.z3obj)
            ):
                continue  # very same page. No need to update

            if page_addr not in self.pages:
                self.mmap(page_addr, self.page_size)

            self.pages[page_addr].mo.merge(
                other_page.mo,
                merge_condition
            )

    def register_load_hook(self, function):
        self.register_read_hook(function)

    def register_read_hook(self, function):
        self.load_hooks.append(function)

    def register_store_hook(self, function):
        self.store_hooks.append(function)

    def get_regions(self):
        regions = list()
        addresses = list(sorted(self.pages.keys()))
        if len(addresses) == 0:
            return regions
        addresses = list(map(lambda a: a*self.page_size, addresses))

        currAddr = addresses[0]
        currSize = self.page_size
        i = 1
        while i < len(addresses):
            if addresses[i] == currAddr + currSize:
                currSize += self.page_size
            else:
                regions.append(
                    (currAddr, currSize)
                )
                currAddr = addresses[i]
                currSize = self.page_size
            i += 1
        regions.append(
            (currAddr, currSize)
        )
        return regions
