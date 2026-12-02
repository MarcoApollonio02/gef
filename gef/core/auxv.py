"""GEF ELF Auxiliary Vector helpers (Layer 1).

Contains `Auxv`, a collection of utility functions related to ELF Auxiliary
Vectors (retrieved from gdb's `info auxv` with a stack-walking fallback).

Reads of the mutable global `current_arch` go through `runtime.current_arch`
(never a by-name import) to avoid the stale-binding pitfall documented in
runtime.py. References to command modules (gef.commands.process) are
imported lazily inside the method that needs them.
"""
import gdb
import re

from gef.core import runtime
from gef.core.cache import Cache
from gef.core.config import Config
from gef.core.memory import is_valid_addr, read_int_from_memory, read_memory


class Auxv:
    """A collection of utility functions that are related to ELF Auxiliary Vectors."""

    @staticmethod
    def get_auxiliary_walk(offset=0, return_start=False):
        """Find AUXV by walking stack, and return entries or its start address."""

        if Config.get_gef_setting("context.disable_auxv"):
            return None

        if runtime.current_arch.sp is None:
            return None

        from gef.core.process import is_in_kernel, is_pin, is_qemu_user

        if is_in_kernel():
            return None

        # do not use get_pagesize(), get_pagesize_mask_high(), etc.
        # because get_pagesize() -> Auxv.get_auxiliary_values() -> Auxv.get_auxiliary_walk()
        page_size = 0x1000
        if runtime.current_arch.stack_grow_down:
            addr = runtime.current_arch.sp & ~(page_size - 1)
            if not is_valid_addr(addr):
                return None
            while True:
                data = read_memory(addr, 4, safe=True)
                if data is None or data == b"\x7fELF":
                    break
                addr += page_size
            current = addr - runtime.current_arch.ptrsize * 2 - offset
        else:
            current = runtime.current_arch.sp - runtime.current_arch.ptrsize * 2 - offset

        # check readable or not again
        if not is_valid_addr(current):
            # something is wrong, maybe stack is pivoted
            return None

        max_checks = 1024 if is_pin() or is_qemu_user() else 16384

        if runtime.current_arch.stack_grow_down:
            start = current
            for index in range(max_checks):
                current = start - index * runtime.current_arch.ptrsize * 2
                a = read_int_from_memory(current, safe=True)
                b = read_int_from_memory(current + runtime.current_arch.ptrsize, safe=True)
                if a is None or b is None:
                    return None
                if a or b:
                    break
            else:
                return None

        while True:
            a = read_int_from_memory(current, safe=True)
            b = read_int_from_memory(current + runtime.current_arch.ptrsize, safe=True)
            if a is None or b is None:
                return None
            if a == b == 0:
                break
            current -= runtime.current_arch.ptrsize * 2

        start = current
        for index in range(max_checks):
            current = start - index * runtime.current_arch.ptrsize * 2
            a = read_int_from_memory(current, safe=True)
            if a is None:
                return None
            if a == 7: # AT_BASE
                break
        else:
            if not (is_qemu_user() and runtime.current_arch.stack_grow_down):
                return None
            start = runtime.current_arch.sp + runtime.current_arch.ptrsize * 2 + offset
            for index in range(max_checks):
                current = start + index * runtime.current_arch.ptrsize * 2
                a = read_int_from_memory(current, safe=True)
                if a is None:
                    return None
                if a == 7:
                    break
            else:
                return None

        from gef.commands.process.info import AuxvCommand

        while True:
            key = read_int_from_memory(current, safe=True)
            val = read_int_from_memory(current + runtime.current_arch.ptrsize, safe=True)
            if key is None or val is None:
                return None
            if key == 0 or (key >= page_size and val == 0 and is_valid_addr(key)):
                break
            current -= runtime.current_arch.ptrsize * 2
        current += runtime.current_arch.ptrsize * 2
        auxv_start = current

        res = []
        values = {}
        while True:
            key = read_int_from_memory(current, safe=True)
            val = read_int_from_memory(current + runtime.current_arch.ptrsize, safe=True)
            if key is None or val is None:
                break
            res.append((key, val))
            values[AuxvCommand.AT_CONSTANTS.get(key, "AT_UNKNOWN_{:x}".format(key))] = val
            if key == 0:
                break
            current += runtime.current_arch.ptrsize * 2

        required = ("AT_ENTRY", "AT_PHDR", "AT_RANDOM", "AT_BASE", "AT_NULL")
        if any(name not in values for name in required):
            return None
        if values.get("AT_PHENT") not in (32, 56):
            return None
        pagesz = values.get("AT_PAGESZ")
        if not pagesz or pagesz & (pagesz - 1):
            return None

        if return_start:
            return auxv_start
        return res

    @staticmethod
    def get_initial_arrays():
        """Return argv and envp array addresses from the initial stack."""
        if runtime.current_arch is None:
            return None

        size = runtime.current_arch.ptrsize
        for offset in (0, size):
            auxv_start = Auxv.get_auxiliary_walk(offset, return_start=True)
            if auxv_start is not None:
                break
        else:
            return None

        if read_int_from_memory(auxv_start - size, safe=True) != 0:
            return None

        cursor = auxv_start - size * 2
        for _ in range(16384):
            pointer = read_int_from_memory(cursor, safe=True)
            if pointer is None:
                return None
            if pointer == 0:
                argv_end = cursor
                break
            if not is_valid_addr(pointer):
                return None
            cursor -= size
        else:
            return None

        cursor = argv_end - size
        for count in range(16384):
            pointer = read_int_from_memory(cursor, safe=True)
            if pointer is None:
                return None
            if pointer == count:
                return cursor + size, argv_end + size
            if runtime.current_arch.stack_grow_down and count and pointer < auxv_start:
                return cursor + size, argv_end + size
            if not is_valid_addr(pointer):
                return None
            cursor -= size
        return None

    # Auxv.get_auxiliary_values (under qemu-user mode) is very slow,
    # Because it may call Auxv.get_auxiliary_walk that repeats read_memory many times to find the auxv value.
    # Cache.cache_until_next is ineffective due to frequent resets (each time the `stepi` runs).
    # Fortunately, auxv rarely changes.
    # The cache is retained until explicitly cleared or a new objfile is loaded.
    @staticmethod
    @Cache.cache_this_session(cache_None=False, until_new_objfile=True)
    def get_auxiliary_values():
        """Retrieve the auxiliary values of the current execution.
        Return None if not running, or a dict() of values."""
        entries = Auxv.get_auxiliary_entries()
        if not entries:
            return None
        from gef.commands.process.info import AuxvCommand

        res = {}
        for key, val in entries:
            res[AuxvCommand.AT_CONSTANTS.get(key, "AT_UNKNOWN_{:x}".format(key))] = val
        return res

    @staticmethod
    def get_auxiliary_entries(force_heuristic=False):
        """Return ordered auxiliary-vector entries without the value cache."""

        if Config.get_gef_setting("context.disable_auxv"):
            return None

        from gef.core.process import is_alive, is_in_kernel, is_kgdb, is_qemu_system, is_vmware, is_wine

        if not is_alive():
            return None

        if is_in_kernel():
            return None

        if is_qemu_system() or is_kgdb() or is_vmware() or is_wine():
            return None

        def fast_path():
            try:
                result = gdb.execute("with print address on -- info auxv", to_string=True)
            except gdb.error:
                try:
                    result = gdb.execute("info auxv", to_string=True)
                except gdb.error:
                    return None
            from gef.commands.process.info import AuxvCommand

            res = []
            for line in result.splitlines():
                tmp = line.split()
                auxv_type = int(tmp[0], 0)
                if AuxvCommand.AT_CONSTANTS.get(auxv_type) in ("AT_PLATFORM", "AT_EXECFN", "AT_BASE_PLATFORM"):
                    m = re.match("^.+?(0x[0-9a-f]+)", line)
                    if m is None:
                        return None
                    res.append((auxv_type, int(m.group(1), 0)))
                else:
                    res.append((auxv_type, int(tmp[-1], 0)))
            return res

        def slow_path():
            if runtime.current_arch is None:
                return None
            for offset in [0, runtime.current_arch.ptrsize]:
                res = Auxv.get_auxiliary_walk(offset)
                if res:
                    return res
            return None

        # ----

        if force_heuristic:
            return slow_path()

        return fast_path() or slow_path()

