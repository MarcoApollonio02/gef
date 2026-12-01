"""GEF kernel commands (category 06-i) extracted from the monolithic gef.py.

Qemu-system/KGDB Cooperation - Linux Dynamic Inspection: the tracer commands
(usermodehelper-tracer, thunk-tracer, kmalloc-tracer, kmalloc-allocated-by,
ktrace) together with the gdb.Breakpoint / gdb.FinishBreakpoint helper classes
they install. The helpers are co-located here because they carry no
`_category_` and are used only by these commands. Auto-discovered by
gef.bootstrap via pkgutil.walk_packages.
"""
import argparse
import collections
import itertools
import os
import re
import socket
import struct

import gdb

from gef.commands.base import (
    ContextManager,
    GenericCommand,
    only_if_gdb_running,
    only_if_in_kernel,
    only_if_kvm_disabled,
    only_if_smp_disabled,
    only_if_specific_arch,
    only_if_specific_gdb_mode,
    parse_args,
    register_command,
)
from gef.commands.kernel.allocator import KernelAllocTracer, KernelAllocTracerOutput
from gef.core import runtime
from gef.core.address import AddressUtil, Endian
from gef.core.cache import Cache
from gef.core.color import Color, err, gef_print, info, titlify, warn
from gef.core.config import Config
from gef.core.instruction import Disasm, get_insn
from gef.core.kernel import AddrMap, Kernel, KernelPerCpu, Ksym
from gef.core.memory import (
    is_valid_addr,
    p16,
    p32,
    p64,
    p8,
    read_cstring_from_memory,
    read_int32_from_memory,
    read_int8_from_memory,
    read_int_from_memory,
    read_memory,
    write_memory,
)
from gef.core.pagewalk import KernelAddressHeuristicFinder, KernelAddressHeuristicFinderUtil
from gef.core.process import (
    get_pagesize,
    get_pagesize_mask_low,
    is_arm,
    is_arm32,
    is_arm64,
    is_in_kernel,
    is_loongarch64,
    is_ppc,
    is_ppc32,
    is_ppc64,
    is_riscv,
    is_riscv32,
    is_s390x,
    is_sparc32,
    is_x86,
    is_x86_32,
    is_x86_64,
)
from gef.core.qemu import read_physmem
from gef.core.registers import get_register
from gef.core.strings import String
from gef.core.symbols import Symbol
from gef.core.syscall import Syscall
from gef.core.utils import GefUtil, align, slice_unpack, slicer, u2i


class CallUsermodehelperSetupBreakpoint(gdb.Breakpoint):
    """Create a breakpoint to print argv information at call_usermodehelper_setup (or call_usermodehelper)."""

    def __init__(self, loc, owner=None):
        super().__init__("*{:#x}".format(Kernel.get_local_entry(loc)), gdb.BP_BREAKPOINT, internal=False)
        self.owner = owner
        return

    def stop(self):
        Cache.reset_gef_caches()
        ptr1, addr1 = Kernel.get_ith_parameter(0)
        ptr2, addr2 = Kernel.get_ith_parameter(1)
        argv_addr = addr2
        # the arguments may have non-ASCII (e.g., `crypto-NAME` of modprobe, the path of `%E` in core_pattern)
        path = read_cstring_from_memory(addr1, max_length=0x1000, allow_non_ascii=True)
        if path is None:
            path_s = "<unreadable>"
        else:
            path_s = "'{:s}'".format(path)
        argv = []
        while True:
            string_addr = read_int_from_memory(addr2)
            if string_addr == 0:
                break
            string = read_cstring_from_memory(string_addr, max_length=0x1000, allow_non_ascii=True)
            if string is None:
                argv.append("<unreadable>")
            else:
                argv.append("'{:s}'".format(string))
            addr2 += runtime.current_arch.ptrsize
        gef_print("{:s}: {:#x} -> {:s}".format(ptr1, addr1, path_s))
        gef_print("{:s}: {:#x} -> [{:s}]".format(ptr2, argv_addr, ",".join(argv)))
        return False # continue


@register_command
class UsermodehelperTracerCommand(GenericCommand):
    """Collect and display the usermode helpers (path and argv) started via call_usermodehelper_setup."""

    _cmdline_ = "usermodehelper-tracer"
    _category_ = "06-i. Qemu-system/KGDB Cooperation - Linux Dynamic Inspection"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Linux 6.14 removed automatic binfmt module loading for unrecognized executable formats.",
        "Executing a file containing four 0xff bytes no longer triggers a usermode helper via that path.",
    ])

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel
    def do_invoke(self, args):
        info("Resolving the function addresses")
        addr = Ksym.get_addr("call_usermodehelper_setup")
        if addr is None:
            err("Could not find call_usermodehelper_setup")
            return
        hooks = [addr]
        # call_usermodehelper() (v3.10~) often inlines call_usermodehelper_setup() (e.g., for poweroff_cmd and
        # release_agent), so hook it too unless it calls the out-of-line one. Its arguments are also (path, argv, ...).
        wrapper = Ksym.get_addr("call_usermodehelper")
        if wrapper:
            code = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(wrapper, 200)
            if "{:#x}".format(addr) not in code and "{:#x}".format(Kernel.get_local_entry(addr)) not in code:
                hooks.append(wrapper)
        try:
            for hook in hooks:
                CallUsermodehelperSetupBreakpoint(hook, self)
            info("Setup is complete. continuing...")
            gdb.execute("continue")
            info("usermodehelper-tracer is complete, cleaning up...")
        finally:
            GefUtil.delete_breakpoints(self)
        return



class ThunkBreakpoint(gdb.Breakpoint):
    """Create a breakpoint to print caller address for thunk function."""

    def __init__(self, loc, sym, reg, owner=None):
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=False)
        self.loc = loc
        self.sym = sym
        self.reg = reg
        self.owner = owner
        self.seen = set()
        return

    def search_perm(self, target):
        entry = AddrMap.find_virtual(target, maps=AddrMap.get_maps(scope="kernel"))
        if entry:
            return str(entry.permission)
        return "?"

    def stop(self):
        Cache.reset_gef_caches()
        try:
            target_address = get_register(self.reg)
            if target_address is None:
                raise gdb.error("Register {:s} is unavailable".format(self.reg))
        except gdb.error as e:
            warn("Indirect target is unavailable: {:s}".format(str(e)))
            return False # continue
        caller_address = None
        tail_call = False
        try:
            return_address = Kernel.get_return_address()
            if return_address is not None:
                caller_address = Disasm.gdb_get_nth_previous_instruction_address(return_address, 1)
            # an indirect tail call (`jmp __x86_indirect_thunk_*`) leaves the return address to the caller's caller
            if caller_address:
                insn = get_insn(caller_address)
                if not runtime.current_arch.is_call(insn) or "{:#x}".format(self.loc) not in " ".join(insn.operands):
                    caller_address = None
                    tail_call = True
        except gdb.error:
            pass

        # duplicate, check
        if (caller_address, target_address) in self.seen:
            return False # continue
        else:
            self.seen.add((caller_address, target_address))

        if tail_call:
            caller = "???(tail call)"
        elif caller_address is None:
            caller = "???(unknown)"
        else:
            if caller_address:
                missing = "NO_SYMBOL"
            else:
                missing = ""
            caller = Symbol.format(caller_address, missing=missing, show_address=True, nocolor=True)
        info("{:s} -> {:#x} <{:s}> -> {:s}".format(
            caller, self.loc, self.sym, Symbol.format(target_address, missing="NO_SYMBOL", show_address=True, nocolor=True),
        ))

        # print preferred register condition
        pattern = [0] + [(x + 1) * y for x, y in itertools.product(range(0x100), [1, -1])] # [0, 1, -1, 2, -2, ...]
        for reg in runtime.current_arch.general_registers:
            # the flags are no pointer, and the code of the thunk itself has no target
            if reg in ["$eip", "$rip", "$eflags"]:
                continue
            reg_value = get_register(reg)
            if reg_value is None:
                continue
            for i in pattern:
                slide = runtime.current_arch.ptrsize * i
                reg_value_slided = reg_value + slide
                mem_value = read_int_from_memory(reg_value_slided, safe=True)
                if mem_value is None:
                    continue
                if mem_value != target_address:
                    continue
                perm = self.search_perm(reg_value_slided)
                info("    {:s}{:+#x}: {:s} [{:s}]  ->  {:s}".format(
                    reg, slide, Symbol.format(reg_value_slided, missing="NO_SYMBOL", show_address=True, nocolor=True), perm,
                    Symbol.format(mem_value, missing="NO_SYMBOL", show_address=True, nocolor=True),
                ))
                break
        return False # continue


@register_command
class ThunkTracerCommand(GenericCommand):
    """Collect and display the callers and targets of the indirect call thunks (x64/x86 only)."""

    _cmdline_ = "thunk-tracer"
    _category_ = "06-i. Qemu-system/KGDB Cooperation - Linux Dynamic Inspection"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system",))
    @only_if_specific_arch(arch=("x86_32", "x86_64"))
    @only_if_in_kernel
    def do_invoke(self, args):
        info("Resolving thunk function addresses")
        missing = []
        try:
            for reg in runtime.current_arch.general_registers:
                if reg in ["$esp", "$rsp", "$eip", "$rip", "$eflags"]:
                    continue
                sym = "__x86_indirect_thunk_{}".format(reg.replace("$", ""))
                addr = Ksym.get_addr(sym)
                if addr is None:
                    missing.append(sym)
                    continue
                gef_print(sym + ": ", end="")
                ThunkBreakpoint(addr, sym, reg, owner=self)
            if missing:
                warn("Unresolved hooks: {:s}".format(", ".join(missing)))
            if not GefUtil.get_owned_breakpoints(self):
                warn("No thunk hooks resolved; nothing will be observed")
                return
            info("Only resolved thunks are observed; caller addresses may be unknown")
            info("Setup is complete. continuing...")
            gdb.execute("continue")
            info("thunk-tracer is complete, cleaning up...")
        finally:
            GefUtil.delete_breakpoints(self)
        return


class KmallocBreakpoint(gdb.Breakpoint):
    """Create a breakpoint to print information of kmalloc."""

    def __init__(self, loc, sym, index_of_size_arg, option, extra):
        super().__init__("*{:#x}".format(Kernel.get_local_entry(loc)), gdb.BP_BREAKPOINT, internal=False)
        self.sym = sym
        self.index_of_size_arg = index_of_size_arg
        self.option = option
        self.extra = extra
        self.enabled = False
        return

    def stop(self):
        Cache.reset_gef_caches()

        # fast return if nested break
        task_addr, task_name = KernelAllocTracer.get_task()
        if GefUtil.is_nested_call(self.option, ["KmallocRetBreakpoint"], task_addr):
            return False

        # filtering by task addr
        if self.option.target_task and task_addr != self.option.target_task:
            return False

        # filtering by task name
        if self.option.task_name and task_name not in self.option.task_name:
            return False

        # get size from arguments
        if self.index_of_size_arg >= 0:
            # e.g., kmalloc(size, ...)
            size = Kernel.get_ith_parameter(self.index_of_size_arg)[1]
        else:
            # e.g., kmem_cache_alloc_node has no `size` argument
            if self.extra is None:
                # Without the slab metadata (SLOB), neither the cache name nor the size can be resolved.
                return False
            kmem_cache = Kernel.get_ith_parameter(0)[1]
            slab_cache_name_ptr = read_int_from_memory(kmem_cache + self.extra.kmem_cache_offset_name)
            slab_cache_name = read_cstring_from_memory(slab_cache_name_ptr)
            # `size-N` and `size-N(DMA)` are the kmalloc caches of SLAB before 3.10
            if not slab_cache_name.startswith(("kmalloc-", "dma-kmalloc-", "size-")):
                return False
            if self.option.filter and slab_cache_name not in self.option.filter:
                return False
            size = read_int32_from_memory(kmem_cache + self.extra.kmem_cache_offset_size)

        # Use gdb.Breakpoint instead of gdb.FinishBreakpoint because gdb.FinishBreakpoint is buggy
        ret_addr = Kernel.get_return_address()
        KmallocRetBreakpoint(ret_addr, self.sym, size, task_addr, self.option, self.extra)
        return False


class KmallocRetBreakpoint(gdb.Breakpoint):
    """Create a breakpoint to print information of kmalloc."""

    def __init__(self, loc, sym, size, task_addr, option, extra):
        # Note that specifying temporary=True does not remove the breakpoint if stop() returns False.
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=True)
        self.size = size
        self.sym = sym
        self.task_addr = task_addr
        self.option = option
        self.extra = extra
        self.call_context = Kernel.get_call_context(task_addr)
        KernelAllocTracer.clear_disabled_breakpoints("KmallocRetBreakpoint", owner=self.option)
        return

    def stop(self):
        Cache.reset_gef_caches()

        # check if another thread is detected
        task_addr, task_name = KernelAllocTracer.get_task()
        if self.call_context != Kernel.get_call_context(task_addr, at_return=True):
            return False

        task_prefix = Color.boldify("[task:{:#018x} {:16s}]".format(task_addr, task_name))
        allocated = AddressUtil.parse_address(runtime.current_arch.return_register)
        allocated_s = Color.colorify_hex(allocated, Config.get("theme.heap_chunk_address_used"))

        if self.extra:
            ret = KernelAllocTracer.virt2name_and_size(allocated)
            if ret:
                # print more info
                name, chunk_size = ret
                if not name.startswith(("kmalloc-", "dma-kmalloc-", "size-")):
                    self.enabled = False
                    return False
                if self.option.filter and name not in self.option.filter:
                    self.enabled = False
                    return False
                name_s = Color.colorify(name, Config.get("theme.heap_chunk_label"))
                chunk_size_s = Color.colorify("{:<#6x}".format(chunk_size), Config.get("theme.heap_chunk_size"))
                gef_print("{:s} {:40s}: {:s} (size: {:s} name: {:s})".format(
                    task_prefix, self.sym, allocated_s, chunk_size_s, name_s,
                ))
                KernelAllocTracerOutput.print_backtrace(self.option.backtrace)
                KernelAllocTracerOutput.dump_chunk(self.option.dump_chunk, allocated)
                self.enabled = False
                return False
            # fall through

        # the cache is unknown (e.g., large kmalloc, NULL), so it does not match the filter
        if self.option.filter:
            self.enabled = False
            return False

        # print less info
        gef_print("{:s} {:40s}: {:s} (size: {:<#6x})".format(task_prefix, self.sym, allocated_s, self.size))
        KernelAllocTracerOutput.print_backtrace(self.option.backtrace)
        KernelAllocTracerOutput.dump_chunk(self.option.dump_chunk, allocated)
        self.enabled = False
        return False


class KfreeBreakpoint(gdb.Breakpoint):
    """Create a breakpoint to print information of kfree."""

    def __init__(self, loc, sym, index_of_addr_arg, option, extra):
        super().__init__("*{:#x}".format(Kernel.get_local_entry(loc)), gdb.BP_BREAKPOINT, internal=False)
        self.sym = sym
        self.index_of_addr_arg = index_of_addr_arg
        self.option = option
        self.extra = extra
        self.enabled = False
        return

    def stop(self):
        Cache.reset_gef_caches()

        # check if NULL
        to_free = Kernel.get_ith_parameter(self.index_of_addr_arg)[1]
        if not self.option.print_null and to_free == 0:
            return False

        # filtering by task addr
        task_addr, task_name = KernelAllocTracer.get_task()
        if self.option.target_task and task_addr != self.option.target_task:
            return False

        # filtering by task name
        if self.option.task_name and task_name not in self.option.task_name:
            return False

        task_prefix = Color.boldify("[task:{:#018x} {:16s}]".format(task_addr, task_name))
        to_free_s = Color.colorify_hex(to_free, Config.get("theme.heap_chunk_address_freed"))

        if self.extra:
            ret = KernelAllocTracer.virt2name_and_size(to_free)
            if ret:
                # print more info
                name, chunk_size = ret
                if not name.startswith(("kmalloc-", "dma-kmalloc-", "size-")):
                    return False
                if self.option.filter and name not in self.option.filter:
                    return False
                name_s = Color.colorify(name, Config.get("theme.heap_chunk_label"))
                chunk_size_s = Color.colorify("{:<#6x}".format(chunk_size), Config.get("theme.heap_chunk_size"))
                gef_print("{:s} {:40s}: {:s} (size: {:s} name: {:s})".format(
                    task_prefix, self.sym, to_free_s, chunk_size_s, name_s,
                ))
                KernelAllocTracerOutput.print_backtrace(self.option.backtrace)
                KernelAllocTracerOutput.dump_chunk(self.option.dump_chunk, to_free)
                return False
            # fall through

        # the cache is unknown (e.g., large kmalloc, NULL), so it does not match the filter
        if self.option.filter:
            return False

        # print less info
        gef_print("{:s} {:40s}: {:s}".format(task_prefix, self.sym, to_free_s))
        KernelAllocTracerOutput.print_backtrace(self.option.backtrace)
        KernelAllocTracerOutput.dump_chunk(self.option.dump_chunk, to_free)
        return False


class AllocPagesBreakpoint(gdb.Breakpoint):
    """Create a breakpoint to print information of __alloc_pages."""

    def __init__(self, loc, sym, index_of_order_arg, option, extra):
        super().__init__("*{:#x}".format(Kernel.get_local_entry(loc)), gdb.BP_BREAKPOINT, internal=False)
        self.sym = sym
        self.index_of_order_arg = index_of_order_arg
        self.option = option
        self.extra = extra
        self.enabled = False
        return

    def stop(self):
        Cache.reset_gef_caches()

        # fast return if nested break (the bulk allocator falls back to this one)
        task_addr, task_name = KernelAllocTracer.get_task()
        if GefUtil.is_nested_call(self.option, ["AllocPagesRetBreakpoint", "AllocPagesBulkRetBreakpoint"], task_addr):
            return False

        # filtering by task addr
        if self.option.target_task and task_addr != self.option.target_task:
            return False

        # filtering by task name
        if self.option.task_name and task_name not in self.option.task_name:
            return False

        # get order from arguments
        order = Kernel.get_ith_parameter(self.index_of_order_arg)[1]

        # Use gdb.Breakpoint instead of gdb.FinishBreakpoint because gdb.FinishBreakpoint is buggy
        ret_addr = Kernel.get_return_address()
        AllocPagesRetBreakpoint(ret_addr, self.sym, order, task_addr, self.option, self.extra)
        return False


class AllocPagesRetBreakpoint(gdb.Breakpoint):
    """Create a breakpoint to print information of __alloc_pages."""

    def __init__(self, loc, sym, order, task_addr, option, extra):
        # Note that specifying temporary=True does not remove the breakpoint if stop() returns False.
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=True)
        self.order = order
        self.sym = sym
        self.task_addr = task_addr
        self.option = option
        self.extra = extra
        self.call_context = Kernel.get_call_context(task_addr)
        KernelAllocTracer.clear_disabled_breakpoints("AllocPagesRetBreakpoint", owner=self.option)
        return

    def stop(self):
        Cache.reset_gef_caches()

        # check if another thread is detected
        task_addr, task_name = KernelAllocTracer.get_task()
        if self.call_context != Kernel.get_call_context(task_addr, at_return=True):
            return False

        task_prefix = Color.boldify("[task:{:#018x} {:16s}]".format(task_addr, task_name))
        allocated_page = AddressUtil.parse_address(runtime.current_arch.return_register)
        if not is_valid_addr(allocated_page):
            allocated_virt = 0
        else:
            allocated_virt = Kernel.page2virt(allocated_page)
        if allocated_virt is None:
            allocated_virt = 0
        allocated_virt_s = Color.colorify_hex(
            allocated_virt, Config.get("theme.heap_page_address"),
        )
        size = KernelAddressHeuristicFinder.consts().PAGE_SIZE * (2 ** self.order)

        # print less info
        gef_print("{:s} {:40s}: {:s} (page: {:#x}, order: {:d}, size: {:#x})".format(
            task_prefix, self.sym, allocated_virt_s, allocated_page, self.order, size,
        ))
        KernelAllocTracerOutput.print_backtrace(self.option.backtrace)
        KernelAllocTracerOutput.dump_chunk(self.option.dump_chunk, allocated_virt)
        self.enabled = False
        return False


class FreePagesBreakpoint(gdb.Breakpoint):
    """Create a breakpoint to print information of the buddy free (e.g., free_unref_page, __free_pages_ok)."""

    def __init__(self, loc, sym, index_of_addr_arg, index_of_order_arg, option, extra):
        super().__init__("*{:#x}".format(Kernel.get_local_entry(loc)), gdb.BP_BREAKPOINT, internal=False)
        self.sym = sym
        self.index_of_addr_arg = index_of_addr_arg
        self.index_of_order_arg = index_of_order_arg
        self.option = option
        self.extra = extra
        self.enabled = False
        return

    def stop(self):
        Cache.reset_gef_caches()

        to_free_page = Kernel.get_ith_parameter(self.index_of_addr_arg)[1]
        # free_unref_page and free_hot_cold_page (~v5.13) free only order-0 pages
        if self.index_of_order_arg is None:
            order = 0
        else:
            order = Kernel.get_ith_parameter(self.index_of_order_arg)[1]

        # fast return if called by another hooked free function (e.g., a high order of __free_frozen_pages)
        caller_pc = Kernel.get_return_address()
        if KernelAllocTracer.is_called_from_hooks(caller_pc, self.option, ["FreePagesBreakpoint"], self):
            return False

        # filtering by task addr
        task_addr, task_name = KernelAllocTracer.get_task()
        if self.option.target_task and task_addr != self.option.target_task:
            return False

        # filtering by task name
        if self.option.task_name and task_name not in self.option.task_name:
            return False

        task_prefix = Color.boldify("[task:{:#018x} {:16s}]".format(task_addr, task_name))
        if not is_valid_addr(to_free_page):
            to_free_virt = 0
        else:
            to_free_virt = Kernel.page2virt(to_free_page)
        if to_free_virt is None:
            to_free_virt = 0
        to_free_virt_s = Color.colorify_hex(
            to_free_virt, Config.get("theme.heap_page_address"),
        )
        size = KernelAddressHeuristicFinder.consts().PAGE_SIZE * (2 ** order)

        # print less info
        gef_print("{:s} {:40s}: {:s} (page: {:#x}, order: {:d}, size: {:#x})".format(
            task_prefix, self.sym, to_free_virt_s, to_free_page, order, size,
        ))
        KernelAllocTracerOutput.print_backtrace(self.option.backtrace)
        KernelAllocTracerOutput.dump_chunk(self.option.dump_chunk, to_free_virt)
        return False


@register_command
class KmallocTracerCommand(GenericCommand):
    """Collect and display information when kmalloc/kfree is called."""

    _cmdline_ = "kmalloc-tracer"
    _category_ = "06-i. Qemu-system/KGDB Cooperation - Linux Dynamic Inspection"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-f", "--filter", action="append", default=[], help="filter specified slab name (e.g., kmalloc-XX)")
    parser.add_argument("-T", "--task-name", action="append", default=[], help="filter specified task name (e.g., sh)")
    parser.add_argument("-N", "--print-null", action="store_true", help="display kfree(NULL).")
    parser.add_argument("-t", "--backtrace", action="store_true", help="display backtrace.")
    parser.add_argument("-d", "--dump-chunk", action="store_true", help="dump the first 0x40 bytes of each chunk.")
    parser.add_argument("-p", "--enable-page-allocator-trace", action="store_true",
                        help="in addition to kmalloc and kfree, it also monitors the page allocator.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}       # simple output",
        "{0:s} -dt   # useful output",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Disable `-enable-kvm` option for qemu-system (#PF may occur).",
        "Append `tsc=unstable` option for kernel cmdline.",
        "The objects of the caches other than kmalloc-* (e.g., by kmem_cache_alloc) are not traced.",
        "This command requires CONFIG_RANDSTRUCT=n.",
    ])

    # Temporary compatibility façade for the not-yet-ported kuaf-watch and
    # kpage-watch families. Tasks 18D2/D3 move those callers to the canonical
    # helpers directly and can remove this bridge.
    @staticmethod
    def get_return_address():
        return Kernel.get_return_address()

    @staticmethod
    def get_ith_parameter(index):
        return Kernel.get_ith_parameter(index)[1]

    @staticmethod
    def get_task():
        return KernelAllocTracer.get_task()

    @staticmethod
    def clear_disabled_breakpoints(name, force=False, owner=None):
        return KernelAllocTracer.clear_disabled_breakpoints(name, force=force, owner=owner)

    @staticmethod
    def virt2name_and_size(address):
        return KernelAllocTracer.virt2name_and_size(address)

    @staticmethod
    def print_backtrace(enabled):
        return KernelAllocTracerOutput.print_backtrace(enabled)

    @staticmethod
    def get_kmalloc_kfree_syms():
        return KernelAllocTracer.get_kmalloc_kfree_syms()

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system",))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel
    @only_if_kvm_disabled
    def do_invoke(self, args):
        info("Wait for memory scan")

        kversion = Kernel.version()
        if kversion is None:
            err("Could not find Linux kernel")
            return
        if kversion < "3.0":
            err("Unsupported before v3.0")
            return

        allocator = Kernel.get_slab_type()
        if allocator == "Unknown":
            err("Unsupported: Unknown allocator")
            return

        # initialize
        self.extra_info = KernelAllocTracer.get_extra_info(allocator)
        if self.extra_info is None:
            if allocator == "SLUB":
                err("Failed to initialize")
                return
            # without the cache names (e.g., SLOB), the filter matches nothing
            if args.filter:
                err("Unsupported filtering by slab name for {:s}".format(allocator))
                return
            warn("Unsupported viewing detailed information for {:s}".format(allocator))
            # fall through
        elif args.meta:
            if self.extra_info.page_offset_slab_cache is not None:
                info("offsetof({:s}, slab_cache): {:#x}".format(Kernel.slab_page_str(), self.extra_info.page_offset_slab_cache))
            info("offsetof(kmem_cache, name): {:#x}".format(self.extra_info.kmem_cache_offset_name))
            info("offsetof(kmem_cache, size): {:#x}".format(self.extra_info.kmem_cache_offset_size))

        # create option_info
        option_info = KernelAllocTracer.create_option_info(args)

        info("Only resolved hooks are observed; nested wrappers (hooked functions calling each other) are folded")
        info("Unknown tasks use CPU/thread and stack identity; non-local exits may leave returns unobserved")
        try:
            # set breakpoints
            breakpoints = KernelAllocTracerOutput.set_bp_to_kmalloc_kfree(option_info, self.extra_info)
            if args.enable_page_allocator_trace:
                breakpoints += KernelAllocTracerOutput.set_bp_to_alloc_free_pages(option_info, self.extra_info)
            if not breakpoints:
                warn("No allocator hooks resolved; nothing will be observed")
                return
            for bp in breakpoints:
                bp.enabled = True

            # doit
            info("Setup is complete. continuing...")
            gdb.execute("continue")

        finally:
            info("kmalloc-tracer is complete, cleaning up...")
            GefUtil.delete_breakpoints(option_info, report_pending=True)
        return



class KmallocAllocatedBy_UserlandHardwareBreakpoint(gdb.Breakpoint):
    """Breakpoint to userland `sleep` process for KmallocAllocatedByCommand."""

    def __init__(self, loc, task, user_sp):
        self.target_task = task
        self.sp = None
        self.matched = False
        self.current_task_phys = None
        self.pgds = None
        self.user_sp = None
        if is_x86():
            current_task = KernelAddressHeuristicFinder.get_current_task()
            if current_task is None:
                raise gdb.GdbError("Could not resolve current_task")
            percpu = Kernel.per_cpu()
            if percpu.per_cpu_offset is not None:
                current_task = AddressUtil.normalize_address(current_task + percpu.offsets[0])
            self.current_task_phys = AddrMap.v2p(current_task)
            if self.current_task_phys is None:
                raise gdb.GdbError("Could not translate current_task")
        elif is_arm():
            # The kernel stack is invisible in the user mode, but TTBR0 points to the PGD of the process.
            # The offset of mm_struct->pgd is unknown, so every kernel pointer in the mm is a candidate.
            # No pointer in the mm refers to the PGD of another process.
            mm = read_int_from_memory(task + Kernel.task().offset_mm)
            self.pgds = set()
            for value in slice_unpack(read_memory(mm, 0x200), runtime.current_arch.ptrsize):
                if KernelAddressHeuristicFinderUtil.is_kernel_space(value) and is_valid_addr(value):
                    self.pgds.add(AddrMap.v2p(value))
            self.pgds.discard(None)
            if not self.pgds:
                raise gdb.GdbError("Could not translate mm_struct members")
        elif is_riscv():
            pass # stop() reads the current task from sscratch
        elif is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
            # No register tells the current task in the user mode, so the stack pointer of `sleep` does.
            # The first stop is at the return of the syscall in progress, and the later ones use the scratch stack.
            self.user_sp = user_sp
        super().__init__("*{:#x}".format(loc), gdb.BP_HARDWARE_BREAKPOINT, internal=False)
        self.silent = True
        return

    @staticmethod
    def get_ttbr0_bases():
        if is_arm64():
            ttbr0 = get_register("$TTBR0_EL1", full_width=True)
            if ttbr0 is None:
                return set()
            return {ttbr0 & 0xffff_ffff_fffe} # drop ASID and CnP
        bases = set()
        # Linux uses the banked registers of the security state it runs in.
        for suffix in ("", "_S"):
            ttbr0 = get_register("$TTBR0_EL1" + suffix, full_width=True)
            ttbcr = get_register("$TTBCR" + suffix)
            if ttbr0 is None or ttbcr is None:
                continue
            if ttbcr >> 31: # LPAE
                bases.add(ttbr0 & 0xff_ffff_ffff) # drop ASID
            else:
                bases.add(ttbr0 & ~0x3fff) # drop attributes
        return bases

    def stop(self):
        Cache.reset_gef_caches()
        if is_riscv():
            self.matched = KernelAddressHeuristicFinder.get_current_task_for_current_thread() == self.target_task
            return self.matched and (self.sp is None or runtime.current_arch.sp == self.sp)
        if self.pgds is not None:
            self.matched = bool(self.pgds & self.get_ttbr0_bases())
            return self.matched and (self.sp is None or runtime.current_arch.sp == self.sp)
        if self.user_sp is not None:
            if self.sp is None:
                self.matched = runtime.current_arch.sp == self.user_sp
            else:
                self.matched = runtime.current_arch.sp == self.sp
            return self.matched
        data = read_physmem(self.current_task_phys, runtime.current_arch.ptrsize)
        self.matched = data is not None and GefUtil.get_unpack(runtime.current_arch.ptrsize)(data) == self.target_task
        return data is None or (self.matched and (self.sp is None or runtime.current_arch.sp == self.sp))


@register_command
class KmallocAllocatedByCommand(GenericCommand):
    """Call predefined system-calls and print kmalloc-N chunks allocated and freed."""

    _cmdline_ = "kmalloc-allocated-by"
    _category_ = "06-i. Qemu-system/KGDB Cooperation - Linux Dynamic Inspection"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-f", "--filter", action="append", default=[], help="filter specified name (e.g., kmalloc-XX)")
    parser.add_argument("-N", "--print-null", action="store_true", help="display kfree(NULL).")
    parser.add_argument("-t", "--backtrace", action="store_true", help="display backtrace.")
    parser.add_argument("-d", "--dump-chunk", action="store_true", help="dump the first 0x40 bytes of each chunk.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}       # simple output",
        "{0:s} -dt   # useful output",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Disable `-enable-kvm` option for qemu-system (#PF may occur).",
        "Disable `-smp N` option for qemu-system (write memory error may occur).",
        "Append `tsc=unstable` option for kernel cmdline.",
        "This command requires CONFIG_RANDSTRUCT=n.",
    ])

    def setup_syscall(self, syscall_name, args):
        entry = self.syscall_table[syscall_name]
        if len(args) != len(entry.args_full):
            raise gdb.GdbError("Argument count mismatch for {:s}".format(syscall_name))
        insn = self.syscall_insn
        if get_register("$pc") != self.syscall_pc + len(insn) or runtime.current_arch.ptrsize != self.ptrsize:
            raise gdb.GdbError("Not at the expected {:d}-bit syscall return".format(self.ptrsize * 8))
        if read_memory(self.syscall_pc, len(insn)) != insn:
            raise gdb.GdbError("Expected a syscall instruction before the return address")
        sp = runtime.current_arch.sp + self.buf_offset
        values = []
        buffers = []
        for arg, arg_full in zip(args, entry.args_full):
            if isinstance(arg, str):
                arg = String.str2bytes(arg)
            if isinstance(arg, bytes):
                buffers.append((sp, arg))
                value = sp
                sp = align(sp + len(arg), 16)
            elif isinstance(arg, int):
                value = arg
            else:
                raise gdb.GdbError("Invalid syscall argument")
            # The 32-bit ABIs pass a 64-bit argument in two registers (the upper one first on big-endian),
            # and ARM32 EABI and PPC32 align them to an even/odd pair
            if (
                (is_arm32() or is_riscv32() or is_ppc32() or is_sparc32())
                and re.search(r"\b(loff_t|u64)\b", arg_full) and "*" not in arg_full
            ):
                if is_arm32() or is_ppc32():
                    values += [0] * (len(values) % 2)
                if Endian.is_big_endian():
                    values += [value >> 32, value & 0xffff_ffff]
                else:
                    values += [value & 0xffff_ffff, value >> 32]
            else:
                values.append(value)
        if buffers and not self.scratch_start <= runtime.current_arch.sp <= sp <= self.scratch_end:
            raise gdb.GdbError("Syscall buffers exceed the scratch mapping")
        for address, data in buffers:
            write_memory(address, data)
        with ContextManager.arm32_aapcs():
            for reg, value in zip(runtime.current_arch.syscall_parameters, values + [0] * (6 - len(values))):
                gdb.execute("set {:s}={:#x}".format(reg, value), to_string=True)
            if is_s390x():
                # `svc 0` takes the number from %r1
                gdb.execute("set $r1={:#x}".format(entry.nr), to_string=True)
            else:
                gdb.execute("set {:s}={:#x}".format(runtime.current_arch.syscall_register, entry.nr), to_string=True)
            gdb.execute("set $pc={:#x}".format(self.syscall_pc), to_string=True)
            if is_sparc32():
                # the trap returns to npc
                gdb.execute("set $npc={:#x}".format(self.syscall_pc + len(insn)), to_string=True)
        return

    def continue_syscall(self, syscall_name):
        gdb.execute("continue")
        if (
            not self.hwbp.matched or get_register("$pc") != self.syscall_pc + len(self.syscall_insn)
            or runtime.current_arch.sp != self.scratch_start
        ):
            raise gdb.GdbError("Syscall interrupted before returning to the test process")
        self.tested_syscall.add(syscall_name)
        ret = get_register(runtime.current_arch.return_register)
        # PPC (`sc`) and SPARC return the positive errno with a flag: the SO bit of CR0 and the carry bit of PSR.
        # `scv 0` of PPC64 returns -errno.
        failed = False
        if is_ppc():
            if self.syscall_insn != p32(0x44000001):
                failed = (get_register("$cr") >> 28) & 1
        elif is_sparc32():
            failed = (get_register("$psr") >> 20) & 1
        if failed:
            ret = -ret & ((1 << runtime.current_arch.bit_length) - 1)
        return ret

    def dump_untested_syscall(self):
        valid_syscall = []
        if is_x86_64():
            abi = "x86_64"
        elif is_x86_32():
            abi = "x86"
        elif is_arm64():
            abi = "arm64"
        elif is_arm32():
            abi = "arm32"
        elif is_ppc32():
            abi = "ppc32"
        elif is_ppc64():
            abi = "ppc64"
        elif is_s390x():
            abi = "s390x"
        elif is_loongarch64():
            abi = "loongarch64"
        elif is_sparc32():
            abi = "sparc32"
        else:
            abi = "riscv" + runtime.current_arch.mode
        table_found = False
        for table in self.syscall_tables:
            if table["abi"] != abi:
                continue
            # the entries are empty if sys_call_table is not found, which tells nothing about the validity
            if table["address"] is None:
                continue
            table_found = True
            for entry in table["entries"]:
                if entry["valid"]:
                    valid_syscall.append(entry["name"])

        invalid_syscall = []
        tested_syscall = []
        untested_syscall = []
        skipped_syscall = []
        # sort by index and translate from set to list
        for name in self.syscall_table:
            if table_found and name not in valid_syscall:
                invalid_syscall.append(name)
            elif name in self.tested_syscall:
                tested_syscall.append(name)
            elif name in self.scheduled_syscall:
                skipped_syscall.append(name)
            elif name in self.skipped_syscall:
                skipped_syscall.append(name)
            else:
                untested_syscall.append(name)

        gef_print(titlify("Tested syscall"))
        gef_print(", ".join(tested_syscall))

        gef_print(titlify("Untested syscall"))
        gef_print(", ".join(untested_syscall))

        gef_print(titlify("Skipped syscall"))
        gef_print(", ".join(skipped_syscall))

        gef_print(titlify("Invalid (Unsupported) syscall"))
        gef_print(", ".join(invalid_syscall))
        return

    def test_syscall(self, breakpoints):
        test_dir = "/tmp/gef-kmalloc-{:s}".format(os.urandom(8).hex())
        if runtime.current_arch.ptrsize == 8:
            plong = p64 # long and pointer
        else:
            plong = p32
        # auxv tells no page size in the kernel (e.g., 16KB of LoongArch, 64KB of PPC64)
        pagesize = Kernel.slab_page_size()

        def lo_hi(x):
            # the upper one first on big-endian (e.g., PPC32 merges `offset1` and `offset2` into the upper and lower)
            if Endian.is_big_endian():
                return [x >> 32, x & 0xffff_ffff]
            return [x & 0xffff_ffff, x >> 32]

        def time64(x):
            # RISCV32 has only the syscalls whose time structures consist of 64-bit members
            return b"".join(p64(v) for v in slice_unpack(x, runtime.current_arch.ptrsize))

        # Each testcase is written for x86_64. If the ABI lacks it, the first alternative it has is used:
        # e.g., the generic ABI (ARM64, RISC-V) has only the *at variants, the 32-bit ABIs use mmap2,
        # x86_32 splits 64-bit arguments into two, ARM32 reorders them to align register pairs,
        # and RISCV32 has only the *_time64 variants of the syscalls taking time structures.
        AT_FDCWD = -100
        alternatives = {
            "open": [("openat", lambda a: [AT_FDCWD] + a)],
            "mkdir": [("mkdirat", lambda a: [AT_FDCWD] + a)],
            "mknod": [("mknodat", lambda a: [AT_FDCWD] + a)],
            "unlink": [("unlinkat", lambda a: [AT_FDCWD] + a + [0])],
            "rmdir": [("unlinkat", lambda a: [AT_FDCWD] + a + [0x200])], # AT_REMOVEDIR
            "link": [("linkat", lambda a: [AT_FDCWD, a[0], AT_FDCWD, a[1], 0])],
            "symlink": [("symlinkat", lambda a: [a[0], AT_FDCWD, a[1]])],
            "readlink": [("readlinkat", lambda a: [AT_FDCWD] + a)],
            "rename": [
                ("renameat", lambda a: [AT_FDCWD, a[0], AT_FDCWD, a[1]]),
                ("renameat2", lambda a: [AT_FDCWD, a[0], AT_FDCWD, a[1], 0]),
            ],
            "chmod": [("fchmodat", lambda a: [AT_FDCWD] + a)],
            "chown": [("fchownat", lambda a: [AT_FDCWD] + a + [0])],
            "access": [("faccessat", lambda a: [AT_FDCWD] + a)],
            "stat": [("newfstatat", lambda a: [AT_FDCWD] + a + [0])],
            "utime": [
                ("utimensat", lambda a: [AT_FDCWD] + a + [0]),
                ("utimensat_time64", lambda a: [AT_FDCWD] + a + [0]),
            ],
            "pipe": [("pipe2", lambda a: a + [0])],
            "poll": [
                ("ppoll", lambda a: a[:2] + [b"\0" * 16, 0, 8]),
                ("ppoll_time64", lambda a: a[:2] + [b"\0" * 16, 0, 8]),
            ],
            "select": [
                ("_newselect", lambda a: a),
                ("pselect6", lambda a: a + [0]),
                ("pselect6_time64", lambda a: a[:4] + [time64(a[4]), 0]),
            ],
            "epoll_wait": [("epoll_pwait", lambda a: a + [0, 8])],
            "getdents": [("getdents64", lambda a: a)],
            "getrlimit": [("ugetrlimit", lambda a: a), ("prlimit64", lambda a: [0, a[0], 0, a[1]])],
            "setrlimit": [("prlimit64", lambda a: [0, a[0], a[1], 0])],
            "lseek": [("llseek", lambda a: [a[0], 0, a[1], p64(0), a[2]])],
            "fcntl": [("fcntl64", lambda a: a)],
            "sendfile": [("sendfile64", lambda a: a)],
            "truncate": [("truncate64", lambda a: a)],
            "statfs": [("statfs64", lambda a: [a[0], 88, a[1]])], # sizeof(struct statfs64) on RISCV32
            # old_mmap() of s390x takes the arguments in a struct
            "mmap": [("mmap2", lambda a: a), ("mmap", lambda a: [b"".join(p64(x & 0xffff_ffff_ffff_ffff) for x in a)])],
            # v7.3 added `attr_common` and `size_common`
            "bpf": [("bpf", lambda a: a + [0, 0])],
            # SPARC passes the restorer before sigsetsize
            "rt_sigaction": [("rt_sigaction", lambda a: a[:3] + [0] + a[3:])],
            # PPC64 and s390x have no semop
            "semop": [("semtimedop", lambda a: a + [0]), ("semtimedop_time64", lambda a: a + [0])],
            "nanosleep": [("clock_nanosleep_time64", lambda a: [0, 0, time64(a[0]), time64(a[1])])],
            "clock_gettime": [("clock_gettime64", lambda a: [a[0], time64(a[1])])],
            "clock_getres": [("clock_getres_time64", lambda a: [a[0], time64(a[1])])],
            "adjtimex": [("clock_adjtime64", lambda a: [0] + a)],
            "timerfd_settime": [("timerfd_settime64", lambda a: a[:2] + [time64(a[2]), time64(a[3])])],
            "timerfd_gettime": [("timerfd_gettime64", lambda a: [a[0], time64(a[1])])],
            "timer_settime": [("timer_settime64", lambda a: a[:2] + [time64(a[2]), time64(a[3])])],
            "timer_gettime": [("timer_gettime64", lambda a: [a[0], time64(a[1])])],
            "futex": [("futex_time64", lambda a: a)],
            "sched_rr_get_interval": [("sched_rr_get_interval_time64", lambda a: [a[0], time64(a[1])])],
            "rt_sigtimedwait": [("rt_sigtimedwait_time64", lambda a: a[:2] + [time64(a[2]), a[3]])],
            "mq_timedsend": [("mq_timedsend_time64", lambda a: a)],
            "mq_timedreceive": [("mq_timedreceive_time64", lambda a: a[:4] + [time64(a[4])])],
            "io_getevents": [("io_pgetevents_time64", lambda a: a[:4] + [time64(a[4]), 0])],
            "fallocate": [("fallocate", lambda a: a[:2] + lo_hi(a[2]) + lo_hi(a[3]))],
            # PPC32 pads the register before a pair (`u32 r4`, `u32 unused`)
            "readahead": [
                ("readahead", lambda a: a[:1] + lo_hi(a[1]) + a[2:]),
                ("readahead", lambda a: a[:1] + [0] + lo_hi(a[1]) + a[2:]),
            ],
            "fadvise64": [
                ("fadvise64", lambda a: a[:1] + lo_hi(a[1]) + a[2:]),
                ("arm_fadvise64_64", lambda a: [a[0], a[3], a[1], a[2]]),
                ("fadvise64_64", lambda a: a),
                ("fadvise64", lambda a: a[:1] + [0] + lo_hi(a[1]) + a[2:]),
            ],
            "sync_file_range": [
                ("sync_file_range", lambda a: a[:1] + lo_hi(a[1]) + lo_hi(a[2]) + a[3:]),
                ("arm_sync_file_range", lambda a: [a[0], a[3], a[1], a[2]]),
                # the order of PPC
                ("sync_file_range2", lambda a: [a[0], a[3], a[1], a[2]]),
                ("sync_file_range2", lambda a: [a[0], a[3]] + lo_hi(a[1]) + lo_hi(a[2])),
            ],
        }

        # The *32 variants of x86_32, ARM32 and SPARC32 take the 32-bit UIDs, which libc uses instead of the 16-bit ones
        uid32_syscalls = [
            "chown", "getuid", "setuid", "setreuid", "setfsuid", "geteuid", "getresuid", "setresuid",
            "getgid", "setgid", "setregid", "setfsgid", "getegid", "getresgid", "setresgid", "getgroups",
        ]

        def resolve(name, args):
            candidates = [(name, args)] + [(alt, convert(args)) for alt, convert in alternatives.get(name, [])]
            if name in uid32_syscalls:
                candidates.insert(0, (name + "32", args))
            for alt, alt_args in candidates:
                entry = self.syscall_table.get(alt)
                if entry and len(entry.args_full) == len(alt_args):
                    return alt, alt_args
            if any(alt in self.syscall_table for alt, _ in candidates):
                # setup_syscall reports the mismatch
                return name, args
            return None, args

        def oflags(x):
            # O_CREAT, O_EXCL, O_NOCTTY, O_TRUNC, O_APPEND, O_NONBLOCK and O_CLOEXEC of SPARC differ from the generic ones
            if is_sparc32():
                table = {
                    0o100: 0x200, 0o200: 0x800, 0o400: 0x8000, 0o1000: 0x400, 0o2000: 0x8, 0o4000: 0x4000,
                    0o2000000: 0x400000,
                }
                return (x & 3) | sum(v for k, v in table.items() if x & k)
            return x

        def gen_testcase():
            # It is implemented with a generator because
            # it requires delayed execution in order to use the previous result.

            nonlocal ret_history
            # the buffers of setup_syscall begin here
            bufbase = self.scratch_start + self.buf_offset

            yield "msgget -> msgsnd -> msgrcv -> msgctl"
            yield ("msqid = msgget(IPC_PRIVATE, IPC_CREAT|0666)", "msgget", [0, 0o1000 | 0o666])
            msgsize = 0x100
            msg = plong(1) + b"A" * msgsize
            if u2i(ret_history[-1]) >= 0:
                msqid = ret_history[-1]
                yield ("msgsnd(msqid, &msg, msgsize, IPC_NOWAIT)", "msgsnd", [msqid, msg, msgsize, 0o4000])
                yield ("msgrcv(msqid, &msg, msgsize, 0, IPC_NOWAIT)", "msgrcv", [msqid, msg, msgsize, 0, 0o4000])
                yield ("msgctl(msqid, IPC_RMID, 0)", "msgctl", [msqid, 0, 0])

            yield "shmget -> shmat -> shmdt -> shmctl"
            yield ("shmid = shmget(IPC_PRIVATE, 1024, IPC_CREAT|0666)", "shmget", [0, 0x400, 0o1000 | 0o666])
            if u2i(ret_history[-1]) >= 0:
                shmid = ret_history[-1]
                yield ("addr = shmat(shmid, NULL, 0)", "shmat", [shmid, 0, 0])
                addr = ret_history[-1]
                yield ("shmdt(addr)", "shmdt", [addr])
                yield ("shmctl(shmid, IPC_RMID, 0)", "shmctl", [shmid, 0, 0])

            yield "semget -> semop -> semctl"
            yield ("semid = semget(IPC_PRIVATE, 1, IPC_CREAT|0666)", "semget", [0, 1, 0o1000 | 0o666])
            if u2i(ret_history[-1]) >= 0:
                semid = ret_history[-1]
                sembuf = p16(0)  # sem_num
                sembuf += p16(2) # sem_op
                sembuf += p16(0) # sem_flg
                yield ("semop(semid, &sembuf, 1)", "semop", [semid, sembuf, 1])
                self.skipped_syscall.add("semtimedop")
                yield ("semctl(semid, 0, IPC_RMID)", "semctl", [semid, 0, 0, 0])

            yield "mq_open -> mq_timedsend -> mq_timedreceive -> mq_notify -> mq_getsetattr -> mq_unlink -> close"
            MQ_NAME = "gef_mq_{:x}\0".format(bufbase)
            attr = plong(0)      # mq_flags
            attr += plong(10)    # mq_maxmsg
            attr += plong(0x100) # mq_msgsize
            attr += plong(0)     # mq_curmsgs
            attr += plong(0) * 4 # __reserved[4]
            yield (
                'fd = mq_open(name, O_RDWR|O_CREAT|O_EXCL|O_NONBLOCK, 0700, &attr)',
                "mq_open", [MQ_NAME, oflags(0o2 | 0o100 | 0o200 | 0o4000), 0o700, attr],
            )
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                yield ("mq_unlink(name)", "mq_unlink", [MQ_NAME])
                msg = "A" * 0x100
                yield ("mq_timedsend(fd, &msg, sizeof(msg), 0, NULL)", "mq_timedsend", [fd, msg, len(msg), 0, 0])
                buf = "\0" * 0x100
                prio = p32(0)
                timeout = plong(0)  # tv_sec
                timeout += plong(0) # tv_nsec
                yield (
                    "mq_timedreceive(fd, &buf, sizeof(buf), &prio, &timeout)",
                    "mq_timedreceive", [fd, buf, len(buf), prio, timeout],
                )
                sigevent = plong(0)   # sigev_value
                sigevent += p32(10)   # sigev_signo: SIGUSR1
                sigevent += p32(1)    # sigev_notify: SIGEV_NONE
                sigevent = sigevent.ljust(64, b"\0")
                yield ("mq_notify(fd, &sigevent)", "mq_notify", [fd, sigevent])
                attr = plong(0)      # mq_flags
                attr += plong(0)     # mq_maxmsg
                attr += plong(0)     # mq_msgsize
                attr += plong(0)     # mq_curmsgs
                attr += plong(0) * 4 # __reserved[4]
                yield ("mq_getsetattr(fd, NULL, &attr)", "mq_getsetattr", [fd, 0, attr])
                yield ("close(fd)", "close", [fd])

            yield "signalfd4 -> close"
            mask = "\0" * 8
            yield ("fd = signalfd4(-1, &mask, sizeof(mask), 0)", "signalfd4", [-1, mask, len(mask), 0])
            self.skipped_syscall.add("signalfd")
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                yield ("close(fd)", "close", [fd])

            yield "setitimer -> getitimer"
            new_value = plong(0)  # it_interval.tv_sec
            new_value += plong(0) # it_interval.tv_usec
            new_value += plong(0) # it_value.tv_sec
            new_value += plong(0) # it_value.tv_usec
            old_value = plong(0)  # it_interval.tv_sec
            old_value += plong(0) # it_interval.tv_usec
            old_value += plong(0) # it_value.tv_sec
            old_value += plong(0) # it_value.tv_usec
            yield ("setitimer(ITIMER_REAL, &new_value, &old_value)", "setitimer", [0, new_value, old_value])
            curr_value = plong(0)  # it_interval.tv_sec
            curr_value += plong(0) # it_interval.tv_usec
            curr_value += plong(0) # it_value.tv_sec
            curr_value += plong(0) # it_value.tv_usec
            yield ("getitimer(ITIMER_REAL, &curr_value)", "getitimer", [0, curr_value])

            yield "timerfd_create -> timerfd_settime -> timerfd_gettime -> close"
            yield ("fd = timerfd_create(CLOCK_MONOTONIC, 0)", "timerfd_create", [1, 0])
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                new_value = plong(0)  # it_interval.tv_sec
                new_value += plong(0) # it_interval.tv_nsec
                new_value += plong(0) # it_value.tv_sec
                new_value += plong(0) # it_value.tv_nsec
                old_value = plong(0)  # it_interval.tv_sec
                old_value += plong(0) # it_interval.tv_nsec
                old_value += plong(0) # it_value.tv_sec
                old_value += plong(0) # it_value.tv_nsec
                yield (
                    "timerfd_settime(fd, 0, &new_value, &old_value)",
                    "timerfd_settime", [fd, 0, new_value, old_value],
                )
                curr_value = plong(0)  # it_interval.tv_sec
                curr_value += plong(0) # it_interval.tv_nsec
                curr_value += plong(0) # it_value.tv_sec
                curr_value += plong(0) # it_value.tv_nsec
                yield ("timerfd_gettime(fd, &curr_value)", "timerfd_gettime", [fd, curr_value])
                yield ("close(fd)", "close", [fd])

            yield "timer_create -> timer_settime -> timer_gettime -> timer_getoverrun -> timer_delete"
            timerid = p64(0)
            yield ("timer_create(CLOCK_MONOTONIC, NULL, &timerid)", "timer_create", [1, 0, timerid])
            if u2i(ret_history[-1]) == 0:
                timerid = read_int32_from_memory(bufbase) # timer_t is int
                new_value = plong(0)  # it_interval.tv_sec
                new_value += plong(0) # it_interval.tv_nsec
                new_value += plong(0) # it_value.tv_sec
                new_value += plong(0) # it_value.tv_nsec
                old_value = plong(0)  # it_interval.tv_sec
                old_value += plong(0) # it_interval.tv_nsec
                old_value += plong(0) # it_value.tv_sec
                old_value += plong(0) # it_value.tv_nsec
                yield (
                    "timer_settime(timerid, 0, &new_value, &old_value)",
                    "timer_settime", [timerid, 0, new_value, old_value],
                )
                curr_value = plong(0)  # it_interval.tv_sec
                curr_value += plong(0) # it_interval.tv_nsec
                curr_value += plong(0) # it_value.tv_sec
                curr_value += plong(0) # it_value.tv_nsec
                yield ("timer_gettime(timerid, &curr_value)", "timer_gettime", [timerid, curr_value])
                yield ("timer_getoverrun(timerid)", "timer_getoverrun", [timerid])
                yield ("timer_delete(timerid)", "timer_delete", [timerid])

            yield "epoll_create1 -> epoll_ctl -> epoll_wait -> close"
            yield ("epfd = epoll_create1(0)", "epoll_create1", [0])
            self.skipped_syscall.add("epoll_create")
            if u2i(ret_history[-1]) >= 0:
                epfd = ret_history[-1]
                event = p32(1)      # events: EPOLLIN
                event += b"\0" * 12 # data (packed on x86, aligned to 8 elsewhere)
                yield ("epoll_ctl(epfd, EPOLL_CTL_ADD, STDIN_FILENO, &event)", "epoll_ctl", [epfd, 1, 0, event])
                yield ("epoll_wait(epfd, &events, 1, 0)", "epoll_wait", [epfd, event, 1, 0])
                self.skipped_syscall.add("epoll_pwait")
                self.skipped_syscall.add("epoll_pwait2")
                yield ("close(epfd)", "close", [epfd])

            yield "eventfd2 -> close"
            yield ("fd = eventfd2(0, 0)", "eventfd2", [0, 0])
            self.skipped_syscall.add("eventfd")
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                yield ("close(fd)", "close", [fd])

            yield "perf_event_open (need kernel.perf_event_paranoid <= 2) -> close"
            attr = p32(1)      # type: PERF_TYPE_SOFTWARE
            attr += p32(0x80)  # size: sizeof(attr)
            attr += p64(9)     # config: PERF_COUNT_SW_DUMMY
            attr += p64(0)     # sample_period or sample_freq
            attr += p64(0)     # sample_type
            attr += p64(0)     # read_format
            flags = 1 << 5     # exclude_kernel=1
            flags |= 1 << 6    # exclude_hv=1
            flags |= 1 << 8    # mmap=1
            flags |= 1 << 17   # mmap_data=1
            if Endian.is_big_endian():
                # the bit fields are allocated from the MSB
                flags = int("{:064b}".format(flags)[::-1], 2)
            attr += p64(flags) # flags
            attr += p32(0)     # wakeup_events or wakeup_watermark
            attr += p32(0)     # bp_type
            attr += p64(0)     # bp_addr or kprobe_func or uprobe_path or config1
            attr += p64(0)     # bp_len or kprobe_addr or probe_offset or config2
            attr += p64(0)     # branch_sample_type
            attr += p64(0)     # sample_regs_user
            attr += p32(0)     # sample_stack_user
            attr += p32(0)     # clockid
            attr += p64(0)     # sample_regs_intr
            attr += p32(0)     # aux_watermark
            attr += p16(0)     # sample_max_stack
            attr += p16(0)     # __reserved_2
            attr += p32(0)     # aux_sample_size
            attr += p32(0)     # __reserved_3
            attr += p64(0)     # sig_data
            attr += p64(0)     # config3
            yield ("fd = perf_event_open(&attr, 0, -1, -1, 0)", "perf_event_open", [attr, 0, -1, -1, 0])
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                yield ("close(fd)", "close", [fd])

            yield "bpf (need kernel.unprivileged_bpf_disabled == 0) -> close"
            attr = p32(2)     # map_type: BPF_MAP_TYPE_ARRAY
            attr += p32(4)    # key_size
            attr += p32(0x10) # value_size
            attr += p32(0x10) # max_entries
            yield ("bpf(BPF_MAP_CREATE, &attr, sizeof(attr))", "bpf", [0, attr, len(attr)])
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                yield ("close(fd)", "close", [fd])

            yield "mmap -> mprotect -> mremap -> msync -> madvise -> munmap"
            size = pagesize
            yield (
                "addr = mmap(NULL, PAGE_SIZE, RWX, MAP_ANONYMOUS|MAP_PRIVATE, -1, 0)",
                "mmap", [0, size, 7, 0x20 | 0x2, -1, 0],
            )
            if u2i(ret_history[-1]) >= 0:
                addr = ret_history[-1]
                yield ("mprotect(addr, PAGE_SIZE, R--)", "mprotect", [addr, size, 1])
                size2 = size * 2
                yield (
                    "addr2 = mremap(addr, PAGE_SIZE, PAGE_SIZE*2, MREMAP_MAYMOVE)", "mremap", [addr, size, size2, 1, 0],
                )
                if u2i(ret_history[-1]) >= 0:
                    addr2 = ret_history[-1]
                    yield ("msync(addr2, PAGE_SIZE*2, MS_SYNC)", "msync", [addr2, size2, 4])
                    yield ("madvise(addr2, PAGE_SIZE*2, MADV_DONTNEED)", "madvise", [addr2, size2, 4])
                    self.skipped_syscall.add("process_madvise")
                    yield ("munmap(addr2, PAGE_SIZE*2)", "munmap", [addr2, size2])

            yield "mmap -> mincore -> mbind -> move_pages -> migrate_pages -> munmap"
            size = pagesize
            yield (
                "addr = mmap(NULL, PAGE_SIZE, RWX, MAP_ANONYMOUS|MAP_PRIVATE, -1, 0)",
                "mmap", [0, size, 7, 0x20 | 0x2, -1, 0],
            )
            if u2i(ret_history[-1]) >= 0:
                addr = ret_history[-1]
                vec = "\0" * 0x100
                yield ("mincore(addr, PAGE_SIZE, &vec)", "mincore", [addr, size, vec])
                yield ("mbind(addr, PAGE_SIZE, MPOL_DEFAULT, NULL, 0, 0)", "mbind", [addr, size, 0, 0, 0, 0])
                pages = plong(addr)
                status = p64(0)
                yield ("move_pages(0, 1, &pages, NULL, &status, 0)", "move_pages", [0, 1, pages, 0, status, 0])
                maxnode = 8
                old_nodes = plong(2)
                new_nodes = plong(1)
                yield (
                    "migrate_pages(0, 8, old_nodes, new_nodes)",
                    "migrate_pages", [0, maxnode, old_nodes, new_nodes],
                )
                yield ("munmap(addr, PAGE_SIZE)", "munmap", [addr, size])

            yield "brk -> userfaultfd -> ioctl -> close"
            yield ("addr = brk(0)", "brk", [0])
            last_page = ret_history[-1] - pagesize
            yield ("fd = userfaultfd(O_CLOEXEC|O_NONBLOCK)", "userfaultfd", [oflags(0o2000000 | 0o4000)])
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                uffdio_api = p64(0xaa) # api: UFFD_API
                uffdio_api += p64(0)   # features
                uffdio_api += p64(0)   # ioctls
                yield ("ioctl(fd, UFFDIO_API, &uffdio_api)", "ioctl", [fd, 0xc018aa3f, uffdio_api])
                uffdio_register = p64(last_page)          # range.start
                uffdio_register += p64(pagesize)  # range.len
                uffdio_register += p64(1)         # mode: UFFDIO_REGISTER_MODE_MISSING
                uffdio_register += p64(0)         # ioctls
                yield ("ioctl(fd, UFFDIO_REGISTER, &uffdio_register)", "ioctl", [fd, 0xc020aa00, uffdio_register])
                # _IOR of PPC and SPARC is 2 << 29, not 2 << 30
                if is_ppc() or is_sparc32():
                    UFFDIO_UNREGISTER = 0x4010aa01
                else:
                    UFFDIO_UNREGISTER = 0x8010aa01
                yield (
                    "ioctl(fd, UFFDIO_UNREGISTER, &uffdio_register)", "ioctl", [fd, UFFDIO_UNREGISTER, uffdio_register],
                )
                yield ("close(fd)", "close", [fd])

            yield "mlockall -> munlockall"
            # MCL_CURRENT of PPC and SPARC is 0x2000
            if is_ppc() or is_sparc32():
                MCL_CURRENT = 0x2000
            else:
                MCL_CURRENT = 1
            yield ("mlockall(MCL_CURRENT)", "mlockall", [MCL_CURRENT])
            self.skipped_syscall.add("mlock")
            self.skipped_syscall.add("mlock2")
            yield ("munlockall()", "munlockall", [])
            self.skipped_syscall.add("munlock")

            yield "get_robust_list -> set_robust_list"
            head_ptr = p64(0)
            len_ptr = p64(0)
            yield ("get_robust_list(0, &head_ptr, &len_ptr)", "get_robust_list", [0, head_ptr, len_ptr])
            if u2i(ret_history[-1]) >= 0:
                head = read_int_from_memory(bufbase)
                len_ = read_int_from_memory(bufbase + 0x10)
                yield ("set_robust_list(head, len)", "set_robust_list", [head, len_])

            yield "prctl -> arch_prctl -> set_tid_address"
            buf = p32(0)
            yield ("prctl(PR_GET_PDEATHSIG, &buf)", "prctl", [2, buf, 0, 0, 0])
            yield ("prctl(PR_GET_DUMPABLE)", "prctl", [3, 0, 0, 0, 0])
            yield ("prctl(PR_GET_KEEPCAPS)", "prctl", [7, 0, 0, 0, 0])
            yield ("prctl(PR_GET_TIMING)", "prctl", [13, 0, 0, 0, 0])
            buf = "\0" * 16
            yield ("prctl(PR_GET_NAME, &buf)", "prctl", [16, buf, 0, 0, 0])
            yield ("prctl(PR_GET_SECCOMP)", "prctl", [21, 0, 0, 0, 0])
            yield ("prctl(PR_CAPBSET_READ, CAP_CHOWN)", "prctl", [23, 0, 0, 0, 0])
            buf = p32(0)
            yield ("prctl(PR_GET_TSC, &buf)", "prctl", [25, buf, 0, 0, 0])
            yield ("prctl(PR_GET_SECUREBITS)", "prctl", [27, 0, 0, 0, 0])
            yield ("prctl(PR_GET_TIMERSLACK)", "prctl", [30, 0, 0, 0, 0])
            yield ("prctl(PR_TASK_PERF_EVENTS_DISABLE)", "prctl", [31, 0, 0, 0, 0])
            yield ("prctl(PR_MCE_KILL_GET, 0, 0, 0, 0)", "prctl", [34, 0, 0, 0, 0])
            buf = p32(0)
            yield ("prctl(PR_GET_CHILD_SUBREAPER, &buf)", "prctl", [37, buf, 0, 0, 0])
            yield ("prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)", "prctl", [39, 0, 0, 0, 0])
            yield ("prctl(PR_GET_TID_ADDRESS, &buf)", "prctl", [40, p64(0), 0, 0, 0])
            tid_address = None
            if u2i(ret_history[-1]) == 0:
                tid_address = read_int_from_memory(bufbase)
            yield ("prctl(PR_GET_THP_DISABLE, 0, 0, 0, 0)", "prctl", [42, 0, 0, 0, 0])
            yield ("arch_prctl(ARCH_GET_CPUID)", "arch_prctl", [0x1011, 0])
            if is_x86_64():
                buf = p64(0)
                yield ("arch_prctl(ARCH_GET_GS, &buf)", "arch_prctl", [0x1004, buf])
                buf = p64(0)
                yield ("arch_prctl(ARCH_GET_FS, &buf)", "arch_prctl", [0x1003, buf])
                if u2i(ret_history[-1]) == 0:
                    fsbase = read_int_from_memory(bufbase)
                    yield ("set_tid_address(fsbase)", "set_tid_address", [fsbase])
            elif tid_address is not None:
                # set the current value again
                yield ("set_tid_address(tid_address)", "set_tid_address", [tid_address])

            yield "futex"
            uaddr = p64(0)
            yield ("futex(&uaddr, FUTEX_WAKE, 1, NULL, 0, 0)", "futex", [uaddr, 1, 1, 0, 0, 0])

            yield "time"
            yield ("time(NULL)", "time", [0])

            yield "times"
            buf = p64(0)  # tms_utime
            buf += p64(0) # tms_stime
            buf += p64(0) # tms_cutime
            buf += p64(0) # tms_cstime
            yield ("times(&buf)", "times", [buf])

            yield "gettimeofday"
            tv = p64(0)  # tv_sec
            tv += p64(0) # tv_usec
            tz = p32(0)  # tz_minuteswest
            tz += p32(0) # tz_dsttime
            yield ("gettimeofday(&tv, &tz)", "gettimeofday", [tv, tz])

            yield "nanosleep"
            req = plong(0)     # tv_sec
            req += plong(1000) # tv_nsec
            rem = plong(0)     # tv_sec
            rem += plong(0)    # tv_nsec
            yield ("nanosleep(&req, &rem)", "nanosleep", [req, rem])
            self.skipped_syscall.add("clock_nanosleep")

            yield "clock_getres -> clock_gettime"
            res = p64(0)  # tv_sec
            res += p64(0) # tv_nsec
            yield ("clock_getres(CLOCK_PROCESS_CPUTIME_ID, &res)", "clock_getres", [2, res])
            tp = p64(0)  # tv_sec
            tp += p64(0) # tv_nsec
            yield ("clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &tp)", "clock_gettime", [2, tp])

            yield "adjtimex"
            buf = p64(0)  # modes
            buf += p64(0) # offset
            buf += p64(0) # freq
            buf += p64(0) # maxerror
            buf += p64(0) # esterror
            buf += p64(0) # status
            buf += p64(0) # constant
            buf += p64(0) # precision
            buf += p64(0) # tolerance
            buf += p64(0) # time.tv_sec
            buf += p64(0) # time.tv_usec
            buf += p64(0) # tick
            buf += p64(0) # ppsfreq
            buf += p64(0) # jitter
            buf += p64(0) # shift
            buf += p64(0) # stabil
            buf += p64(0) # jitcnt
            buf += p64(0) # calcnt
            buf += p64(0) # errcnt
            buf += p64(0) # stbcnt
            buf += p64(0) # tai
            buf = buf.ljust(208, b"\0")
            yield ("adjtimex(&buf)", "adjtimex", [buf])
            self.skipped_syscall.add("clock_adjtime")

            yield "membarrier"
            yield ("membarrier(MEMBARRIER_CMD_QUERY, 0, 0)", "membarrier", [0, 0, 0])

            yield "getcwd"
            buf = "\0" * 0x100
            yield ("getcwd(&buf, sizeof(buf))", "getcwd", [buf, len(buf)])

            yield "uname"
            buf = "\0" * 0x400
            yield ("uname(&buf)", "uname", [buf])

            yield "getrandom"
            buf = "\0" * 0x100
            yield ("getrandom(&buf, sizeof(buf), GRND_NONBLOCK)", "getrandom", [buf, len(buf), 1])

            yield "getrlimit -> setrlimit"
            rlim = p64(0)  # rlim_cur
            rlim += p64(0) # rlim_max
            yield ("getrlimit(RLIMIT_STACK, &rlim)", "getrlimit", [3, rlim])
            rlim = read_memory(bufbase, 16)
            yield ("setrlimit(RLIMIT_STACK, &rlim)", "setrlimit", [3, rlim])
            self.skipped_syscall.add("prlimit64")

            yield "sched_yield"
            yield ("sched_yield()", "sched_yield", [])

            yield "sched_getscheduler -> sched_setscheduler"
            yield ("sched_getscheduler(0)", "sched_getscheduler", [0])
            param = p32(0)
            yield ("sched_setscheduler(0, SCHED_OTHER, &param)", "sched_setscheduler", [0, 0, param])

            yield "sched_getparam -> sched_setparam"
            param = p32(0)
            yield ("sched_getparam(0, &param)", "sched_getparam", [0, param])
            yield ("sched_setparam(0, &param)", "sched_setparam", [0, param])

            yield "sched_getaffinity -> sched_setaffinity"
            mask = "\0" * 0x80
            yield ("sched_getaffinity(0, sizeof(mask), &mask)", "sched_getaffinity", [0, len(mask), mask])
            mask = read_memory(bufbase, 0x80)
            yield ("sched_setaffinity(0, sizeof(mask), &mask)", "sched_setaffinity", [0, len(mask), mask])

            yield "sched_get_priority_max -> sched_get_priority_min"
            yield ("sched_get_priority_max(SCHED_OTHER)", "sched_get_priority_max", [0])
            yield ("sched_get_priority_min(SCHED_OTHER)", "sched_get_priority_min", [0])

            yield "sched_rr_get_interval"
            tp = p64(0)  # tv_sec
            tp += p64(0) # tv_nsec
            yield ("sched_rr_get_interval(0, &tp)", "sched_rr_get_interval", [0, tp])

            yield "sched_getattr -> sched_setattr"
            attr = p32(8 * 6) # size
            attr += p32(0) # sched_policy: SCHED_OTHER
            attr += p64(0) # sched_flags
            attr += p32(0) # sched_nice
            attr += p32(0) # sched_priority
            attr += p64(0) # sched_runtime
            attr += p64(0) # sched_deadline
            attr += p64(0) # sched_period
            yield ("sched_getattr(0, &attr, sizeof(attr), 0)", "sched_getattr", [0, attr, len(attr), 0])
            # sched_setattr must be called before setpriority, or it fails.
            yield ("sched_setattr(0, &attr, 0)", "sched_setattr", [0, attr, 0])

            yield "getpriority -> setpriority"
            yield ("getpriority(PRIO_PROCESS, 0)", "getpriority", [0, 0])
            yield ("setpriority(PRIO_PROCESS, 0, 1)", "setpriority", [0, 0, 1])

            yield "ioprio_get -> ioprio_set"
            yield ("ioprio_get(IOPRIO_WHO_PROCESS, 0)", "ioprio_get", [1, 0])
            yield ("ioprio_set(IOPRIO_WHO_PROCESS, 0, IOPRIO_PRIO_VALUE(2, 0))", "ioprio_set", [1, 0, 0x4000])

            yield "getrusage"
            buf = p64(0)  # ru_utime.tv_sec
            buf += p64(0) # ru_utime.tv_usec
            buf += p64(0) # ru_stime.tv_sec
            buf += p64(0) # ru_stime.tv_usec
            buf += p64(0) # ru_maxrss
            buf += p64(0) # ru_ixrss
            buf += p64(0) # ru_idrss
            buf += p64(0) # ru_isrss
            buf += p64(0) # ru_minflt
            buf += p64(0) # ru_majflt
            buf += p64(0) # ru_nswap
            buf += p64(0) # ru_inblock
            buf += p64(0) # ru_oublock
            buf += p64(0) # ru_msgsnd
            buf += p64(0) # ru_msgrcv
            buf += p64(0) # ru_nsignals
            buf += p64(0) # ru_nvcsw
            buf += p64(0) # ru_nivcsw
            yield ("getrusage(RUSAGE_SELF, &buf)", "getrusage", [0, buf])

            yield "personality"
            yield ("personality(0xffffffff)", "personality", [0xffff_ffff])

            yield "get_mempolicy -> set_mempolicy"
            nodemask = p64(0)
            yield ("get_mempolicy(0, &nodemask, 8, 0, MPOL_F_MEMS_ALLOWED)", "get_mempolicy", [0, nodemask, 8, 0, 4])
            yield ("set_mempolicy(MPOL_DEFAULT, NULL, 8)", "set_mempolicy", [0, 0, 8])

            yield "getcpu"
            cpu = p32(0)
            node = p32(0)
            yield ("getcpu(&cpu, &node, NULL)", "getcpu", [cpu, node, 0])

            yield "sysinfo"
            buf = p64(0)      # uptime
            buf += p64(0) * 3 # loads[3]
            buf += p64(0)     # totalram
            buf += p64(0)     # freeram
            buf += p64(0)     # sharedram
            buf += p64(0)     # bufferram
            buf += p64(0)     # totalswap
            buf += p64(0)     # freeswap
            buf += p16(0)     # procs
            buf += p16(0)    # pad
            buf += p32(0)    # padding
            buf += p64(0)    # totalhigh
            buf += p64(0)    # freehigh
            buf += p32(0)    # mem_unit
            buf += p32(0)    # padding
            yield ("sysinfo(&buf)", "sysinfo", [buf])

            yield "sysfs"
            buf = "\0" * 0x100
            yield ("sysfs(2, 0, &buf)", "sysfs", [2, 0, buf])

            yield "sigaltstack"
            oss = p64(0)  # ss_sp
            oss += p32(0) # ss_flags
            oss += p32(0) # padding
            oss += p64(0) # ss_size
            yield ("sigaltstack(NULL, &oss)", "sigaltstack", [0, oss])

            yield "rt_sigprocmask -> rt_sigpending"
            oldset = "\0" * 0x100
            sigsetsize = 8
            yield ("rt_sigprocmask(0, NULL, &oldset, sigsetsize)", "rt_sigprocmask", [0, 0, oldset, sigsetsize])
            set_ = "\0" * 0x100
            yield ("rt_sigpending(&set, sigsetsize)", "rt_sigpending", [set_, sigsetsize])

            yield "getpid -> getppid -> getsid -> gettid -> getpgid -> setpgid -> getpgrp -> kcmp"
            yield ("pid = getpid()", "getpid", [])
            pid = ret_history[-1]
            yield ("getppid()", "getppid", [])
            yield ("getsid(pid)", "getsid", [pid])
            yield ("gettid()", "gettid", [])
            tid = ret_history[-1]
            yield ("pgid = getpgid(pid)", "getpgid", [pid])
            pgid = ret_history[-1]
            yield ("setpgid(pid, pgid)", "setpgid", [pid, pgid])
            yield ("getpgrp()", "getpgrp", [])
            yield ("kcmp(pid, pid, KCMP_FS, 0, 0)", "kcmp", [pid, pid, 3, 0, 0])

            yield "getuid -> setuid -> setreuid -> setfsuid -> geteuid -> getresuid -> setresuid"
            yield ("uid = getuid()", "getuid", [])
            uid = ret_history[-1]
            yield ("setuid(uid)", "setuid", [uid])
            yield ("setreuid(uid, uid)", "setreuid", [uid, uid])
            yield ("setfsuid(uid)", "setfsuid", [uid])
            yield ("geteuid()", "geteuid", [])
            ruid = euid = suid = p32(0)
            yield ("getresuid(&ruid, &euid, &suid)", "getresuid", [ruid, euid, suid])
            yield ("setresuid(uid, uid, uid)", "setresuid", [uid, uid, uid])

            yield "getgid -> setgid -> setregid -> setfsgid -> getegid -> getresgid -> setresgid -> getgroups"
            yield ("gid = getgid()", "getgid", [])
            gid = ret_history[-1]
            yield ("setgid(gid)", "setgid", [gid])
            yield ("setregid(gid, gid)", "setregid", [gid, gid])
            yield ("setfsgid(gid)", "setfsgid", [gid])
            yield ("getegid()", "getegid", [])
            rgid = egid = sgid = p32(0)
            yield ("getresgid(&rgid, &egid, &sgid)", "getresgid", [rgid, egid, sgid])
            yield ("setresgid(gid, gid, gid)", "setresgid", [gid, gid, gid])
            yield ("getgroups(0, NULL)", "getgroups", [0, 0])

            yield "rt_sigaction -> alarm -> kill -> tkill -> rt_sigtimedwait"
            act = plong(1)  # sa_handler: SIG_IGN
            act += plong(0) # sa_flags
            act += plong(0) # sa_restorer
            act += p64(0xe) # sa_mask
            oldact = p64(0)  # sa_handler
            oldact += p64(0) # sa_flags
            oldact += p64(0) # sa_restorer
            oldact += p64(0) # sa_mask
            sigsetsize = 8
            yield ("rt_sigaction(SIGALRM, &act, &oldact, sigsetsize)", "rt_sigaction", [14, act, oldact, sigsetsize])
            yield ("alarm(1000)", "alarm", [1000])
            yield ("kill(pid, SIGALRM)", "kill", [pid, 14])
            yield ("tkill(tid, SIGALRM)", "tkill", [tid, 14])
            self.skipped_syscall.add("tgkill")
            self.skipped_syscall.add("rt_sigqueueinfo")
            self.skipped_syscall.add("rt_tgsigqueueinfo")
            set_ = "\0" * 0x100
            info = p32(0)  # si_signo
            info += p32(0) # si_code
            info += p64(0) # si_value
            info += p32(0) # si_errno
            info += p32(0) # si_pid
            info += p32(0) # si_uid
            info += p32(0) # padding
            info += p64(0) # si_addr
            info += p32(0) # si_status
            info += p32(0) # si_band
            timeout = p64(0)  # tv_sec
            timeout += p64(0) # tv_nsec
            info = info.ljust(128, b"\0")
            sigsetsize = 8
            yield (
                "rt_sigtimedwait(&set, &info, &timeout, sigsetsize)",
                "rt_sigtimedwait", [set_, info, timeout, sigsetsize],
            )

            yield "pidfd_open -> pidfd_getfd -> pidfd_send_signal -> close"
            yield ("pidfd = pidfd_open(pid, 0)", "pidfd_open", [pid, 0])
            if u2i(ret_history[-1]) >= 0:
                pidfd = ret_history[-1]
                yield ("fd = pidfd_getfd(pidfd, STDIN_FILENO, 0)", "pidfd_getfd", [pidfd, 0, 0])
                if u2i(ret_history[-1]) >= 0:
                    fd = ret_history[-1]
                    yield ("close(fd)", "close", [fd])
                yield ("pidfd_send_signal(pidfd, SIGALRM, NULL, 0)", "pidfd_send_signal", [pidfd, 14, 0, 0])
                yield ("close(pidfd)", "close", [pidfd])

            yield "capget -> capset"
            hdrp = p32(0x20080522) # version
            hdrp += p32(pid)       # pid
            datap = p32(0)  # effective
            datap += p32(0) # permitted
            datap += p32(0) # inheritable
            datap += p32(0) * 3
            yield ("capget(&hdrp, &datap)", "capget", [hdrp, datap])
            datap = read_memory(bufbase + 0x10, 4 * 6)
            yield ("capset(&hdrp, &datap)", "capset", [hdrp, datap])

            yield "umask"
            yield ("umask(022)", "umask", [0o022])

            yield "mkdir"
            yield ('mkdir("{:s}", 0700)'.format(test_dir), "mkdir", [test_dir + "\0", 0o700])
            if u2i(ret_history[-1]) < 0:
                raise gdb.GdbError("Could not create the private syscall test directory")

            yield "open -> fallocate -> write -> fdatasync -> fsync -> syncfs -> fadvise64 -> close"
            TMP_XXX = test_dir + "/xxx\0"
            yield (
                'fd = open("/tmp/xxx", O_WRONLY|O_CREAT|O_EXCL, 0666)', "open", [TMP_XXX, oflags(0o1 | 0o100 | 0o200), 0o666],
            )
            if u2i(ret_history[-1]) < 0:
                yield ('rmdir("{:s}")'.format(test_dir), "rmdir", [test_dir + "\0"])
                raise gdb.GdbError("Could not create the private syscall test file")
            self.skipped_syscall.add("creat")
            self.skipped_syscall.add("openat")
            self.skipped_syscall.add("openat2")
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                yield ("fallocate(fd, 0, 0, 0x100)", "fallocate", [fd, 0, 0, 0x100])
                buf = "A" * 4
                yield ('write(fd, "AAAA", 4)', "write", [fd, buf, len(buf)])
                self.skipped_syscall.add("writev")
                self.skipped_syscall.add("pwrite64")
                self.skipped_syscall.add("pwritev")
                self.skipped_syscall.add("pwritev2")
                self.skipped_syscall.add("process_vm_writev")
                yield ("fdatasync(fd)", "fdatasync", [fd])
                yield ("fsync(fd)", "fsync", [fd])
                yield ("syncfs(fd)", "syncfs", [fd])
                self.skipped_syscall.add("sync")
                # POSIX_FADV_DONTNEED of s390x is 6
                if is_s390x():
                    POSIX_FADV_DONTNEED = 6
                else:
                    POSIX_FADV_DONTNEED = 4
                yield ("fadvise64(fd, 0, 0x100, POSIX_FADV_DONTNEED)", "fadvise64", [fd, 0, 0x100, POSIX_FADV_DONTNEED])
                yield ("close(fd)", "close", [fd])

            yield "open -> flock -> lseek -> readahead -> poll -> read -> dup -> close_range"
            yield ('fd = open("/tmp/xxx", O_RDONLY)', "open", [TMP_XXX, 0o0, 0])
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                yield ("flock(fd, LOCK_SH|LOCK_NB)", "flock", [fd, 1 | 4])
                yield ("lseek(fd, 0, SEEK_SET)", "lseek", [fd, 0, 0])
                yield ("readahead(fd, 0, 0x1000)", "readahead", [fd, 0, 0x1000])
                fds = p32(fd) # fd
                fds += p16(0) # events
                fds += p16(0) # revents
                yield ("poll(&fds, 1, 0)", "poll", [fds, 1, 0])
                self.skipped_syscall.add("ppoll")
                buf = "\0" * 4
                yield ("read(fd, &buf, 4)", "read", [fd, buf, len(buf)])
                self.skipped_syscall.add("readv")
                self.skipped_syscall.add("pread64")
                self.skipped_syscall.add("preadv")
                self.skipped_syscall.add("preadv2")
                self.skipped_syscall.add("process_vm_readv")
                yield ("fd2 = dup(fd)", "dup", [fd])
                self.skipped_syscall.add("dup2")
                self.skipped_syscall.add("dup3")
                fd2 = ret_history[-1]
                if u2i(fd2) >= 0:
                    yield ("close_range(fd2, fd2, 0)", "close_range", [fd2, fd2, 0])
                    if u2i(ret_history[-1]) < 0:
                        yield ("close(fd2)", "close", [fd2])
                yield ("close(fd)", "close", [fd])

            yield "open -> mmap -> remap_file_pages -> munmap -> close"
            yield ('fd = open("/tmp/xxx", O_RDONLY)', "open", [TMP_XXX, 0o0, 0])
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                size = pagesize
                yield (
                    "addr = mmap(NULL, PAGE_SIZE, R--, MAP_ANONYMOUS|MAP_SHARED, fd, 0)",
                    "mmap", [0, size, 1, 0x20 | 0x1, fd, 0],
                )
                if u2i(ret_history[-1]) >= 0:
                    addr = ret_history[-1]
                    yield ("remap_file_pages(addr, PAGE_SIZE, 0, 0, 0)", "remap_file_pages", [addr, size, 0, 0, 0])
                    yield ("munmap(addr, PAGE_SIZE)", "munmap", [addr, size])
                yield ("close(fd)", "close", [fd])

            yield "chmod -> chown"
            yield ('chmod("/tmp/xxx", 0o664)', "chmod", [TMP_XXX, 0o664])
            self.skipped_syscall.add("fchmod")
            self.skipped_syscall.add("fchmodat")
            yield ('chown("/tmp/xxx", -1, -1)', "chown", [TMP_XXX, -1, -1])
            self.skipped_syscall.add("fchown")
            self.skipped_syscall.add("lchown")
            self.skipped_syscall.add("fchownat")

            yield "open -> pipe -> sendfile -> splice -> select -> vmsplice -> close"
            yield ('fd = open("/tmp/xxx", O_RDONLY)', "open", [TMP_XXX, 0o0, 0])
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                pipefd_array = p32(0) * 2 # pipefd[2]
                yield ("pipe(&pipefd[])", "pipe", [pipefd_array])
                self.skipped_syscall.add("pipe2")
                if u2i(ret_history[-1]) >= 0:
                    pipefd0 = read_int32_from_memory(bufbase)
                    pipefd1 = read_int32_from_memory(bufbase + 4)
                    offset = p64(0)
                    yield ("sendfile(pipefd[1], fd, &offset, 4)", "sendfile", [pipefd1, fd, offset, 4])
                    off_in = p64(0)
                    yield ("splice(fd, &off_in, pipefd[1], NULL, 4, 0)", "splice", [fd, off_in, pipefd1, 0, 4, 0])
                    readfds = [0] * 1024
                    readfds[pipefd0] = 1
                    # fd_set is an array of unsigned long
                    readfds = slicer("".join([str(x) for x in readfds]), runtime.current_arch.ptrsize * 8)
                    readfds = b"".join([plong(int(x[::-1], 2)) for x in readfds])
                    nfds = pipefd0 + 1
                    yield ("select(nfds, readfds, NULL, NULL, &timeout)", "select", [nfds, readfds, 0, 0, p64(0) * 2])
                    self.skipped_syscall.add("pselect6")
                    iov = plong(bufbase + runtime.current_arch.ptrsize * 2) # iov_base
                    iov += plong(4)                                         # iov_len
                    yield ("vmsplice(pipefd[0], &iov, 1, SPLICE_F_NONBLOCK)", "vmsplice", [pipefd0, iov + b"\0" * 4, 1, 2])
                    yield ("close(pipefd[0])", "close", [pipefd0])
                    yield ("close(pipefd[1])", "close", [pipefd1])
                yield ("close(fd)", "close", [fd])

            yield "pipe -> pipe -> tee -> close"
            pipefd_array = p32(0) * 2 # pipefd[2]
            yield ("pipe(&pipefd[])", "pipe", [pipefd_array])
            if u2i(ret_history[-1]) >= 0:
                pipefd0 = read_int32_from_memory(bufbase)
                pipefd1 = read_int32_from_memory(bufbase + 4)
                yield ("pipe(&pipefd[])", "pipe", [pipefd_array])
                if u2i(ret_history[-1]) >= 0:
                    pipefd2 = read_int32_from_memory(bufbase)
                    pipefd3 = read_int32_from_memory(bufbase + 4)
                    yield ('write(pipefd[1], "AAAA", 4)', "write", [pipefd1, b"AAAA", 4])
                    yield ("tee(pipefd[0], pipefd[3], 4, SPLICE_F_NONBLOCK)", "tee", [pipefd0, pipefd3, 4, 2])
                    yield ("close(pipefd[2])", "close", [pipefd2])
                    yield ("close(pipefd[3])", "close", [pipefd3])
                yield ("close(pipefd[0])", "close", [pipefd0])
                yield ("close(pipefd[1])", "close", [pipefd1])

            yield "mknod -> unlink"
            TMP_PIPE = test_dir + "/pipe\0"
            yield ('mknod("/tmp/pipe", S_IFIFO|0644, 0)', "mknod", [TMP_PIPE, 0o10000 | 0o644, 0])
            self.skipped_syscall.add("mknodat")
            if u2i(ret_history[-1]) >= 0:
                yield ('unlink("/tmp/pipe")', "unlink", [TMP_PIPE])

            yield "open -> sync_file_range -> copy_file_range -> close -> unlink -> close"
            TMP_XXX2 = test_dir + "/xxx2\0"
            yield ('fd_in = open("/tmp/xxx", O_RDONLY)', "open", [TMP_XXX, 0o0, 0])
            if u2i(ret_history[-1]) >= 0:
                fd_in = ret_history[-1]
                yield (
                    'fd_out = open("/tmp/xxx2", O_WRONLY|O_CREAT|O_EXCL, 0666)',
                    "open", [TMP_XXX2, oflags(0o1 | 0o100 | 0o200), 0o666],
                )
                if u2i(ret_history[-1]) >= 0:
                    fd_out = ret_history[-1]
                    yield (
                        "sync_file_range(fd_out, 0, 4, SYNC_FILE_RANGE_WAIT_AFTER)",
                        "sync_file_range", [fd_out, 0, 4, 4],
                    )
                    yield (
                        "copy_file_range(fd_in, 0, fd_out, 0, 4, 0)",
                        "copy_file_range", [fd_in, 0, fd_out, 0, 4, 0],
                    )
                    yield ("close(fd_out)", "close", [fd_out])
                    yield ('unlink("/tmp/xxx2")', "unlink", [TMP_XXX2])
                yield ("close(fd_in)", "close", [fd_in])

            yield "access -> utime -> stat -> statx -> truncate"
            yield ('access("/tmp/xxx", F_OK)', "access", [TMP_XXX, 0])
            self.skipped_syscall.add("faccessat")
            self.skipped_syscall.add("faccessat2")
            if u2i(ret_history[-1]) >= 0:
                yield ('utime("/tmp/xxx", NULL)', "utime", [TMP_XXX, 0])
                self.skipped_syscall.add("utimes")
                self.skipped_syscall.add("futimesat")
                self.skipped_syscall.add("utimensat")
                buf = p64(0)      # st_dev
                buf += p64(0)     # st_ino
                buf += p64(0)     # st_nlink
                buf += p32(0)     # st_mode
                buf += p32(0)     # st_uid
                buf += p32(0)     # st_gid
                buf += p32(0)     # __pad0
                buf += p64(0)     # st_rdev
                buf += p64(0)     # st_size
                buf += p64(0)     # st_blksize
                buf += p64(0)     # st_blocks
                buf += p64(0)     # st_atim.tv_sec
                buf += p64(0)     # st_atim.tv_nsec
                buf += p64(0)     # st_mtim.tv_sec
                buf += p64(0)     # st_mtim.tv_nsec
                buf += p64(0)     # st_ctim.tv_sec
                buf += p64(0)     # st_ctim.tv_nsec
                buf += p64(0) * 3 # __glibc_reserved[3]
                yield ('stat("/tmp/xxx", &buf)', "stat", [TMP_XXX, buf])
                self.skipped_syscall.add("fstat")
                self.skipped_syscall.add("lstat")
                self.skipped_syscall.add("newfstatat")
                statxbuf = p32(0)  # stx_mask
                statxbuf += p32(0) # stx_blksize
                statxbuf += p64(0) # stx_attributes
                statxbuf += p32(0) # stx_nlink
                statxbuf += p32(0) # stx_uid
                statxbuf += p32(0) # stx_gid
                statxbuf += p16(0) # stx_mode
                statxbuf += p16(0) # padding
                statxbuf += p64(0) # stx_ino
                statxbuf += p64(0) # stx_size
                statxbuf += p64(0) # stx_blocks
                statxbuf += p64(0) # stx_attributes_mask
                statxbuf += p64(0) # stx_atime.tv_sec
                statxbuf += p32(0) # stx_atime.tv_nsec
                statxbuf += p32(0) # stx_atime.padding
                statxbuf += p64(0) # stx_btime.tv_sec
                statxbuf += p32(0) # stx_btime.tv_nsec
                statxbuf += p32(0) # stx_btime.padding
                statxbuf += p64(0) # stx_ctime.tv_sec
                statxbuf += p32(0) # stx_ctime.tv_nsec
                statxbuf += p32(0) # stx_ctime.padding
                statxbuf += p64(0) # stx_mtime.tv_sec
                statxbuf += p32(0) # stx_mtime.tv_nsec
                statxbuf += p32(0) # stx_mtime.padding
                statxbuf += p32(0) # stx_rdev_major
                statxbuf += p32(0) # stx_rdev_minor
                statxbuf += p32(0) # stx_dev_major
                statxbuf += p32(0) # stx_dev_minor
                statxbuf += p64(0) # stx_mnt_id
                statxbuf += p32(0) # stx_dio_mem_align
                statxbuf += p32(0) # stx_dio_offset_align
                statxbuf = statxbuf.ljust(256, b"\0")
                yield ('statx(0, "/tmp/xxx", 0, 0, &statxbuf)', "statx", [0, TMP_XXX, 0, 0, statxbuf])
                yield ('truncate("/tmp/xxx", 10)', "truncate", [TMP_XXX, 10])
                self.skipped_syscall.add("ftruncate")

            yield "access -> setxattr -> getxattr -> listxattr -> removexattr"
            yield ('access("/tmp/xxx", F_OK)', "access", [TMP_XXX, 0])
            if u2i(ret_history[-1]) >= 0:
                buf = "A" * 0xff + "\0"
                userx = "user.x\0"
                yield (
                    'setxattr("/tmp/xxx", "user.x", &buf, sizeof(buf), 0)',
                    "setxattr", [TMP_XXX, userx, buf, len(buf), 0],
                )
                self.skipped_syscall.add("lsetxattr")
                self.skipped_syscall.add("fsetxattr")
                if u2i(ret_history[-1]) >= 0:
                    buf= "\0" * 0x100
                    yield (
                        'getxattr("/tmp/xxx", "user.x", &buf, sizeof(buf))',
                        "getxattr", [TMP_XXX, userx, buf, len(buf)],
                    )
                    self.skipped_syscall.add("lgetxattr")
                    self.skipped_syscall.add("fgetxattr")
                    buf = "\0" * 0x100
                    yield ('listxattr("/tmp/xxx", &buf, sizeof(buf))', "listxattr", [TMP_XXX, buf, len(buf)])
                    self.skipped_syscall.add("llistxattr")
                    self.skipped_syscall.add("flistxattr")
                    yield ('removexattr("/tmp/xxx", "user.x")', "removexattr", [TMP_XXX, userx])
                    self.skipped_syscall.add("lremovexattr")
                    self.skipped_syscall.add("fremovexattr")

            yield "link -> unlink"
            TMP_XXX3 = test_dir + "/xxx3\0"
            yield ('link("/tmp/xxx", "/tmp/xxx3")', "link", [TMP_XXX, TMP_XXX3])
            self.skipped_syscall.add("linkat")
            if u2i(ret_history[-1]) >= 0:
                yield ('unlink("/tmp/xxx3")', "unlink", [TMP_XXX3])
                self.skipped_syscall.add("unlinkat")

            yield "symlink -> readlink -> rename -> unlink"
            TMP_XXX4 = test_dir + "/xxx4\0"
            yield ('symlink("/tmp/xxx", "/tmp/xxx4")', "symlink", [TMP_XXX, TMP_XXX4])
            self.skipped_syscall.add("symlinkat")
            if u2i(ret_history[-1]) >= 0:
                buf = "\0" * 0x100
                yield ('readlink("/tmp/xxx4", &buf, sizeof(buf))', "readlink", [TMP_XXX4, buf, len(buf)])
                self.skipped_syscall.add("readlinkat")
                TMP_XXX5 = test_dir + "/xxx5\0"
                yield ('rename("/tmp/xxx4", "/tmp/xxx5")', "rename", [TMP_XXX4, TMP_XXX5])
                self.skipped_syscall.add("renameat")
                self.skipped_syscall.add("renameat2")
                if u2i(ret_history[-1]) >= 0:
                    yield ('unlink("/tmp/xxx5")', "unlink", [TMP_XXX5])
                    self.skipped_syscall.add("unlinkat")
                else:
                    yield ('unlink("/tmp/xxx4")', "unlink", [TMP_XXX4])

            yield "inotify_init1 -> inotify_add_watch -> inotify_rm_watch -> close"
            yield ("fd = inotify_init1(0)", "inotify_init1", [0])
            self.skipped_syscall.add("inotify_init")
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                yield (
                    'wd = inotify_add_watch(fd, "/tmp/xxx", IN_MOVE_SELF)',
                    "inotify_add_watch", [fd, TMP_XXX, 0x800],
                )
                if u2i(ret_history[-1]) >= 0:
                    wd = ret_history[-1]
                    yield ("inotify_rm_watch(fd, wd)", "inotify_rm_watch", [fd, wd])
                yield ("close(fd)", "close", [fd])

            yield "open -> io_setup -> io_submit -> io_getevents -> close -> io_destroy"
            yield ('fd = open("/tmp/xxx", O_RDONLY)', "open", [TMP_XXX, 0o0, 0])
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                ctx_idp = p64(0)
                yield ("io_setup(1, &ctx_idp)", "io_setup", [1, ctx_idp])
                ctx_id = read_int_from_memory(bufbase)
                iocb = p64(0)                       # aio_data
                iocb += p32(0)                      # aio_key
                iocb += p32(0)                      # aio_rw_flags
                iocb += p16(0)                      # aio_lio_opcode: IOCB_CMD_PREAD
                iocb += p16(0)                      # aio_reqprio
                iocb += p32(fd)                     # aio_fildes
                iocb += p64(bufbase + 0x70) # aio_buf
                iocb += p64(0x100)                  # aio_nbytes
                iocb += p64(0)                      # aio_offset
                iocb += p64(0)                      # aio_reserved2
                iocb += p32(0)                      # aio_flags
                iocb += p32(0)                      # aio_resfd
                iocb += b"\0" * 0x100               # data buffer <-- aio_buf
                iocbp = plong(bufbase + 0x30) # iocb
                iocbp = iocbp.ljust(0x30, b"\0")     # padding
                iocbp += iocb
                yield ("io_submit(ctx_id, 1, &iocbp)", "io_submit", [ctx_id, 1, iocbp])
                events = p64(0)  # data
                events += p64(0) # obj
                events += p64(0) # res
                events += p64(0) # res2
                timeout = p64(0)  # tv_sec
                timeout += p64(0) # tv_nsec
                yield (
                    "io_getevents(ctx_id, 1, 1, &events, &timeout)",
                    "io_getevents", [ctx_id, 1, 1, events, timeout],
                )
                self.skipped_syscall.add("io_pgetevents")
                yield ("close(fd)", "close", [fd])
                yield ("io_destroy(ctx_id)", "io_destroy", [ctx_id])

            yield "io_uring_setup -> mmap -> io_uring_enter -> io_uring_register -> munmap"
            params = p32(0)      # sq_entries
            params += p32(0)     # cq_entries
            params += p32(0)     # flags
            params += p32(0)     # sq_thread_cpu
            params += p32(0)     # sq_thread_idle
            params += p32(0)     # features
            params += p32(0)     # wq_fd
            params += p32(0) * 3 # resv[3]
            params += p32(0)     # sq_off.head
            params += p32(0)     # sq_off.tail
            params += p32(0)     # sq_off.ring_mask
            params += p32(0)     # sq_off.ring_entries
            params += p32(0)     # sq_off.flags
            params += p32(0)     # sq_off.dropped
            params += p32(0)     # sq_off.array
            params += p32(0) * 3 # sq_off.resv[3]
            params += p32(0)     # cq_off.head
            params += p32(0)     # cq_off.tail
            params += p32(0)     # cq_off.ring_mask
            params += p32(0)     # cq_off.ring_entries
            params += p32(0)     # cq_off.overflow
            params += p32(0)     # cq_off.cqes
            params += p32(0)     # cq_off.flags
            params += p32(0) * 3 # cq_off.resv[3]
            yield ("ring_fd = io_uring_setup(1, &params)", "io_uring_setup", [1, params])
            params = slice_unpack(read_memory(bufbase, len(params)), 4)
            if u2i(ret_history[-1]) >= 0:
                ring_fd = ret_history[-1]
                if params[5] & 1: # IORING_FEAT_SINGLE_MMAP
                    sring_sz = params[16] + params[0] * 4    # sq_off.array + sq_entries * sizeof(uint)
                    cring_sz = params[25] + params[1] * 0x10 # cq_off.cqes + cq_entries * sizeof(struct io_uring_cqe)
                    sring_sz = max(sring_sz, cring_sz)
                    yield (
                        "mmap(0, sring_sz, RW-, MAP_SHARED|MAP_POPULATE, ring_fd, IORING_OFF_SQ_RING)",
                        "mmap", [0, sring_sz, 3, 0x1 | 0x8000, ring_fd, 0],
                    )
                    if u2i(ret_history[-1]) >= 0:
                        sq_ptr = ret_history[-1]
                        yield (
                            "io_uring_enter(ring_fd, 0, 0, 0, NULL, 8)",
                            "io_uring_enter", [ring_fd, 0, 0, 0, 0, 8],
                        )
                        arg = p32(0)
                        yield (
                            "io_uring_register(ring_fd, IORING_REGISTER_FILES, &arg, 1)",
                            "io_uring_register", [ring_fd, 2, arg, 1],
                        )
                        yield (
                            "io_uring_register(ring_fd, IORING_UNREGISTER_FILES, NULL, 0)",
                            "io_uring_register", [ring_fd, 3, 0, 0],
                        )
                        yield ("munmap(sq_ptr, sring_sz)", "munmap", [sq_ptr, sring_sz])
                yield ("close(ring_fd)", "close", [ring_fd])

            yield "unshare"
            yield ("unshare(CLONE_FS|CLONE_FILES)", "unshare", [0x200 | 0x400])

            yield "name_to_handle_at -> unlink"
            handle = p32(0x80)     # handle_bytes: MAX_HANDLE_SZ
            handle += p32(0)       # handle_type
            handle += b"\0" * 0x80 # f_handle
            mntid = p32(0)
            yield (
                'name_to_handle_at(0, "/tmp/xxx", &handle, &mntid, 0)',
                "name_to_handle_at", [0, TMP_XXX, handle, mntid, 0],
            )
            yield ('unlink("/tmp/xxx")', "unlink", [TMP_XXX])

            yield "mkdir -> open_tree -> close -> chdir -> rmdir"
            TMP_YYY = test_dir + "/yyy\0"
            yield ('mkdir("/tmp/yyy", 0777)', "mkdir", [TMP_YYY, 0o777])
            self.skipped_syscall.add("mkdirat")
            if u2i(ret_history[-1]) >= 0:
                yield ('fd = open_tree(-1, "/tmp/yyy", 0)', "open_tree", [-1, TMP_YYY, 0])
                if u2i(ret_history[-1]) >= 0:
                    fd = ret_history[-1]
                    yield ("close(fd)", "close", [fd])
                yield ('chdir("/tmp/yyy")', "chdir", [TMP_YYY])
                self.skipped_syscall.add("fchdir")
                if u2i(ret_history[-1]) >= 0:
                    yield ('chdir("..")', "chdir", ["..\0"])
                yield ('rmdir("/tmp/yyy")', "rmdir", [TMP_YYY])

            yield "chdir -> rmdir"
            yield ('chdir("/")', "chdir", ["/\0"])
            yield ('rmdir("{:s}")'.format(test_dir), "rmdir", [test_dir + "\0"])

            yield "statfs"
            buf = p64(0)      # f_type
            buf += p64(0)     # f_bsize
            buf += p64(0)     # f_blocks
            buf += p64(0)     # f_bfree
            buf += p64(0)     # f_bavail
            buf += p64(0)     # f_files
            buf += p64(0)     # f_ffree
            buf += p64(0)     # f_fsid
            buf += p64(0)     # f_namelen
            buf += p64(0)     # f_frsize
            buf += p64(0)     # f_flags
            buf += p64(0) * 4 # f_spare[4]
            yield ('statfs("/", &buf)', "statfs", ["/\0", buf])
            self.skipped_syscall.add("fstatfs")
            self.skipped_syscall.add("ustat")

            yield "open -> getdents -> fcntl -> close"
            yield ('fd = open("/", O_RDONLY)', "open", ["/\0", 0, 0])
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                buf = "\0" * 0x200
                yield ("getdents(fd, &buf, sizeof(buf))", "getdents", [fd, buf, len(buf)])
                self.skipped_syscall.add("getdents64")
                yield ("fcntl(fd, F_GETFD)", "fcntl", [fd, 1, 0])
                yield ("fcntl(fd, F_GETFL)", "fcntl", [fd, 3, 0])
                # F_GETLK and F_RDLCK (l_type) of SPARC are 7 and 1
                if is_sparc32():
                    F_GETLK = 7
                    flock = p16(1).ljust(0x200, b"\0")
                else:
                    F_GETLK = 5
                    flock = "\0" * 0x200
                yield ("fcntl(fd, F_GETLK, &flock)", "fcntl", [fd, F_GETLK, flock])
                # fcntl of the 32-bit kernels does not accept F_OFD_GETLK, but fcntl64 does
                if runtime.current_arch.ptrsize == 4:
                    yield ("fcntl(fd, F_OFD_GETLK, &flock)", "fcntl64", [fd, 36, flock])
                else:
                    yield ("fcntl(fd, F_OFD_GETLK, &flock)", "fcntl", [fd, 36, flock])
                yield ("close(fd)", "close", [fd])

            yield "invalid socket -> close"
            yield ("socket(22, SOCK_STREAM, 0)", "socket", [22, 1, 0])
            if u2i(ret_history[-1]) >= 0:
                yield ("close(fd)", "close", [ret_history[-1]])

            yield "socket AF_INET/TCP -> bind -> listen -> setsockopt -> getsockopt -> close"
            yield ("fd = socket(AF_INET, SOCK_STREAM, 0)", "socket", [2, 1, 0])
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                import socket
                sockaddr = p16(socket.AF_INET)          # sin_family
                sockaddr += struct.pack(">H", 13337)    # sin_port
                sockaddr += socket.inet_aton("0.0.0.0") # sin_addr.s_addr
                sockaddr += b"\0" * 8                   # sin_zero[8]
                yield ("bind(fd, &sockaddr, sizeof(sockaddr))", "bind", [fd, sockaddr, len(sockaddr)])
                yield ("listen(fd, 16)", "listen", [fd, 16])
                # SOL_SOCKET of SPARC is 0xffff
                if is_sparc32():
                    SOL_SOCKET = 0xffff
                else:
                    SOL_SOCKET = 1
                opt = p32(0)
                yield (
                    "setsockopt(fd, SOL_SOCKET, SO_DEBUG, &opt, sizeof(opt))",
                    "setsockopt", [fd, SOL_SOCKET, 1, opt, len(opt)],
                )
                optlen = p32(len(opt))
                yield (
                    "getsockopt(fd, SOL_SOCKET, SO_DEBUG, &opt, &optlen)", "getsockopt", [fd, SOL_SOCKET, 1, opt, optlen],
                )
                yield ("close(fd)", "close", [fd])

            yield "socket AF_INET/UDP -> connect -> getsockname -> getpeername -> close"
            yield ("fd = socket(AF_INET, SOCK_DGRAM , 0)", "socket", [2, 2, 0])
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                import socket
                sockaddr = p16(socket.AF_INET)          # sin_family
                sockaddr += struct.pack(">H", 13337)    # sin_port
                sockaddr += socket.inet_aton("0.0.0.0") # sin_addr.s_addr
                sockaddr += b"\0" * 8                   # sin_zero[8]
                yield ("connect(fd, &sockaddr, sizeof(sockaddr))", "connect", [fd, sockaddr, len(sockaddr)])
                sockaddr = p16(0)     # sin_family
                sockaddr += p16(0)    # sin_port
                sockaddr += p32(0)    # sin_addr.s_addr
                sockaddr += b"\0" * 8 # sin_zero[8]
                addr_len = p32(len(sockaddr)) # socklen_t
                yield ("getsockname(fd, &sockaddr, &addrlen)", "getsockname", [fd, sockaddr, addr_len])
                yield ("getpeername(fd, &sockaddr, &addrlen)", "getpeername", [fd, sockaddr, addr_len])
                yield ("close(fd)", "close", [fd])

            yield "socketpair AF_UNIX -> sendto -> recvfrom -> sendmsg -> recvmsg -> shutdown -> close"
            sv_array = p32(0) * 2 # sv[2]
            yield (
                "socketpair(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK, 0, &sv[])", "socketpair", [1, 1 | oflags(0o4000), 0, sv_array],
            )
            if u2i(ret_history[-1]) >= 0:
                sv0 = read_int32_from_memory(bufbase)
                sv1 = read_int32_from_memory(bufbase + 4)
                buf = "A" * 4
                yield ('sendto(sv[0], "AAAA", 4, 0, NULL, 0)', "sendto", [sv0, buf, len(buf), 0, 0, 0])
                buf = "\0" * 4
                yield ("recvfrom(sv[1], buf, 4, 0, NULL, NULL)", "recvfrom", [sv1, buf, len(buf), 0, 0, 0])
                msg = plong(0)                       # msg_name
                msg += plong(0)                      # msg_namelen
                msg += plong(bufbase + 0x40) # msg_iov
                msg += plong(1)                      # msg_iovlen
                msg += plong(0)                      # msg_control
                msg += plong(0)                      # msg_controllen
                msg += plong(0)                      # msg_flags
                msg = msg.ljust(0x40, b"\0")         # padding
                msg += plong(bufbase + 0x50) # iov_base
                msg += plong(4)                      # iov_len
                msg = msg.ljust(0x50, b"\0")         # padding
                msg += b"AAAA"                       # data
                yield ("sendmsg(sv[0], &msg, 0)", "sendmsg", [sv0, msg, 0])
                self.skipped_syscall.add("sendmmsg")
                yield ("recvmsg(sv[1], &msg, 0)", "recvmsg", [sv1, msg, 0])
                self.skipped_syscall.add("recvmmsg")
                yield ("shutdown(sv[0], SHUT_RDWR)", "shutdown", [sv0, 2])
                yield ("close(sv[0])", "close", [sv0])
                yield ("close(sv[1])", "close", [sv1])

            yield "memfd_create -> close"
            yield ('fd = memfd_create("test", 0)', "memfd_create", ["test\0", 0])
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                yield ("close(fd)", "close", [fd])

            yield "add_key -> request_key -> keyctl"
            user = "user\0"
            tkey = "test:testkey\0"
            payload = "payload\0"
            yield (
                'add_key("user", "test:testkey", "payload", plen, KEY_SPEC_PROCESS_KEYRING)',
                "add_key", [user, tkey, payload, len(payload) - 1, 0xffff_fffe]
            )
            callout_info = "\0" * 0x100
            yield (
                'request_key("user", "test:testkey", &callout_info, KEY_SPEC_PROCESS_KEYRING)',
                "request_key", [user, tkey, callout_info, 0xffff_fffe]
            )
            if u2i(ret_history[-1]) >= 0:
                key_serial = ret_history[-1]
                yield ("keyctl(KEYCTL_REVOKE, key_serial)", "keyctl", [3, key_serial, 0, 0, 0])

            yield "invalid add_key"
            tkey = "A" * 0x100
            yield (
                'add_key("user", "AAAAAAAA...", NULL, 0, KEY_SPEC_PROCESS_KEYRING)',
                "add_key", [user, tkey, 0, 0, 0xffff_fffe]
            )

            yield "open /dev/ptmx -> close"
            yield ('fd = open("/dev/ptmx", O_RDWR|O_NOCTTY)', "open", ["/dev/ptmx\0", oflags(0o2 | 0o400), 0])
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                yield ("close(fd)", "close", [fd])

            yield "open /proc/self/stat -> close"
            yield ('fd = open("/proc/self/stat", O_RDONLY)', "open", ["/proc/self/stat\0", 0, 0])
            if u2i(ret_history[-1]) >= 0:
                fd = ret_history[-1]
                yield ("close(fd)", "close", [fd])

            self.skipped_syscall.add("restart_syscall")   # difficult to implement generically
            self.skipped_syscall.add("pause")             # difficult to implement generically
            self.skipped_syscall.add("rt_sigreturn")      # difficult to implement generically
            self.skipped_syscall.add("rt_sigsuspend")     # difficult to implement generically
            self.skipped_syscall.add("clone")             # difficult to implement generically
            self.skipped_syscall.add("clone3")            # difficult to implement generically
            self.skipped_syscall.add("execve")            # difficult to implement generically
            self.skipped_syscall.add("execveat")          # difficult to implement generically
            self.skipped_syscall.add("fork")              # difficult to implement generically
            self.skipped_syscall.add("vfork")             # difficult to implement generically
            self.skipped_syscall.add("exit")              # difficult to implement generically
            self.skipped_syscall.add("exit_group")        # difficult to implement generically
            self.skipped_syscall.add("wait4")             # difficult to implement generically
            self.skipped_syscall.add("waitid")            # difficult to implement generically
            self.skipped_syscall.add("accept")            # difficult to implement generically
            self.skipped_syscall.add("accept4")           # difficult to implement generically
            self.skipped_syscall.add("setsid")            # difficult to implement generically
            self.skipped_syscall.add("io_cancel")         # difficult to implement generically
            self.skipped_syscall.add("seccomp")           # affect subsequent system calls
            self.skipped_syscall.add("rseq")              # affect subsequent system calls
            self.skipped_syscall.add("pkey_alloc")        # maybe unsupported by qemu HW
            self.skipped_syscall.add("pkey_mprotect")     # maybe unsupported by qemu HW
            self.skipped_syscall.add("pkey_free")         # maybe unsupported by qemu HW
            self.skipped_syscall.add("modify_ldt")        # supported i386 only
            self.skipped_syscall.add("lookup_dcookie")    # deprecated
            self.skipped_syscall.add("quotactl")          # supported ufs only
            self.skipped_syscall.add("setgroups")         # need CAP_SETGID
            self.skipped_syscall.add("chroot")            # need CAP_SYS_CHROOT
            self.skipped_syscall.add("acct")              # need CAP_SYS_PACCT
            self.skipped_syscall.add("ptrace")            # need CAP_SYS_PTRACE
            self.skipped_syscall.add("iopl")              # need CAP_SYS_RAWIO
            self.skipped_syscall.add("ioperm")            # need CAP_SYS_RAWIO
            self.skipped_syscall.add("vhangup")           # need CAP_SYS_TTY_CONFIG
            self.skipped_syscall.add("reboot")            # need CAP_SYS_BOOT
            self.skipped_syscall.add("kexec_load")        # need CAP_SYS_BOOT
            self.skipped_syscall.add("kexec_file_load")   # need CAP_SYS_BOOT
            self.skipped_syscall.add("init_module")       # need CAP_SYS_MODULE
            self.skipped_syscall.add("finit_module")      # need CAP_SYS_MODULE
            self.skipped_syscall.add("delete_module")     # need CAP_SYS_MODULE
            self.skipped_syscall.add("syslog")            # need CAP_SYS_ADMIN
            self.skipped_syscall.add("pivot_root")        # need CAP_SYS_ADMIN
            self.skipped_syscall.add("mount")             # need CAP_SYS_ADMIN
            self.skipped_syscall.add("umount2")           # need CAP_SYS_ADMIN
            self.skipped_syscall.add("swapon")            # need CAP_SYS_ADMIN
            self.skipped_syscall.add("swapoff")           # need CAP_SYS_ADMIN
            self.skipped_syscall.add("sethostname")       # need CAP_SYS_ADMIN
            self.skipped_syscall.add("setdomainname")     # need CAP_SYS_ADMIN
            self.skipped_syscall.add("setns")             # need CAP_SYS_ADMIN
            self.skipped_syscall.add("move_mount")        # need CAP_SYS_ADMIN
            self.skipped_syscall.add("fsopen")            # need CAP_SYS_ADMIN
            self.skipped_syscall.add("fspick")            # need CAP_SYS_ADMIN
            self.skipped_syscall.add("fsconfig")          # need CAP_SYS_ADMIN
            self.skipped_syscall.add("fsmount")           # need CAP_SYS_ADMIN
            self.skipped_syscall.add("fanotify_init")     # need CAP_SYS_ADMIN
            self.skipped_syscall.add("fanotify_mark")     # need CAP_SYS_ADMIN
            self.skipped_syscall.add("clock_settime")     # need CAP_SYS_TIME
            self.skipped_syscall.add("settimeofday")      # need CAP_SYS_TIME
            self.skipped_syscall.add("open_by_handle_at") # need CAP_DAC_READ_SEARCH
            return None

        self.scheduled_syscall = set()
        self.skipped_syscall = set()

        ret_history = []
        for testcase in gen_testcase():
            if isinstance(testcase, str):
                gef_print(titlify(testcase, msg_color="bold"))
                self.scheduled_syscall |= set(testcase.split(" -> "))
                continue

            desc, syscall_name, args = testcase
            name, args = resolve(syscall_name, args)
            if name is None:
                # unavailable on this ABI; the dependent testcases see -ENOSYS
                ret_history.append(-38)
                continue
            if test_dir not in desc:
                desc = desc.replace("/tmp/", test_dir + "/")
            if name != syscall_name:
                desc = "{:s} (as {:s})".format(desc, name)
            gef_print(titlify("{:s};".format(desc)))
            self.setup_syscall(name, args)
            for bp in breakpoints:
                bp.enabled = True
            ret = self.continue_syscall(name)
            gef_print("ret: {:#x}".format(ret))
            signed_ret = u2i(ret, runtime.current_arch.bit_length)
            if -4095 <= signed_ret < 0:
                gef_print(Color.colorify("WARNING: r < 0", "bold red underline"))
                gdb.execute("errno {:#x}".format(ret))
                # a 32-bit address may have the MSB set, so only an error is made negative
                ret = signed_ret
            ret_history.append(ret)

            for bp in breakpoints:
                bp.enabled = False

        self.dump_untested_syscall()
        return

    def cleanup(self, hwbp, option_info):
        for bp in gdb.breakpoints() or ():
            if bp != hwbp and getattr(bp, "option", None) is not option_info:
                continue
            if bp.is_valid():
                bp.delete()
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system",))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "PPC32", "PPC64", "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel
    @only_if_kvm_disabled
    @only_if_smp_disabled
    def do_invoke(self, args):
        info("Wait for memory scan")

        kversion = Kernel.version()
        if kversion is None:
            err("Could not find Linux kernel")
            return
        if kversion < "3.0":
            err("Unsupported before v3.0")
            return

        allocator = Kernel.get_slab_type()
        if allocator == "Unknown":
            err("Unsupported: Unknown allocator")
            return

        # initialize
        self.extra_info = KernelAllocTracer.get_extra_info(allocator)
        if self.extra_info is None:
            if allocator == "SLUB":
                err("Failed to initialize")
                return
            # without the cache names (e.g., SLOB), the filter matches nothing
            if args.filter:
                err("Unsupported filtering by slab name for {:s}".format(allocator))
                return
            warn("Unsupported viewing detailed information for {:s}".format(allocator))
            # fall through
        elif args.meta:
            if self.extra_info.page_offset_slab_cache is not None:
                info("offsetof({:s}, slab_cache): {:#x}".format(Kernel.slab_page_str(), self.extra_info.page_offset_slab_cache))
            info("offsetof(kmem_cache, name): {:#x}".format(self.extra_info.kmem_cache_offset_name))
            info("offsetof(kmem_cache, size): {:#x}".format(self.extra_info.kmem_cache_offset_size))

        # get task
        ktask = Kernel.task()
        if not ktask.initialize(regs=True):
            for func, line in Kernel.export_meta(self, ktask.meta):
                func(line)
            err("Could not resolve the tasks, unable to continue")
            return
        sleeps = ktask.get_tasks(comm_filter=[re.compile("sleep")])
        if not sleeps:
            err("Could not find `sleep` process, unable to continue")
            info("Do `/bin/sleep 5` in the guest (use full path), then `{:s}` again".format(
                self._cmdline_,
            ))
            return
        if len(sleeps) != 1:
            err("Multiple sleep processes are found, unable to continue")
            return
        target_task = sleeps[0]["task"]
        info("The task of `sleep`: {:#x}".format(target_task))

        # create option_info
        option_info = KernelAllocTracer.create_option_info(args, target_task)

        # get the saved user PC for the breakpoint and SP for process matching
        if is_x86_64():
            pc_name, sp_name = ("rip", "rsp")
        elif is_x86_32():
            pc_name, sp_name = ("eip", "esp")
        elif is_riscv():
            pc_name, sp_name = ("epc", "sp")
        elif is_ppc():
            pc_name, sp_name = ("nip", "r1")
        elif is_s390x():
            pc_name, sp_name = ("pswa", "r15")
        elif is_loongarch64():
            pc_name, sp_name = ("era", "sp")
        elif is_sparc32():
            # pc is the trap instruction while the syscall is in progress, and the return goes to npc
            pc_name, sp_name = ("npc", "sp")
        else:
            pc_name, sp_name = ("pc", "sp")
        regs = None
        if ktask.enabled["regs"] and sleeps[0]["kstack"] is not None:
            regs = ktask.get_regs(sleeps[0]["kstack"], ktask.offset_ptregs)
        if not regs:
            err("Failed to get {:s} and {:s}".format(pc_name, sp_name))
            return
        rip_of_sleep = regs[pc_name]
        rsp_of_sleep = regs[sp_name]
        info("The sleep's ${:s}: {:#x}, ${:s}: {:#x} (at the return of the syscall in progress)".format(
            pc_name, rip_of_sleep, sp_name, rsp_of_sleep,
        ))

        # get syscall table (a 32-bit kernel has the native one, not the compat one)
        if is_x86_32() or is_arm32():
            syscall_table = Syscall.get_syscall_table(runtime.current_arch.arch, "N32")
        elif is_ppc32() or is_sparc32():
            syscall_table = Syscall.get_syscall_table(runtime.current_arch.arch, "32")
        else:
            syscall_table = Syscall.get_syscall_table()
        if syscall_table is None:
            err("Could not find the syscall table")
            return
        self.syscall_table = {e.name: e for n, e in syscall_table.nr_table.items() if n < 0x1000}
        self.syscall_tables = Kernel.syscall().get_tables()

        self.ptrsize = runtime.current_arch.ptrsize
        hwbp = None
        with ContextManager.hidden_context():
            try:
                hwbp = KmallocAllocatedBy_UserlandHardwareBreakpoint(rip_of_sleep, target_task, rsp_of_sleep)
                self.hwbp = hwbp
                breakpoints = KernelAllocTracerOutput.set_bp_to_kmalloc_kfree(option_info, self.extra_info)
                info("Setup is complete. continuing...")
                gdb.execute("continue")

                if not hwbp.matched or get_register("$pc") != rip_of_sleep:
                    raise gdb.GdbError("Not stopped at the expected sleep syscall return")
                if is_in_kernel() or runtime.current_arch.ptrsize != self.ptrsize:
                    raise gdb.GdbError("Expected a {:d}-bit userspace syscall return".format(self.ptrsize * 8))
                insn = runtime.current_arch.syscall_insn
                if Endian.is_big_endian():
                    insn = insn[::-1]
                # PPC64 also enters by `scv 0` (e.g., busybox on POWER9)
                if is_ppc64() and read_memory(rip_of_sleep - 4, 4) == p32(0x44000001):
                    insn = p32(0x44000001)
                self.syscall_insn = insn
                self.syscall_pc = rip_of_sleep - len(insn)
                self.scratch_start = runtime.current_arch.sp
                self.scratch_end = runtime.current_arch.sp
                self.tested_syscall = set()
                # SPARC32 saves the register window to the stack (STACKFRAME_SZ), so the buffers are put above it
                self.buf_offset = 0
                if is_sparc32():
                    self.buf_offset = 0x60
                mmap_args = [0, 0x10000, 3, 0x8022, -1, 0]
                if "mmap2" in self.syscall_table:
                    mmap_name = "mmap2"
                else:
                    mmap_name = "mmap"
                if is_s390x():
                    # old_mmap() takes the arguments in a struct, which is put below the stack pointer
                    mmap_args = [b"".join(p64(x & 0xffff_ffff_ffff_ffff) for x in mmap_args)]
                    self.scratch_start -= 0x100
                    gdb.execute("set $sp={:#x}".format(self.scratch_start), to_string=True)
                    hwbp.sp = self.scratch_start
                self.setup_syscall(mmap_name, mmap_args)
                scratch = self.continue_syscall(mmap_name)
                if -4095 <= u2i(scratch, runtime.current_arch.bit_length) < 0:
                    raise gdb.GdbError("Could not allocate syscall scratch memory")
                self.scratch_start = scratch + 0x8000
                self.scratch_end = scratch + 0x10000
                with ContextManager.arm32_aapcs():
                    gdb.execute("set $sp={:#x}".format(self.scratch_start), to_string=True)
                    gdb.execute("set $pc={:#x}".format(rip_of_sleep), to_string=True)
                    if is_sparc32():
                        gdb.execute("set $npc={:#x}".format(rip_of_sleep + 4), to_string=True)
                hwbp.sp = self.scratch_start
                if is_ppc32():
                    # The hash table of PPC32 holds a PTE only after an access, and the debugger translates by it.
                    # MAP_POPULATE does not go through the hash table, so the kernel writes the scratch once.
                    # GRND_INSECURE (v5.6~) writes it even before the entropy pool is ready
                    self.setup_syscall("getrandom", [scratch, 0x10000, 4])
                    ret = self.continue_syscall("getrandom")
                    # before v5.6 (EINVAL) or v3.17 (ENOSYS), rt_sigprocmask writes the old sigset to each page
                    if u2i(ret, runtime.current_arch.bit_length) < 0:
                        for page in range(scratch, scratch + 0x10000, Kernel.slab_page_size()):
                            self.setup_syscall("rt_sigprocmask", [0, 0, page, 8])
                            ret = self.continue_syscall("rt_sigprocmask")
                            if u2i(ret, runtime.current_arch.bit_length) < 0:
                                raise gdb.GdbError("Could not write syscall scratch memory")

                self.test_syscall(breakpoints)
                info("Syscall test is complete, cleaning up...")
                self.setup_syscall("exit", [0])
            finally:
                self.cleanup(hwbp, option_info)
        info("Exiting `sleep` process... (Please issue Ctrl+C)")
        gdb.execute("continue")
        return



class KernelWatchBreakpoint(gdb.Breakpoint):
    """The common part of the hook breakpoints of kuaf-watch and kpage-watch: a breakpoint at the entry `loc` of `sym`,
    which reports to `watcher`. It is created disabled, and the watcher enables it once all hooks are set."""

    def __init__(self, loc, sym, watcher):
        super().__init__("*{:#x}".format(Kernel.get_local_entry(loc)), gdb.BP_BREAKPOINT, internal=False)
        self.sym = sym
        self.watcher = watcher
        self.enabled = False
        return

class KernelWatchRetBreakpoint(gdb.Breakpoint):
    """The common part of the return breakpoints of kpage-watch: an internal breakpoint at the return address `loc` of
    the call of `sym` that `task_addr` made from `caller_pc`. It remembers the call context, so that the return of
    another call (e.g. of another thread or an interrupt) is told apart, and removes the disabled ones of its class."""

    def __init__(self, loc, sym, caller_pc, task_addr, watcher):
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=True)
        self.sym = sym
        self.caller_pc = caller_pc
        self.task_addr = task_addr
        self.watcher = watcher
        self.call_context = Kernel.get_call_context(task_addr)
        KernelAllocTracer.clear_disabled_breakpoints(self.__class__.__name__, owner=self.watcher)
        return


class KtraceBreakpoint(gdb.Breakpoint):
    """Create a breakpoint to print information for kernel functions."""

    def __init__(self, loc, sym, owner, asmlinkage=False):
        super().__init__("*{:#x}".format(Kernel.get_local_entry(loc)), gdb.BP_BREAKPOINT, internal=False)
        self.loc = loc
        self.sym = sym
        self.owner = owner
        self.asmlinkage = asmlinkage
        return

    def stop(self):
        Cache.reset_gef_caches()
        KernelAllocTracer.clear_disabled_breakpoints("KtraceRetBreakpoint", owner=self.owner)

        task_addr, task_name = KernelAllocTracer.get_task()

        # get args
        arg_key_color = Config.get("theme.registers_register_name")
        args = []
        nb_argument = 6 # guessed
        for i in range(nb_argument):
            try:
                key, value = Kernel.get_ith_parameter(i, asmlinkage=self.asmlinkage)
                value = AddressUtil.recursive_dereference_to_string(value)
            except gdb.error:
                args.append("    arg{:d} = <unavailable>".format(i))
                break
            args.append("    {} = {}".format(Color.colorify(key, arg_key_color), value))

        call_id = next(self.owner.call_ids)
        task_prefix = Color.boldify("[task:{:#018x} {:16s}]".format(task_addr, task_name or "?"))
        gef_print("{:s} {:#x} <{:s}> ( // enter // call_id:{:#x}".format(
            task_prefix, self.loc, self.sym, call_id,
        ))
        for arg in args:
            gef_print(arg)
        gef_print(")")

        try:
            ret_addr = Kernel.get_return_address()
            if ret_addr is None:
                raise gdb.error("Return address unavailable")
            KtraceRetBreakpoint(ret_addr, self.loc, self.sym, task_addr, call_id, self.owner)
        except gdb.error as e:
            warn("call_id:{:#x}: return is not observed: {:s}".format(call_id, str(e)))
        return False


class KtraceRetBreakpoint(gdb.Breakpoint):
    """Create a breakpoint to print information for kernel functions."""

    def __init__(self, ret_addr, loc, sym, task_addr, call_id, owner):
        self.owner = owner
        self.call_context = Kernel.get_call_context(task_addr)
        super().__init__("*{:#x}".format(ret_addr), gdb.BP_BREAKPOINT, internal=True)
        self.loc = loc
        self.sym = sym
        self.call_id = call_id
        return

    def stop(self):
        Cache.reset_gef_caches()
        task_addr, task_name = KernelAllocTracer.get_task()
        if self.call_context != Kernel.get_call_context(task_addr, at_return=True):
            return False
        self.enabled = False

        arg_key_color = Config.get("theme.registers_register_name")
        reg = runtime.current_arch.return_register
        value = AddressUtil.recursive_dereference_to_string(get_register(reg))
        msg = "    {} = {}".format(Color.colorify(reg, arg_key_color), value)

        task_prefix = Color.boldify("[task:{:#018x} {:16s}]".format(task_addr, task_name or "?"))
        gef_print("{:s} {:#x} <{:s}> ( // return // call_id:{:#x}".format(
            task_prefix, self.loc, self.sym, self.call_id,
        ))
        gef_print(msg)
        gef_print(")")
        return False


@register_command
class KernelTraceCommand(GenericCommand):
    """Trace arguments and returns of the specified kernel functions."""

    _cmdline_ = "ktrace"
    _category_ = "06-i. Qemu-system/KGDB Cooperation - Linux Dynamic Inspection"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("function", metavar="FUNCTION", nargs="+", help="exact kernel function names.")
    parser.add_argument("--asmlinkage", action="store_true", help="use the i386 stack ABI for selected functions.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} commit_creds prepare_kernel_cred",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "All definitions of each exact function name are included; duplicate addresses are skipped.",
        "Arguments are six guessed machine words; function prototypes and pt_regs syscall arguments are not decoded.",
        "Tracing continues until interrupted or stopped by another breakpoint; tracing breakpoints are then removed.",
        "Tail calls and non-local exits may have no observed return.",
    ])

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel
    @only_if_kvm_disabled
    def do_invoke(self, args):
        ret = Ksym.get_kallsyms()
        if ret is None:
            err("Could not resolve kernel symbols")
            return
        requested = set(args.function)
        functions = collections.defaultdict(list)
        for addr, name, typ in ret[0]:
            if name in requested and typ.lower() in ("t", "w"):
                functions[name].append(addr)
        targets = {}
        for name in dict.fromkeys(args.function):
            if not functions[name]:
                err("Could not find kernel function: {:s}".format(name))
                return
            for addr in functions[name]:
                targets.setdefault(addr, name)
        self.call_ids = itertools.count(1)
        if is_x86_32():
            if args.asmlinkage:
                info("Argument ABI: {:s}".format("asmlinkage (stack)"))
            else:
                info("Argument ABI: {:s}".format("regparm=3"))
        try:
            for addr, name in targets.items():
                gef_print(name + ": ", end="")
                KtraceBreakpoint(addr, name, self, args.asmlinkage)
            info("Setup is complete (set {:d} breakpoints). continuing...".format(len(targets)))
            gdb.execute("continue")
            info("ktrace is complete, cleaning up...")
        finally:
            GefUtil.delete_breakpoints(self, report_pending=True)
        return



class KuafWatchAllocBreakpoint(gdb.Breakpoint):
    """Create a breakpoint at an allocator entry for kuaf-watch."""

    def __init__(self, loc, sym, watcher):
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=False)
        self.sym = sym
        self.watcher = watcher
        self.enabled = False
        return

    def stop(self):
        Cache.reset_gef_caches()
        # Capture the caller and execution context before the function can schedule.
        try:
            ret_addr = KmallocTracerCommand.get_return_address()
        except gdb.error:
            return False
        KuafWatchAllocRetBreakpoint(ret_addr, self.sym, ret_addr, self.watcher)
        return False



class KuafWatchAllocRetBreakpoint(gdb.Breakpoint):
    """Create a breakpoint at an allocator return for kuaf-watch."""

    def __init__(self, loc, sym, caller_pc, watcher):
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=True)
        self.sym = sym
        self.caller_pc = caller_pc
        self.watcher = watcher
        task_addr, task_name = KmallocTracerCommand.get_task()
        self.call_context = Kernel.get_call_context(task_addr)
        KmallocTracerCommand.clear_disabled_breakpoints("KuafWatchAllocRetBreakpoint", owner=self.watcher)
        return

    def stop(self):
        Cache.reset_gef_caches()
        task_addr, task_name = KmallocTracerCommand.get_task()
        if self.call_context != Kernel.get_call_context(task_addr, at_return=True):
            return False
        allocated = AddressUtil.parse_address(runtime.current_arch.return_register)
        self.enabled = False
        return self.watcher.handle_alloc(allocated, self.sym, self.caller_pc)



class KuafWatchFreeBreakpoint(gdb.Breakpoint):
    """Create a breakpoint at kfree for kuaf-watch."""

    def __init__(self, loc, sym, index_of_addr_arg, watcher):
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=False)
        self.sym = sym
        self.index_of_addr_arg = index_of_addr_arg
        self.watcher = watcher
        self.enabled = False
        return

    def stop(self):
        Cache.reset_gef_caches()
        to_free = KmallocTracerCommand.get_ith_parameter(self.index_of_addr_arg)
        if to_free == 0:
            return False
        caller_pc = KmallocTracerCommand.get_return_address()
        return self.watcher.handle_free(to_free, self.sym, caller_pc)



class KuafWatchBulkFreeBreakpoint(gdb.Breakpoint):
    """Create a breakpoint at kmem_cache_free_bulk for kuaf-watch."""

    def __init__(self, loc, sym, watcher):
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=False)
        self.sym = sym
        self.watcher = watcher
        self.enabled = False
        return

    def stop(self):
        Cache.reset_gef_caches()
        size = KmallocTracerCommand.get_ith_parameter(1)
        objects = KmallocTracerCommand.get_ith_parameter(2)
        if size == 0 or objects == 0:
            return False

        caller_pc = KmallocTracerCommand.get_return_address()
        stop = False
        ptrsize = runtime.current_arch.ptrsize
        try:
            # Keep remote reads bounded while still handling every object in the batch.
            for index in range(0, size, 256):
                count = min(size - index, 256)
                data = read_memory(objects + index * ptrsize, count * ptrsize)
                for to_free in slice_unpack(data, ptrsize):
                    if to_free == 0:
                        continue
                    # In object mode avoid the comparatively expensive slab lookup for
                    # unrelated entries. Cache mode intentionally resolves every entry.
                    if self.watcher.cache_name is None and to_free not in self.watcher.watched:
                        continue
                    stop |= self.watcher.handle_free(to_free, self.sym, caller_pc)
        except (gdb.error, OverflowError, ValueError):
            pass
        return stop



@register_command
class KuafWatchCommand(GenericCommand):
    """Track the alloc/free/reuse lifecycle of a slab object (or an entire cache) for UAF analysis."""

    _cmdline_ = "kuaf-watch"
    _category_ = "06-i. Qemu-system/KGDB Cooperation - Linux Dynamic Inspection"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", metavar="ADDRESS", nargs="*", type=AddressUtil.parse_address,
                        help="the slab object address(es) (or interior pointer) to watch.")
    parser.add_argument("-c", "--cache", help="follow an entire slab cache by name instead of specific objects.")
    parser.add_argument("-s", "--stop-on-reuse", action="store_true", help="stop at the first reuse (re-allocation) event.")
    parser.add_argument("-t", "--backtrace", action="store_true", help="display a backtrace for each event.")
    _syntax_ = parser.format_help()

    _example_ = [
        "{0:s} 0xffff888012345600                     # watch one object's alloc/free/reuse",
        "{0:s} 0xffff888012345600 0xffff888012345700  # watch several objects at once",
        "{0:s} --cache kmalloc-256                    # watch every object of a cache",
        "{0:s} 0xffff888012345600 -s                  # break at the first reuse",
    ]
    _example_ = "\n".join(_example_).format(_cmdline_)

    _note_ = [
        "Disable `-enable-kvm` option for qemu-system (#PF may occur).",
        "Append `tsc=unstable` option for kernel cmdline.",
        "This is a higher-level view built on the same allocator breakpoints as kmalloc-tracer.",
        "In --cache mode the slab cache of every alloc/free is resolved, which is slower than single-object mode.",
        "This command requires CONFIG_RANDSTRUCT=n.",
    ]
    _note_ = "\n".join(_note_)

    def resolve_offsets(self):
        self.offset_pid = None
        ret = gdb.execute("ktask --no-pager --meta", to_string=True)
        r = re.search(r"offsetof\(task_struct, pid\): (0x\S+)", ret)
        if r:
            self.offset_pid = int(r.group(1), 16)
        return

    def get_task_info(self):
        cpu = KernelPerCpu.get_cpu_index(gdb.selected_thread())
        task_addr, comm = KmallocTracerCommand.get_task()
        pid = None
        if task_addr and self.offset_pid is not None:
            pid = read_int32_from_memory(task_addr + self.offset_pid)
        return task_addr, comm, pid, cpu

    def lookup_cache(self, addr):
        ret = KmallocTracerCommand.virt2name_and_size(addr)
        if ret:
            return ret[0]
        return None

    def resolve_object(self, addr):
        """Resolve (object_base, cache_name, object_size, state) for a slab address, or None."""
        out = Color.remove_color(gdb.execute("slab-contains {:#x}".format(addr), to_string=True))
        m = re.search(r"^name: (\S+)\s+object_size: (\S+)", out, re.M)
        if not m:
            return None
        name, object_size = m.group(1), int(m.group(2), 0)
        m = re.search(r"^object_base: (0x\S+)", out, re.M)
        if not m:
            return None
        base = int(m.group(1), 16)
        m = re.search(r"^status: (freed|in-use)", out, re.M)
        state = None
        if m:
            if m.group(1) == "freed":
                state = "freed"
            else:
                state = "allocated"
        return base, name, object_size, state

    def emit_event(self, tag, addr, cache, caller_pc, api):
        _task_addr, _comm, pid, cpu = self.get_task_info()
        caller = Symbol.format(caller_pc, bracket="", missing="?" if caller_pc is None else "{:#x}".format(caller_pc))
        if tag == "FREE":
            theme = "theme.heap_chunk_address_freed"
        else:
            theme = "theme.heap_chunk_address_used"
        addr_s = Color.colorify_hex(addr, Config.get(theme))
        cache_s = Color.colorify(cache or "?", Config.get("theme.heap_chunk_label"))
        gef_print("[{:5s}] {:s}  cache={:s}".format(tag, addr_s, cache_s))
        if pid is None:
            pid_s = "?"
        else:
            pid_s = "{:d}".format(pid)
        gef_print("        caller={:s}  pid={:s} cpu={:s}  api={:s}".format(
            caller, pid_s, "?" if cpu is None else str(cpu), api,
        ))
        if self.backtrace:
            KmallocTracerCommand.print_backtrace(True)
        return

    def handle_alloc(self, allocated, sym, caller_pc):
        if self.cache_name is None:
            if allocated not in self.watched:
                return False
            cache = self.lookup_cache(allocated) or self.watched[allocated]
        else:
            cache = self.lookup_cache(allocated)
            if cache != self.cache_name:
                return False
        reuse = allocated in self.freed_slots
        self.freed_slots.discard(allocated)
        self.emit_event("ALLOC", allocated, cache, caller_pc, sym)
        return self.stop_on_reuse and reuse

    def handle_free(self, to_free, sym, caller_pc):
        if self.cache_name is None:
            if to_free not in self.watched:
                return False
            cache = self.watched[to_free]
        else:
            cache = self.lookup_cache(to_free)
            if cache != self.cache_name:
                return False
        self.freed_slots.add(to_free)
        self.emit_event("FREE", to_free, cache, caller_pc, sym)
        return False

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system",))
    @only_if_specific_arch(arch=("x86_32", "x86_64", "ARM32", "ARM64"))
    @only_if_in_kernel
    @only_if_kvm_disabled
    def do_invoke(self, args):
        if args.cache is None and not args.address:
            err("Specify an ADDRESS or --cache CACHE")
            return

        kversion = Kernel.version()
        if kversion is None:
            err("Could not find Linux kernel")
            return
        if kversion < "3.0":
            err("Unsupported before v3.0")
            return

        allocator = Kernel.get_slab_type()
        if allocator not in ["SLUB", "SLUB_TINY", "SLAB"]:
            err("Unsupported: SLOB, Unknown allocator")
            return

        info("Wait for memory scan")
        self.resolve_offsets()
        self.stop_on_reuse = args.stop_on_reuse
        self.backtrace = args.backtrace
        self.watched = {}
        self.freed_slots = set()

        if args.cache is not None:
            self.cache_name = args.cache
            info("Watching cache: {:s}".format(Color.colorify(self.cache_name, Config.get("theme.heap_chunk_label"))))
        else:
            self.cache_name = None
            for address in args.address:
                resolved = self.resolve_object(address)
                if resolved is None:
                    err("{:#x} is not a slab object".format(address))
                    continue
                base, cache, object_size, state = resolved
                if base in self.watched:
                    # several interior pointers can designate the same object
                    continue
                self.watched[base] = cache
                if state == "freed":
                    self.freed_slots.add(base)
                gef_print("[{:5s}] {:s}  cache={:s}  object_size={:#x}  state={:s}".format(
                    "WATCH",
                    Color.colorify_hex(base, Config.get("theme.heap_chunk_address_used")),
                    Color.colorify(cache, Config.get("theme.heap_chunk_label")),
                    object_size, state or "unknown",
                ))
            if not self.watched:
                err("No slab object to watch")
                return

        try:
            # set breakpoints (reuse kmalloc-tracer's allocator symbol tables)
            kmalloc_syms, kfree_syms = KmallocTracerCommand.get_kmalloc_kfree_syms()
            # Dedicated caches (task_struct, cred, filp, ...) - the usual UAF targets - are
            # released with kmem_cache_free, not kfree, so track it as well (ptr is arg 1).
            kfree_syms = kfree_syms + [["kmem_cache_free", 1]]
            breakpoints = []
            for sym, _index_of_size_arg in kmalloc_syms:
                func_addr = Ksym.get_addr(sym)
                if func_addr:
                    gef_print(sym + ": ", end="")
                    breakpoints.append(KuafWatchAllocBreakpoint(func_addr, sym, self))
            for sym, index_of_addr_arg in kfree_syms:
                func_addr = Ksym.get_addr(sym)
                if func_addr:
                    gef_print(sym + ": ", end="")
                    breakpoints.append(KuafWatchFreeBreakpoint(func_addr, sym, index_of_addr_arg, self))
            bulk_free_sym = "kmem_cache_free_bulk"
            func_addr = Ksym.get_addr(bulk_free_sym)
            if func_addr:
                gef_print(bulk_free_sym + ": ", end="")
                breakpoints.append(KuafWatchBulkFreeBreakpoint(func_addr, bulk_free_sym, self))
            if not breakpoints:
                warn("No allocator hooks resolved; nothing will be observed")
                return
            for bp in breakpoints:
                bp.enabled = True

            info("Setup is complete. continuing...")
            gdb.execute("continue")

        finally:
            info("kuaf-watch is complete, cleaning up...")
            GefUtil.delete_breakpoints(self, report_pending=True)
        return



class KpageWatchAllocBreakpoint(gdb.Breakpoint):
    """Create a breakpoint at the page allocator entry for kpage-watch."""

    def __init__(self, loc, sym, index_of_order_arg, watcher):
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=False)
        self.sym = sym
        self.index_of_order_arg = index_of_order_arg
        self.watcher = watcher
        self.enabled = False
        return

    def stop(self):
        Cache.reset_gef_caches()
        task_addr, task_name = KmallocTracerCommand.get_task()
        # the bulk allocator falls back to this one; its return records the page instead
        names = ["KpageWatchAllocRetBreakpoint", "KpageWatchAllocBulkRetBreakpoint"]
        if GefUtil.is_nested_call(self.watcher, names, task_addr):
            return False
        order = KmallocTracerCommand.get_ith_parameter(self.index_of_order_arg)
        caller_pc = KmallocTracerCommand.get_return_address()
        KpageWatchAllocRetBreakpoint(caller_pc, self.sym, order, caller_pc, task_addr, self.watcher)
        return False



class KpageWatchAllocRetBreakpoint(gdb.Breakpoint):
    """Create a breakpoint at the page allocator return for kpage-watch."""

    def __init__(self, loc, sym, order, caller_pc, task_addr, watcher):
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=True)
        self.sym = sym
        self.order = order
        self.caller_pc = caller_pc
        self.task_addr = task_addr
        self.watcher = watcher
        self.call_context = Kernel.get_call_context(task_addr)
        self.interrupt_context = Kernel.get_interrupt_context()
        KmallocTracerCommand.clear_disabled_breakpoints("KpageWatchAllocRetBreakpoint", owner=self.watcher)
        return

    def stop(self):
        Cache.reset_gef_caches()
        task_addr, task_name = KmallocTracerCommand.get_task()
        if self.call_context != Kernel.get_call_context(task_addr, at_return=True):
            return False
        self.enabled = False
        page = AddressUtil.parse_address(runtime.current_arch.return_register)
        return self.watcher.record("alloc", self.sym, page, order=self.order, caller_pc=self.caller_pc)



class KpageWatchAllocBulkBreakpoint(gdb.Breakpoint):
    """Create a breakpoint at the bulk page allocator entry for kpage-watch."""

    def __init__(self, loc, sym, has_page_list, watcher):
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=False)
        self.sym = sym
        self.has_page_list = has_page_list
        self.watcher = watcher
        self.enabled = False
        return

    def stop(self):
        Cache.reset_gef_caches()
        task_addr, task_name = KmallocTracerCommand.get_task()
        # (gfp, preferred_nid, nodemask, int nr_pages, struct list_head *page_list (~v6.13), struct page **page_array)
        nr_pages = u2i(KmallocTracerCommand.get_ith_parameter(3), 32)
        if self.has_page_list:
            page_list = KmallocTracerCommand.get_ith_parameter(4)
        else:
            page_list = 0
        page_array = KmallocTracerCommand.get_ith_parameter(5 if self.has_page_list else 4)
        pages_at_entry = self.watcher.watched_pages_in_bulk(page_list, page_array, nr_pages)
        caller_pc = KmallocTracerCommand.get_return_address()
        KpageWatchAllocBulkRetBreakpoint(caller_pc, self.sym, page_list, page_array, nr_pages, pages_at_entry, caller_pc,
                                         task_addr, self.watcher)
        return False



class KpageWatchAllocBulkRetBreakpoint(gdb.Breakpoint):
    """Create a breakpoint at the bulk page allocator return for kpage-watch."""

    def __init__(self, loc, sym, page_list, page_array, nr_pages, pages_at_entry, caller_pc, task_addr, watcher):
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=True)
        self.sym = sym
        self.page_list = page_list
        self.page_array = page_array
        self.nr_pages = nr_pages
        self.pages_at_entry = pages_at_entry
        self.caller_pc = caller_pc
        self.task_addr = task_addr
        self.watcher = watcher
        self.call_context = Kernel.get_call_context(task_addr)
        self.interrupt_context = Kernel.get_interrupt_context()
        KmallocTracerCommand.clear_disabled_breakpoints("KpageWatchAllocBulkRetBreakpoint", owner=self.watcher)
        return

    def stop(self):
        Cache.reset_gef_caches()
        task_addr, task_name = KmallocTracerCommand.get_task()
        if self.call_context != Kernel.get_call_context(task_addr, at_return=True):
            return False
        self.enabled = False
        stop = False
        # the pages that were already there at the entry are not allocated by this call
        for page in self.watcher.watched_pages_in_bulk(self.page_list, self.page_array, self.nr_pages):
            if page not in self.pages_at_entry:
                stop |= self.watcher.record("alloc", self.sym, page, order=0, caller_pc=self.caller_pc)
        return stop



class KpageWatchFreeBreakpoint(gdb.Breakpoint):
    """Create a breakpoint at the buddy free entry for kpage-watch."""

    def __init__(self, loc, sym, index_of_page_arg, index_of_order_arg, watcher):
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=False)
        self.sym = sym
        self.index_of_page_arg = index_of_page_arg
        self.index_of_order_arg = index_of_order_arg
        self.watcher = watcher
        self.enabled = False
        return

    def stop(self):
        Cache.reset_gef_caches()
        page = KmallocTracerCommand.get_ith_parameter(self.index_of_page_arg)
        order = 0
        if self.index_of_order_arg is not None:
            order = KmallocTracerCommand.get_ith_parameter(self.index_of_order_arg)
        caller_pc = KmallocTracerCommand.get_return_address()
        return self.watcher.record("free", self.sym, page, order=order, caller_pc=caller_pc)



class KpageWatchBatchFreeBreakpoint(gdb.Breakpoint):
    """Create a breakpoint at the batched free path (folio_batch or page list) for kpage-watch.
    These paths return order-0 pages straight to the pcp lists without going through
    free_frozen_pages/__free_pages, so a page freed here would otherwise be missed."""

    def __init__(self, loc, sym, mode, watcher):
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=False)
        self.sym = sym
        self.mode = mode
        self.watcher = watcher
        self.enabled = False
        return

    def stop(self):
        Cache.reset_gef_caches()
        arg0 = KmallocTracerCommand.get_ith_parameter(0)
        caller_pc = KmallocTracerCommand.get_return_address()
        stop = False
        try:
            if self.mode == "folio_batch":
                # struct folio_batch { u8 nr; u8 i; bool drained; struct folio *folios[PAGEVEC_SIZE]; }
                nr = read_int8_from_memory(arg0)
                for i in range(min(nr, 31)):
                    folio = read_int_from_memory(arg0 + runtime.current_arch.ptrsize + runtime.current_arch.ptrsize * i)
                    # a large folio (e.g. THP) is freed here as well
                    order = self.watcher.folio_order(folio)
                    stop |= self.watcher.record("free", self.sym, folio, order=order, caller_pc=caller_pc)
            else:
                # a list_head of pages linked by page->lru; a watched page matches when a node
                # falls inside its struct page (no need to know offsetof(page, lru)).
                for page in self.watcher.watched_pages_in_list(arg0):
                    stop |= self.watcher.record("free", self.sym, page, order=0, caller_pc=caller_pc)
        except gdb.error:
            pass
        return stop



class KpageWatchSlabBreakpoint(gdb.Breakpoint):
    """Create a breakpoint at allocate_slab entry for kpage-watch."""

    def __init__(self, loc, sym, page_kind, watcher):
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=False)
        self.sym = sym
        self.page_kind = page_kind
        self.watcher = watcher
        self.enabled = False
        return

    def stop(self):
        Cache.reset_gef_caches()
        task_addr, task_name = KmallocTracerCommand.get_task()
        if GefUtil.is_nested_call(self.watcher, ["KpageWatchSlabRetBreakpoint"], task_addr):
            return False
        kmem_cache = KmallocTracerCommand.get_ith_parameter(0)
        caller_pc = KmallocTracerCommand.get_return_address()
        KpageWatchSlabRetBreakpoint(caller_pc, self.sym, self.page_kind, kmem_cache, caller_pc, task_addr, self.watcher)
        return False



class KpageWatchSlabRetBreakpoint(gdb.Breakpoint):
    """Create a breakpoint at allocate_slab return for kpage-watch."""

    def __init__(self, loc, sym, page_kind, kmem_cache, caller_pc, task_addr, watcher):
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=True)
        self.sym = sym
        self.page_kind = page_kind
        self.kmem_cache = kmem_cache
        self.caller_pc = caller_pc
        self.task_addr = task_addr
        self.watcher = watcher
        self.call_context = Kernel.get_call_context(task_addr)
        self.interrupt_context = Kernel.get_interrupt_context()
        KmallocTracerCommand.clear_disabled_breakpoints("KpageWatchSlabRetBreakpoint", owner=self.watcher)
        return

    def stop(self):
        Cache.reset_gef_caches()
        task_addr, task_name = KmallocTracerCommand.get_task()
        if self.call_context != Kernel.get_call_context(task_addr, at_return=True):
            return False
        self.enabled = False
        page = self.watcher.slab_page(AddressUtil.parse_address(runtime.current_arch.return_register), self.page_kind)
        return self.watcher.record("slab_assign", self.sym, page, caller_pc=self.caller_pc, kmem_cache=self.kmem_cache)



class KpageWatchSlabFreeBreakpoint(gdb.Breakpoint):
    """Create a breakpoint at __free_slab entry for kpage-watch."""

    def __init__(self, loc, sym, page_kind, watcher):
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=False)
        self.sym = sym
        self.page_kind = page_kind
        self.watcher = watcher
        self.enabled = False
        return

    def stop(self):
        Cache.reset_gef_caches()
        kmem_cache = KmallocTracerCommand.get_ith_parameter(0)
        page = self.watcher.slab_page(KmallocTracerCommand.get_ith_parameter(1), self.page_kind)
        caller_pc = KmallocTracerCommand.get_return_address()
        return self.watcher.record("slab_free", self.sym, page, caller_pc=caller_pc, kmem_cache=kmem_cache)



@register_command
class KpageWatchCommand(GenericCommand):
    """Track the alloc/free/slab lifecycle of a physical page (PFN) for cross-cache analysis."""

    _cmdline_ = "kpage-watch"
    _category_ = "06-i. Qemu-system/KGDB Cooperation - Linux Dynamic Inspection"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", metavar="ADDRESS", nargs="*", type=AddressUtil.parse_address,
                        help="the virtual address(es) whose backing page is watched.")
    parser.add_argument("-p", "--page", action="append", default=[], type=AddressUtil.parse_address,
                        help="watch by `struct page` address instead of a virtual address (can be repeated).")
    parser.add_argument("--pfn", action="append", default=[], type=AddressUtil.parse_address,
                        help="watch by page frame number (PFN) (can be repeated).")
    parser.add_argument("-s", "--stop-on-reuse", action="store_true",
                        help="stop at the first reuse (a re-allocation after a free).")
    parser.add_argument("-t", "--backtrace", action="store_true", help="display a backtrace for each event.")
    _syntax_ = parser.format_help()

    _example_ = [
        "{0:s} 0xffff888012345600                           # watch the page backing this virtual address",
        "{0:s} 0xffff888012345600 0xffff888012346000        # watch several pages at once",
        "{0:s} -p 0xffffea000048d140 -p 0xffffea000048d180  # watch by struct page address",
        "{0:s} --pfn 0x12345 --pfn 0x12346                  # watch by PFN",
        "{0:s} 0xffff888012345600 -s                        # stop at the first reuse",
    ]
    _example_ = "\n".join(_example_).format(_cmdline_)

    _note_ = [
        "Disable `-enable-kvm` option for qemu-system (#PF may occur).",
        "Append `tsc=unstable` option for kernel cmdline.",
        "ADDRESS, --page and --pfn can be mixed; each resolves to one watched PFN.",
        "This records events touching the watched PFNs, so the page-allocator/SLUB/page-table boundary is visible.",
        "Only events reached while continuing are recorded; the history before the command started is not.",
        "On SLAB the slab-assign hook may be missing (its helpers are inlined); page alloc/free and slab-release are still shown.",
        "This command requires CONFIG_RANDSTRUCT=n.",
    ]
    _note_ = "\n".join(_note_)

    def resolve_offsets(self):
        self.name_offset = None
        allocator = Kernel.get_slab_type()
        command = {"SLUB": "slub-dump", "SLUB_TINY": "slub-tiny-dump", "SLAB": "slab-dump"}.get(allocator)
        if command is None:
            return
        ret = Color.remove_color(gdb.execute("{:s} --meta --no-pager".format(command), to_string=True))
        r = re.search(r"offsetof\(kmem_cache, name\): (0x\S+)", ret)
        if r:
            self.name_offset = int(r.group(1), 16)
        return

    def get_task_info(self):
        thread = gdb.selected_thread()
        cpu = KernelPerCpu.get_cpu_index(thread)
        task_addr, comm = KmallocTracerCommand.get_task()
        return task_addr, comm, cpu

    def pfn_of(self, page):
        if not is_valid_addr(page):
            return None
        phys = Kernel.page2phys(page)
        if phys is None:
            return None
        return phys >> self.page_shift

    def cache_name(self, kmem_cache):
        if self.name_offset is None or not kmem_cache:
            return None
        try:
            name_ptr = read_int_from_memory(kmem_cache + self.name_offset)
            return read_cstring_from_memory(name_ptr)
        except gdb.error:
            return None

    def slab_page(self, value, page_kind):
        # SLAB before v3.13 passes page_address(page), and its slab_destroy() takes the slab descriptor
        if page_kind == "virt":
            if value:
                return Kernel.virt2page(value)
            return None
        if page_kind == "slab_desc":
            # struct slab { struct list_head list; unsigned long colouroff; void *s_mem; ... }
            colouroff = read_int_from_memory(value + runtime.current_arch.ptrsize * 2)
            s_mem = read_int_from_memory(value + runtime.current_arch.ptrsize * 3)
            return Kernel.virt2page(s_mem - colouroff)
        return value

    def slab_matched_pfns(self, page):
        # sibling command module: lazy import per layering rule 1
        from gef.commands.kernel.page import PageInfoCommand
        base_pfn = self.pfn_of(page)
        if base_pfn is None:
            return []
        # a slab may be a compound page: compare the head PFN of both sides.
        head = PageInfoCommand.get_head_page(page)
        if head is None:
            head_pfn = base_pfn
        else:
            head_pfn = self.pfn_of(head)
        matched = []
        for pfn, (target_page, _virt) in self.watched.items():
            # a multi-page slab of SLAB before v3.13 is not compound: use the block seen when it was allocated
            if pfn == base_pfn or self.blocks.get(pfn) == page:
                matched.append(pfn)
                continue
            target_head = PageInfoCommand.get_head_page(target_page)
            if target_head is not None and self.pfn_of(target_head) == head_pfn:
                matched.append(pfn)
        return matched

    def watched_pages_in_list(self, list_head):
        # walk a list_head of page->lru nodes; a watched page matches when a node lands
        # inside its struct page, so offsetof(page, lru) never has to be known.
        if not is_valid_addr(list_head):
            return []
        found = []
        node = read_int_from_memory(list_head)
        for _ in range(4096):
            if node == list_head or not is_valid_addr(node):
                break
            for target_page, _virt in self.watched.values():
                if target_page <= node < target_page + self.sizeof_struct_page:
                    found.append(target_page)
            node = read_int_from_memory(node)
        return found

    def watched_pages_in_bulk(self, page_list, page_array, nr_pages):
        # the bulk allocator links order-0 pages to page_list, or fills the empty slots of page_array
        if page_list:
            return self.watched_pages_in_list(page_list)
        if not is_valid_addr(page_array) or nr_pages <= 0:
            return []
        targets = [target_page for target_page, _virt in self.watched.values()]
        pages = []
        for index in range(0, nr_pages, 4096):
            count = min(nr_pages - index, 4096)
            data = read_memory(page_array + index * runtime.current_arch.ptrsize, count * runtime.current_arch.ptrsize)
            pages.extend(page for page in slice_unpack(data, runtime.current_arch.ptrsize) if page in targets)
        return pages

    def folio_order(self, folio):
        # sibling command module: lazy import per layering rule 1
        from gef.commands.kernel.page import PageInfoCommand
        # folio_order(): a large folio keeps its order in the low byte of _flags_1 (the flags of page[1])
        if not PageInfoCommand.has_flag(read_int_from_memory(folio), "PG_head"):
            return 0
        return read_int_from_memory(folio + self.sizeof_struct_page) & 0xff

    def direct_map_virt(self, page, phys):
        # the same resolution as buddy-dump: physmap + phys, or page2virt when it falls outside the direct map
        consts = KernelAddressHeuristicFinder.consts()
        page_offset = KernelAddressHeuristicFinder.get_PAGE_OFFSET()
        if is_arm64():
            physmap = consts.physmap_base
        elif is_arm32():
            phys_offset = consts.PHYS_OFFSET
            if page_offset is None or phys_offset is None:
                physmap = None
            else:
                physmap = page_offset - phys_offset
        else:
            physmap = page_offset
        if physmap is not None:
            # check the range before normalizing, or a 32-bit PA of 4 GiB or more wraps into the direct map
            virt = physmap + phys
            page_offset_end = KernelAddressHeuristicFinder.get_PAGE_OFFSET_END()
            if page_offset is None or page_offset_end is None:
                return AddressUtil.normalize_address(virt)
            if page_offset <= virt < page_offset_end:
                return virt
        return Kernel.page2virt(page)

    def emit_event(self, tag, pfn, api, page, order, cache, caller_pc):
        task_addr, comm, cpu = self.get_task_info()
        caller = Symbol.format(caller_pc, bracket="", missing="?" if caller_pc is None else "{:#x}".format(caller_pc))
        if tag == "FREE":
            theme = "theme.heap_chunk_address_freed"
        else:
            theme = "theme.heap_chunk_address_used"
        target_page, virt = self.watched[pfn]
        if virt is None:
            virt_s = "-"
        else:
            virt_s = Color.colorify_hex(virt, Config.get("theme.heap_page_address"))
        page_s = Color.colorify_hex(target_page, Config.get(theme))
        detail = "pfn={:#x} page={:s} virt={:s}".format(pfn, page_s, virt_s)
        if page != target_page:
            # the event is about the block whose head is `page` (e.g. a higher order allocation)
            detail += " head={:#x}".format(page)
        if order is not None:
            detail += " order={:d}".format(order)
        if cache:
            detail += "  cache={:s}".format(Color.colorify(cache, Config.get("theme.heap_chunk_label")))
        gef_print("[{:6s}] {:s}".format(tag, detail))
        gef_print("         via {:s}  caller={:s}  comm={:s} cpu={:s}".format(
            api, caller, comm, "?" if cpu is None else str(cpu),
        ))
        if self.backtrace:
            KmallocTracerCommand.print_backtrace(True)
        return

    def record(self, kind, api, page, order=None, caller_pc=None, kmem_cache=None):
        if kind in ("alloc", "free"):
            base_pfn = self.pfn_of(page)
            if base_pfn is None:
                return False
            # order comes from a register; ignore an out-of-range read so span stays sane.
            if order is None or order < 0 or order > 20:
                order = 0
            span = 1 << order
            matched = [pfn for pfn in self.watched if base_pfn <= pfn < base_pfn + span]
            # another block at the same page ends the one remembered for a watched page
            self.blocks = {pfn: block for pfn, block in self.blocks.items() if block != page}
        else:
            order = None
            matched = self.slab_matched_pfns(page)
        if not matched:
            return False

        cache = self.cache_name(kmem_cache)
        tag = {"alloc": "ALLOC", "free": "FREE", "slab_assign": "SLAB", "slab_free": "UNSLAB"}[kind]
        reuse = False
        for pfn in matched:
            if kind in ("alloc", "slab_assign") and pfn in self.freed:
                reuse = True
            self.emit_event(tag, pfn, api, page, order, cache, caller_pc)
            if kind in ("free", "slab_free"):
                self.freed.add(pfn)
            else:
                self.freed.discard(pfn)
            if kind == "alloc":
                self.blocks[pfn] = page
            elif kind == "free":
                self.blocks.pop(pfn, None)
        return self.stop_on_reuse and reuse

    def build_alloc_syms(self, kversion):
        if kversion < "5.13":
            return [["__alloc_pages_nodemask", 1]]
        elif kversion < "6.10":
            return [["__alloc_pages", 1]]
        elif kversion < "6.14":
            return [["__alloc_pages_noprof", 1]]
        else:
            # v6.15+: the nolock allocator (e.g. for BPF) takes pages from the freelists by itself.
            # alloc_pages_nolock_noprof() of v6.18+ calls alloc_frozen_pages_nolock_noprof().
            syms = [["__alloc_frozen_pages_noprof", 1]]
            sym, func_addr = self.first_resolvable(["alloc_frozen_pages_nolock_noprof", "alloc_pages_nolock_noprof",
                                                    "try_alloc_pages_noprof"])
            if sym:
                # (gfp_flags, nid, order) or (nid, order)
                syms.append([sym, 2 if sym == "alloc_frozen_pages_nolock_noprof" else 1])
            return syms

    def build_bulk_alloc_syms(self, kversion):
        # order-0 pages allocated in bulk (e.g. vmalloc, page_pool) are taken from the pcp lists by itself.
        # [sym, whether page_list comes before page_array]
        if kversion >= "6.14":
            return ["alloc_pages_bulk_noprof", False]
        elif kversion >= "6.10":
            return ["alloc_pages_bulk_noprof", True]
        elif kversion >= "5.13":
            return ["__alloc_pages_bulk", True]
        else:
            return [None, None]

    def build_free_syms(self, kversion):
        # Hook the functions reached only after the refcount dropped to zero (not __free_pages,
        # which also runs for a put that does not free). [sym, index of page, index of order or None]
        if kversion >= "6.14":
            # v6.15+: __free_pages -> ___free_pages -> __free_frozen_pages, skipping free_frozen_pages.
            sym, func_addr = self.first_resolvable(["__free_frozen_pages", "free_frozen_pages"])
            if sym:
                return [[sym, 0, 1]]
            return []
        elif kversion >= "6.10":
            return [["free_unref_page", 0, 1]]
        elif kversion >= "5.14":
            return [["free_unref_page", 0, 1], ["__free_pages_ok", 0, 1]]
        elif kversion >= "4.15":
            return [["free_unref_page", 0, None], ["__free_pages_ok", 0, 1]]
        else:
            return [["free_hot_cold_page", 0, None], ["__free_pages_ok", 0, 1]]

    def build_batch_free_syms(self, kversion):
        # order-0 pages freed in bulk skip the functions above and go straight to the pcp lists.
        # Before v4.15 free_hot_cold_page_list calls free_hot_cold_page per page, so it needs no hook.
        if kversion >= "6.9":
            return ["free_unref_folios", "folio_batch"]
        elif kversion >= "4.15":
            return ["free_unref_page_list", "list"]
        else:
            return [None, None]

    def build_slab_syms(self, allocator, kversion):
        # The function that hands a fresh page to a cache, and the one that gives it back,
        # as ordered candidates (the caller hooks the first that resolves). SLAB uses different
        # symbols than SLUB, and its inner helpers are often inlined, so an outer one is tried too.
        # {sym: how the page is passed (see slab_page)}
        if allocator == "SLAB":
            if kversion < "3.13":
                return {"kmem_getpages": "virt"}, {"kmem_freepages": "virt", "slab_destroy": "slab_desc"}
            return {"kmem_getpages": "page", "cache_grow_begin": "page"}, {"kmem_freepages": "page", "slab_destroy": "page"}
        return {"allocate_slab": "page"}, {"__free_slab": "page"}

    @staticmethod
    def first_resolvable(syms):
        for sym in syms:
            func_addr = Ksym.get_addr(sym)
            if func_addr:
                return sym, func_addr
        return None, None

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system",))
    @only_if_specific_arch(arch=("x86_32", "x86_64", "ARM32", "ARM64"))
    @only_if_in_kernel
    @only_if_kvm_disabled
    def do_invoke(self, args):
        if not args.pfn and not args.page and not args.address:
            err("Specify an ADDRESS, --page PAGE or --pfn PFN")
            return

        kversion = Kernel.version()
        if kversion is None:
            err("Could not find Linux kernel")
            return
        if kversion < "3.0":
            err("Unsupported before v3.0")
            return

        allocator = Kernel.get_slab_type()
        if allocator == "Unknown":
            err("Unsupported: Unknown allocator")
            return

        info("Wait for memory scan")

        consts = KernelAddressHeuristicFinder.consts()
        if consts is None or consts.PAGE_SHIFT is None:
            err("Failed to resolve kernel constants")
            return
        self.page_shift = consts.PAGE_SHIFT

        # resolve the watched PFNs and their struct pages
        pfns = list(args.pfn)
        for page in args.page:
            phys = Kernel.page2phys(page)
            if phys is None:
                err("{:#x} is not a valid struct page".format(page))
                continue
            pfns.append(phys >> self.page_shift)
        for address in args.address:
            page = Kernel.virt2page(address)
            if page is not None:
                phys = Kernel.page2phys(page)
            else:
                phys = None
            if phys is None:
                err("Could not resolve the page of {:#x}".format(address))
                continue
            pfns.append(phys >> self.page_shift)

        self.watched = {}
        for pfn in pfns:
            if pfn in self.watched:
                continue
            target_page = Kernel.phys2page(pfn << self.page_shift)
            if target_page is None:
                err("Could not resolve the struct page of pfn {:#x}".format(pfn))
                continue
            virt = self.direct_map_virt(target_page, pfn << self.page_shift)
            self.watched[pfn] = (target_page, virt)
            gef_print("[WATCH ] pfn={:#x} page={:#x} virt={:s} phys={:#x}".format(
                pfn,
                target_page,
                "-" if virt is None else Color.colorify_hex(virt, Config.get("theme.heap_page_address")),
                pfn << self.page_shift,
            ))
        if not self.watched:
            err("No page to watch")
            return

        self.resolve_offsets()
        self.sizeof_struct_page = consts.sizeof_struct_page or (runtime.current_arch.ptrsize * 8)
        self.stop_on_reuse = args.stop_on_reuse
        self.backtrace = args.backtrace
        self.freed = set()
        self.blocks = {}

        if self.name_offset is None:
            warn("Slab cache names are unavailable (offset not resolved); slab events show no cache")

        # set breakpoints
        breakpoints = []
        try:
            for sym, index_of_order_arg in self.build_alloc_syms(kversion):
                func_addr = Ksym.get_addr(sym)
                if func_addr:
                    gef_print(sym + ": ", end="")
                    breakpoints.append(KpageWatchAllocBreakpoint(func_addr, sym, index_of_order_arg, self))
            bulk_sym, has_page_list = self.build_bulk_alloc_syms(kversion)
            if bulk_sym:
                func_addr = Ksym.get_addr(bulk_sym)
            else:
                func_addr = None
            if func_addr:
                gef_print(bulk_sym + ": ", end="")
                breakpoints.append(KpageWatchAllocBulkBreakpoint(func_addr, bulk_sym, has_page_list, self))
            for sym, index_of_page_arg, index_of_order_arg in self.build_free_syms(kversion):
                func_addr = Ksym.get_addr(sym)
                if func_addr:
                    gef_print(sym + ": ", end="")
                    breakpoints.append(KpageWatchFreeBreakpoint(func_addr, sym, index_of_page_arg, index_of_order_arg, self))
            slab_assign_syms, slab_free_syms = self.build_slab_syms(allocator, kversion)
            sym, func_addr = self.first_resolvable(slab_assign_syms)
            if func_addr:
                gef_print(sym + ": ", end="")
                breakpoints.append(KpageWatchSlabBreakpoint(func_addr, sym, slab_assign_syms[sym], self))
            sym, func_addr = self.first_resolvable(slab_free_syms)
            if func_addr:
                gef_print(sym + ": ", end="")
                breakpoints.append(KpageWatchSlabFreeBreakpoint(func_addr, sym, slab_free_syms[sym], self))
            batch_sym, batch_mode = self.build_batch_free_syms(kversion)
            if batch_sym:
                func_addr = Ksym.get_addr(batch_sym)
            else:
                func_addr = None
            if func_addr:
                gef_print(batch_sym + ": ", end="")
                breakpoints.append(KpageWatchBatchFreeBreakpoint(func_addr, batch_sym, batch_mode, self))
            if not breakpoints:
                warn("No page hooks resolved; nothing will be observed")
                return
            for bp in breakpoints:
                bp.enabled = True

            info("Setup is complete. continuing...")
            gdb.execute("continue")
            info("kpage-watch is complete, cleaning up...")
        finally:
            GefUtil.delete_breakpoints(self, report_pending=True)
        return
