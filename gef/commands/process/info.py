"""GEF process-info commands (category 02-d) extracted from the monolithic gef.py.

Trivial process information commands (auxv, argv, envp, vdso, vvar, pid, tid, filename, errno, stack-frame).

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""
import argparse
import contextlib
import re
import struct

import gdb

from gef.commands.base import (
    BufferingOutput,
    ContextManager,
    GenericCommand,
    exclude_specific_arch,
    exclude_specific_gdb_mode,
    only_if_gdb_running,
    only_if_specific_arch,
    parse_args,
    register_command,
    require_arch_set,
)
from gef.core import runtime
from gef.core.address import AddressUtil
from gef.core.auxv import Auxv
from gef.core.color import Color, err, gef_print, info, titlify, warn
from gef.core.config import Config
from gef.core.elf import Elf
from gef.core.instruction import Disasm, get_insn
from gef.core.memory import hexdump, is_valid_addr, read_cstring_from_memory, read_int_from_memory, read_memory, u32
from gef.core.process import (
    is_m68k,
    is_x86,
    Path,
    Pid,
    ProcessMap,
    get_pagesize,
    is_arm32,
    is_64bit,
    is_alive,
    is_alpha,
    is_core_file,
    is_hppa32,
    is_mips32,
    is_mips64,
    is_mipsn32,
    is_mips,
    is_ppc,
    is_qemu_system,
    is_qemu_user,
    is_remote_debug,
    is_sparc32,
    is_sparc64,
    is_sparc,
    is_x86_16,
    is_x86_32,
    is_x86_64,
)
from gef.core.strings import String
from gef.core.symbols import Symbol
from gef.core.utils import GefUtil, align, u2i

@register_command
class AuxvCommand(GenericCommand):
    """Display ELF auxiliary vectors."""

    _cmdline_ = "auxv"
    _category_ = "02-d. Process Information - Trivial Information"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-f", "--force-heuristic", action="store_true", help="use heuristic detection.")
    _syntax_ = parser.format_help()

    AT_CONSTANTS = {
        0  : "AT_NULL",              # End of vector
        1  : "AT_IGNORE",            # Entry should be ignored
        2  : "AT_EXECFD",            # File descriptor of program
        3  : "AT_PHDR",              # Program headers for program
        4  : "AT_PHENT",             # Size of program header entry
        5  : "AT_PHNUM",             # Number of program headers
        6  : "AT_PAGESZ",            # System page size
        7  : "AT_BASE",              # Base address of interpreter
        8  : "AT_FLAGS",             # Flags
        9  : "AT_ENTRY",             # Entry point of program
        10 : "AT_NOTELF",            # Program is not ELF
        11 : "AT_UID",               # Real uid
        12 : "AT_EUID",              # Effective uid
        13 : "AT_GID",               # Real gid
        14 : "AT_EGID",              # Effective gid
        15 : "AT_PLATFORM",          # String identifying platform
        16 : "AT_HWCAP",             # Machine dependent hints about processor capabilities
        17 : "AT_CLKTCK",            # Frequency of times()
        18 : "AT_FPUCW",             #
        19 : "AT_DCACHEBSIZE",       #
        20 : "AT_ICACHEBSIZE",       #
        21 : "AT_UCACHEBSIZE",       #
        22 : "AT_IGNOREPPC",         # A special ignored type value for PPC, for glibc compatibility
        23 : "AT_SECURE",            #
        24 : "AT_BASE_PLATFORM",     # String identifying real platforms
        25 : "AT_RANDOM",            # Address of 16 random bytes
        26 : "AT_HWCAP2",            # extension of AT_HWCAP
        27 : "AT_RSEQ_FEATURE_SIZE", # rseq supported feature size
        28 : "AT_RSEQ_ALIGN",        # rseq allocation alignment
        29 : "AT_HWCAP3",            # extension of AT_HWCAP
        30 : "AT_HWCAP4",            # extension of AT_HWCAP
        31 : "AT_EXECFN",            # Filename of executable
        32 : "AT_SYSINFO",           #
        33 : "AT_SYSINFO_EHDR",      #
        34 : "AT_L1I_CACHESHAPE",    #
        35 : "AT_L1D_CACHESHAPE",    #
        36 : "AT_L2_CACHESHAPE",     #
        37 : "AT_L3_CACHESHAPE",     #
        40 : "AT_L1I_CACHESIZE",     #
        41 : "AT_L1I_CACHEGEOMETRY", #
        42 : "AT_L1D_CACHESIZE",     #
        43 : "AT_L1D_CACHEGEOMETRY", #
        44 : "AT_L2_CACHESIZE",      #
        45 : "AT_L2_CACHEGEOMETRY",  #
        46 : "AT_L3_CACHESIZE",      #
        47 : "AT_L3_CACHEGEOMETRY",  #
        51 : "AT_MINSIGSTKSZ",       # stack needed for signal delivery
    }

    ADDRESS_TYPES = [
        "AT_PHDR", "AT_BASE", "AT_ENTRY", "AT_RANDOM", "AT_EXECFN", "AT_PLATFORM", "AT_BASE_PLATFORM",
        "AT_SYSINFO", "AT_SYSINFO_EHDR",
    ]

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # do not use the cache, since -f reads the memory that the program can modify
        entries = Auxv.get_auxiliary_entries(args.force_heuristic)
        if not entries:
            if Config.get_gef_setting("context.disable_auxv"):
                err("auxv is disabled by `gef config context.disable_auxv True`")
            else:
                err("Could not find the auxiliary vector")
            return

        gef_print(titlify("ELF auxiliary vector"))
        fmt = "{:6s} {:22s} {:s}"
        legend = ["Const", "Name", "Value"]
        gef_print(GefUtil.make_legend(fmt.format(*legend)))

        for key, v in entries:
            num = "{:#04x}".format(key)
            k = self.AT_CONSTANTS.get(key, "???")
            additional_message = ""
            if k == "AT_NULL":
                additional_message = " (End of vector)"
            elif k in ["AT_EXECFN", "AT_PLATFORM", "AT_BASE_PLATFORM"]:
                s = read_cstring_from_memory(v, allow_non_ascii=True)
                if s is None:
                    s = "Cannot access memory"
                s = Color.yellowify(repr(s))
                additional_message = " -> {:s}".format(s)
            elif k in ["AT_RANDOM"]:
                try:
                    if is_64bit():
                        s1 = read_int_from_memory(v + runtime.current_arch.ptrsize * 0)
                        s2 = read_int_from_memory(v + runtime.current_arch.ptrsize * 1)
                        additional_message = " -> {:#018x}, {:#018x}".format(s1, s2)
                    else:
                        s1 = read_int_from_memory(v + runtime.current_arch.ptrsize * 0)
                        s2 = read_int_from_memory(v + runtime.current_arch.ptrsize * 1)
                        s3 = read_int_from_memory(v + runtime.current_arch.ptrsize * 2)
                        s4 = read_int_from_memory(v + runtime.current_arch.ptrsize * 3)
                        additional_message = " -> {:#010x}, {:#010x}, {:#010x}, {:#010x}".format(
                            s1, s2, s3, s4,
                        )
                except gdb.MemoryError:
                    s = Color.yellowify(repr("Cannot access memory"))
                    additional_message = " -> {:s}".format(s)

            # a small number can be a valid address too (e.g., the gateway page of qemu-hppa at 0x0-0x1000)
            if k in self.ADDRESS_TYPES and is_valid_addr(v):
                v = str(ProcessMap.lookup(v))
            else:
                v = hex(v)
            gef_print("{:6s} {:22s} {:s}{:s}".format(num, k + ":", v, additional_message))
        return


@register_command
class ArgvCommand(GenericCommand, BufferingOutput):
    """Display the program's argv array."""

    _cmdline_ = "argv"
    _category_ = "02-d. Process Information - Trivial Information"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-v", "--verbose", action="store_true", help="print all elements. (default: outputs up to 100)")
    parser.add_argument("-i", "--increase-limit", action="store_true",
                        help="truncate at the page size instead of 128 characters.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("array", metavar="ARRAY", nargs="?", type=AddressUtil.parse_address, help="address of the argv array.")
    _syntax_ = parser.format_help()

    def get_address_from_symbol(self, symbol):
        try:
            # a frame of another language (e.g., Rust) does not accept the C expression
            with ContextManager.gdb_parameter("language", "c"):
                return AddressUtil.parse_address(symbol)
        except Exception:
            return None

    def quote_string(self, data, max_size):
        # repr_os_path shows a raw byte 0xff as \xff, which differs from the literal "\xff" shown as \\xff
        s = data.decode("utf-8", "surrogateescape")
        if len(s) > max_size:
            return String.repr_os_path(s[:max_size]) + "[...]"
        return String.repr_os_path(s)

    def print_from_mem(self, array):
        fmt = "{:3s} {:{:d}s}  {:{:d}s} -> {:s}"
        legend = [
            "#",
            "ArrAddr", AddressUtil.get_format_address_width(),
            "StrAddr", AddressUtil.get_format_address_width(),
            "String",
        ]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        if self.args.increase_limit:
            max_size = get_pagesize()
        else:
            max_size = 128

        i = 0
        while True:
            pos = array + i * runtime.current_arch.ptrsize
            addr = read_int_from_memory(pos, safe=True)
            if addr is None:
                self.warn_add_out("Could not read pointer at {:#x}".format(pos))
                break
            if addr == 0:
                break
            if not self.args.verbose and i >= 100:
                self.out.append("...")
                break

            s = read_cstring_from_memory(addr, get_pagesize(), raw=True)
            if s is None:
                s = repr("Cannot access memory")
            else:
                s = self.quote_string(s, max_size)
            s = Color.yellowify(s)

            self.out.append("{:03d} {!s}: {!s} -> {:s}".format(
                i,
                ProcessMap.lookup(pos),
                ProcessMap.lookup(addr),
                s,
            ))
            i += 1
        return

    def print_from_proc(self, filename):
        fmt = "{:3s} {:s}"
        legend = ["#", "String"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        if self.args.increase_limit:
            max_size = get_pagesize()
        else:
            max_size = 128

        data = open(filename, "rb").read()
        lines = data
        if lines.endswith(b"\0"):
            lines = lines[:-1]
        if data:
            split_lines = lines.split(b"\0")
        else:
            split_lines = []
        for i, elem in enumerate(split_lines):
            if not self.args.verbose and i >= 100:
                self.out.append("...")
                break

            self.out.append("{:03d} {:s}".format(i, self.quote_string(elem, max_size)))
        return

    def dump_dl_argv(self):
        paddr = self.get_address_from_symbol("&_dl_argv")
        addr = self.get_address_from_symbol("*(void**)&_dl_argv")
        # a static glibc never sets it to argv, and keeps the initial value &__progname
        if addr is not None and addr == self.get_address_from_symbol("&__progname"):
            return False
        # a static-pie before the self-relocation keeps the unrelocated value, which is not readable
        if addr and not is_valid_addr(addr):
            return False
        if paddr and addr:
            self.out.append(titlify("ARGV from _dl_argv"))
            self.info_add_out("_dl_argv @ {}".format(ProcessMap.lookup(paddr)))
            self.print_from_mem(addr)
            return True
        elif addr == 0:
            self.err_add_out("_dl_argv is 0x0")
        else:
            self.err_add_out("Could not find _dl_argv")
        return False

    def dump_libc_argv(self):
        paddr = self.get_address_from_symbol("&__libc_argv")
        addr = self.get_address_from_symbol("*(void**)&__libc_argv")
        if paddr and addr:
            self.out.append(titlify("ARGV from __libc_argv"))
            self.info_add_out("__libc_argv @ {}".format(ProcessMap.lookup(paddr)))
            self.print_from_mem(addr)
            return True
        elif addr == 0:
            self.err_add_out("__libc_argv is 0x0")
        else:
            self.err_add_out("Could not find __libc_argv")
        return False

    def dump_proc_cmdline(self):
        if is_remote_debug() or is_core_file():
            return
        pid = Pid.get_pid()
        if pid is None:
            return
        self.out.append(titlify("ARGV from /proc/{:d}/cmdline".format(pid)))
        try:
            self.print_from_proc("/proc/{:d}/cmdline".format(pid))
        except OSError as e:
            self.warn_add_out("Could not read process arguments: {}".format(e))
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        self.out = []
        if args.array is not None:
            self.out.append(titlify("ARGV from {:#x}".format(args.array)))
            self.print_from_mem(args.array)
        else:
            found_dl = self.dump_dl_argv()
            found_libc = self.dump_libc_argv()
            if not found_dl and not found_libc:
                arrays = Auxv.get_initial_arrays()
                if arrays is not None:
                    self.out.clear()
                    self.out.append(titlify("ARGV from initial stack"))
                    self.print_from_mem(arrays[0])
            self.dump_proc_cmdline()
        self.print_output(check_terminal_size=True)
        return


@register_command
class EnvpCommand(ArgvCommand):
    """Display the current envp from __environ, the envp arrays managed by libc, and the initial envp."""

    _cmdline_ = "envp"
    _category_ = "02-d. Process Information - Trivial Information"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-v", "--verbose", action="store_true", help="print all elements. (default: outputs up to 100)")
    parser.add_argument("-i", "--increase-limit", action="store_true",
                        help="truncate at the page size instead of 128 characters.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("array", metavar="ARRAY", nargs="?", type=AddressUtil.parse_address, help="address of the envp array.")
    _syntax_ = parser.format_help()

    def print_from_proc(self, filename):
        fmt = "{:3s} {:s}"
        legend = ["#", "Name=Value"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        if self.args.increase_limit:
            max_size = get_pagesize()
        else:
            max_size = 128

        data = open(filename, "rb").read()
        lines = data
        if lines.endswith(b"\0"):
            lines = lines[:-1]
        if data:
            split_lines = lines.split(b"\0")
        else:
            split_lines = []
        for i, elem in enumerate(split_lines):
            if not self.args.verbose and i >= 100:
                self.out.append("...")
                break
            elem = self.quote_string(elem, max_size)
            elem = re.sub(r"^(.*?=)", Color.boldify("\\1"), elem)
            self.out.append("{:03d} {:s}".format(i, elem))
        return

    def get_libc_address_from_symbol(self, name):
        paddr = self.get_address_from_symbol("&{:s}".format(name))
        return Symbol.resolve_libc_address(name, paddr)

    def dump_environ(self):
        self.out.append(titlify("ENVP from __environ"))
        paddr = self.get_libc_address_from_symbol("__environ")
        addr = None
        if paddr:
            addr = read_int_from_memory(paddr, safe=True)
        if paddr and addr:
            self.info_add_out("__environ @ {}".format(ProcessMap.lookup(paddr)))
            self.print_from_mem(addr)
            return addr
        elif addr == 0:
            # e.g., after clearenv()
            self.err_add_out("__environ is 0x0")
            return 0
        else:
            self.err_add_out("Could not find __environ")
        return None

    def dump_last_environ(self):
        paddr = self.get_libc_address_from_symbol("last_environ")
        if paddr is not None:
            self.out.append(titlify("ENVP from last_environ (for putenv, etc.)"))
            addr = read_int_from_memory(paddr, safe=True)
            if addr:
                self.info_add_out("last_environ @ {}".format(ProcessMap.lookup(paddr)))
                self.print_from_mem(addr)
                return True
            elif addr == 0:
                self.err_add_out("last_environ is 0x0")
            else:
                self.err_add_out("Could not read last_environ")
            return False

        self.out.append(titlify("ENVP from __environ_array_list (for putenv, etc.)"))
        paddr = self.get_libc_address_from_symbol("__environ_array_list")
        if paddr is None:
            self.err_add_out("Could not find last_environ or __environ_array_list")
            return False

        node = read_int_from_memory(paddr, safe=True)
        if node:
            addr = read_int_from_memory(node, safe=True)
            if addr:
                self.info_add_out("__environ_array_list @ {}".format(ProcessMap.lookup(paddr)))
                self.print_from_mem(addr)
                return True
        if node == 0:
            self.err_add_out("__environ_array_list is 0x0")
        else:
            self.err_add_out("Could not read __environ_array_list")
        return False

    def dump_proc_environ(self):
        if is_remote_debug() or is_core_file():
            return
        pid = Pid.get_pid()
        if pid is None:
            return
        self.out.append(titlify("ENVP from /proc/{:d}/environ".format(pid)))
        try:
            self.print_from_proc("/proc/{:d}/environ".format(pid))
        except OSError as e:
            self.warn_add_out("Could not read process environment: {}".format(e))
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        self.out = []
        if args.array is not None:
            self.out.append(titlify("ENVP from {:#x}".format(args.array)))
            self.print_from_mem(args.array)
        else:
            environ = self.dump_environ()
            arrays = None
            if not environ:
                arrays = Auxv.get_initial_arrays()
                if arrays is not None:
                    # keep the message if __environ is 0x0 (e.g., after clearenv), and add the initial envp as a reference
                    if environ is None:
                        self.out.clear()
                    self.out.append(titlify("ENVP from initial stack"))
                    self.print_from_mem(arrays[1])
            last_start = len(self.out)
            found_last = self.dump_last_environ()
            if environ is None and arrays is not None and not found_last:
                del self.out[last_start:]
            self.dump_proc_environ()
        self.print_output(check_terminal_size=True)
        return


@register_command
class DumpArgsCommand(GenericCommand):
    """Dump arguments of current function."""

    _cmdline_ = "dumpargs"
    _category_ = "02-d. Process Information - Trivial Information"
    _aliases_ = ["args"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-c", "--count", type=lambda x: AddressUtil.parse_address(x, signed=True),
                        help="number of arguments to guess.")
    parser.add_argument("-o", "--out-of-function", action="store_true", help="assume here is out of the function.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Guesses use default integer argument locations; function ABI and argument types are not considered.",
    ])

    @staticmethod
    def get_entry_sp():
        """Return the stack pointer at the function entry, recovered from the caller frame (or None)."""
        if is_x86_16():
            return None # the caller frame gives sp without the SS base, which runtime.current_arch.sp adds
        if is_sparc():
            return None # the current sp is the entry sp until `save`, after which the stack arguments are read from fp
        try:
            caller = gdb.selected_frame().older()
            if caller is None:
                return None
            sp = int(caller.read_register("sp")) & AddressUtil.get_vmem_end_mask()
        except (gdb.error, ValueError):
            return None
        if is_x86() or is_m68k():
            sp -= runtime.current_arch.ptrsize # the return address pushed by the call
        return sp

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):
        if args.count is not None and args.count < 0:
            err("--count must not be negative")
            return

        gef_print(titlify("info args (snapshot)"))
        gdb.execute("info args")

        gef_print(titlify("guessed arguments (current value)"))
        info(self._note_)
        if args.count is not None:
            count = args.count
        else:
            if args.out_of_function:
                # the callee of the call instruction at pc, resolved like `context args`
                function = None
                insn = get_insn()
                if insn is not None and runtime.current_arch.is_call(insn):
                    from gef.commands.debugging.context import ContextArgumentsCommand

                    block = ContextArgumentsCommand.get_call_destination_function_block(insn)
                    if block:
                        function = block.function
            else:
                function = gdb.selected_frame().function()
            if function is not None:
                count = len(function.type.fields())
            elif is_x86_32() or is_x86_16() or is_m68k():
                # their function_parameters is a placeholder, since all arguments are passed on the stack
                count = Config.get_gef_setting("context_args.nb_guessed_arguments")
            else:
                count = len(runtime.current_arch.function_parameters)
        if args.out_of_function:
            entry_sp = None
        else:
            entry_sp = self.get_entry_sp()
        params = []
        for i in range(count):
            try:
                params.append(runtime.current_arch.get_ith_parameter(i, in_func=not args.out_of_function, sp=entry_sp))
            except gdb.MemoryError:
                break
        if entry_sp is not None and entry_sp != runtime.current_arch.sp and any(key.startswith("[sp") for key, _ in params):
            info("Stack arguments are read from the stack pointer at the function entry ({:#x})".format(entry_sp))

        for key, val in params:
            width = align(len(key), 4)
            gef_print("{:>{:d}s} = {:s}".format(key, width, AddressUtil.recursive_dereference_to_string(val)))
        if len(params) < count:
            err("Memory read error at argument {:d}".format(len(params) + 1))
        return



@register_command
class VdsoCommand(GenericCommand, BufferingOutput):
    """Disassemble the text area of vdso smartly."""

    _cmdline_ = "vdso"
    _category_ = "02-d. Process Information - Trivial Information"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # get map entry
        maps = ProcessMap.get_process_maps()
        if not maps:
            err("Failed to get maps")
            return

        for entry in maps:
            if entry.path == "[vdso]":
                break
        else:
            err("Could not find the vdso")
            return

        # get dump area
        elf = Elf.get_elf(entry.page_start)
        if elf is None or not elf.is_valid():
            err("Failed to parse")
            return
        shdr = elf.get_shdr(".text")

        # QEMU user-mode VDSOs may use absolute sh_addr and p_vaddr values.
        # Subtract the PT_LOAD image base so those addresses are not rebased twice.
        load_bases = [phdr.p_vaddr - phdr.p_offset for phdr in elf.phdrs if phdr.p_type == Elf.Phdr.PT_LOAD]
        if not load_bases:
            err("Failed to parse")
            return
        text_start = entry.page_start + shdr.sh_addr - min(load_bases)
        text_size = shdr.sh_size
        text_end = text_start + text_size

        pc = runtime.current_arch.pc
        kwargs = {}
        if is_arm32():
            pc &= ~1 # Thumb sets the LSB of runtime.current_arch.pc
            # The CPSR T bit is for the current pc, so use the Thumb bit of the exported functions.
            kwargs["mode"] = "ARM"
            dynsym = elf.get_shdr(".dynsym")
            if dynsym:
                dynsym_start = entry.page_start + dynsym.sh_addr - min(load_bases)
                data = read_memory(dynsym_start, dynsym.sh_size, safe=True) or b""
                for sym in slicer(data, 16): # Elf32_Sym: st_name, st_value, st_size, st_info, st_other, st_shndx
                    if sym[12] & 0xf == 2 and u32(sym[4:8]) & 1: # STT_FUNC with the Thumb bit
                        kwargs["mode"] = "THUMB"
                        break

        # disassemble
        result_lines = []
        try:
            __import__("capstone")
            code = read_memory(text_start, text_size, safe=True)
            if code is None:
                err("Memory read error")
                return
            # the call (not the iteration) of the generator updates `capstone_support`
            insns = Disasm.capstone_disassemble(text_start, text_size, code=code, **kwargs)
            # e.g., LoongArch needs capstone v6.x~
            if runtime.current_arch.capstone_support:
                for insn in insns:
                    if insn.address >= text_end:
                        break
                    if insn.address == pc:
                        result_lines.append(" -> {:s}".format(insn.colored_text(10, highlight=True)))
                    else:
                        # other lines are not executed now, so the current registers do not tell the branch target
                        result_lines.append("    {:s}".format(insn.colored_text(10, highlight=False, use_regs=False)))
        except (ImportError, AttributeError): # AttributeError: e.g., capstone has no mode for MIPS n32
            pass

        if not result_lines:
            with contextlib.ExitStack() as force_mode:
                if is_arm32():
                    force_mode.enter_context(ContextManager.gdb_parameter("arm force-mode", kwargs["mode"].lower()))
                gen = Disasm.gdb_disassemble(text_start, end_pc=text_end - 1)
                for insn in gen:
                    if insn.address == pc:
                        result_lines.append(" -> {!s}".format(insn))
                    else:
                        result_lines.append("    {!s}".format(insn))

        self.out = []
        for line in result_lines:
            tokens = Color.remove_color(line).split()
            if tokens[0] == "->": # current pc marker
                tokens = tokens[1:]
            if int(tokens[0], 16) < text_end:
                self.out.append(line)
            else:
                break

        self.print_output(check_terminal_size=True)
        return


@register_command
class VvarCommand(GenericCommand, BufferingOutput):
    """Dump the vvar area (x64/x86 only)."""

    _cmdline_ = "vvar"
    _category_ = "02-d. Process Information - Trivial Information"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    def read(self, addr, size):
        if is_x86_64():
            block_size = 112
            dynamic_read = runtime.current_arch.read112
        elif is_x86_32():
            block_size = 24
            dynamic_read = runtime.current_arch.read24

        out = b""
        pos = 0
        while pos < size:
            out += dynamic_read(addr + pos)
            pos += block_size
        return out[:size]

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "rr"))
    @only_if_specific_arch(arch=("x86_32", "x86_64"))
    def do_invoke(self, args):
        # get map entry
        maps = ProcessMap.get_process_maps()
        if not maps:
            err("Failed to get maps")
            return

        for entry in maps:
            if entry.path == "[vvar]":
                break
        else:
            err("Could not find the vvar")
            return

        # dump
        # The data is at +0x80 until Linux 6.12 (arch/x86/include/asm/vvar.h) and at +0x0 since 6.13.
        # Before 6.13, +0x20-0x7f is unused (jiffies and vgetcpu_mode used +0x0-0x13 until 3.18).
        # A breakpoint in the code injected at pc interrupts the read, but enabling it again resets `enable count`.
        pc = runtime.current_arch.pc
        breakpoints = []
        for bp in gdb.breakpoints() or []:
            if not bp.enabled or bp.number <= 0:
                continue
            # a watchpoint is not in the code but may stop the read (e.g., rwatch on vvar)
            if bp.type == gdb.BP_BREAKPOINT:
                # the address is unknown for a breakpoint by a symbol until gdb 13, so disable it
                addrs = GefUtil.get_breakpoint_addresses(bp)
                if addrs and not any(pc <= addr < pc + 0x40 for addr in addrs): # 0x40 >= 46 bytes injected by read112
                    continue
            breakpoints.append(bp)
        try:
            for bp in breakpoints:
                bp.enabled = False
            head = self.read(entry.page_start, 128)
            if any(head[0x20:]) or head[:8] == b"\x01\x00\x00\x00\xff\xff\xff\x7f":
                start = entry.page_start # vvar_page (6.13), vdso_u_time_data (6.15~)
            else:
                start = entry.page_start + 128 # DECLARE_VVAR(128, struct vdso_data, _vdso_data)
            size = 0x180 # >= sizeof(struct vdso_data)
            data = self.read(start, size)
        except gdb.error as e:
            err(e)
            return
        finally:
            for bp in breakpoints:
                if bp.is_valid():
                    bp.enabled = True

        self.out = []
        hex_data = hexdump(data, base=start, unit=runtime.current_arch.ptrsize)
        self.out.extend(hex_data.splitlines())

        # print
        self.print_output(check_terminal_size=True)
        return


@register_command
class PidCommand(GenericCommand):
    """Display the local PID or remote PID."""

    _cmdline_ = "pid"
    _category_ = "02-d. Process Information - Trivial Information"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("kgdb", "vmware"))
    def do_invoke(self, args):
        if is_core_file():
            gef_print("Core PID: {:d}".format(Pid.get_pid(remote=True)))
            return
        pid = Pid.get_pid()
        if pid:
            if is_qemu_user() or is_qemu_system():
                gef_print("Local qemu PID: {:d}".format(pid))
            else:
                gef_print("Local PID: {:d}".format(pid))
            return

        if is_remote_debug():
            pid = Pid.get_pid(remote=True)
            # gdb gives a fake PID 42000 if the stub does not report it (e.g., without the multiprocess extensions)
            if pid == 42000:
                try:
                    gdb.execute("info proc", to_string=True)
                except gdb.error as e:
                    if str(e).startswith("Can't determine the current process's PID"):
                        pid = None
            if pid:
                gef_print("Remote PID: {:d}".format(pid))
                return

        err("Failed to get pid")
        return


@register_command
class TidCommand(GenericCommand):
    """Display the Thread ID."""

    _cmdline_ = "tid"
    _category_ = "02-d. Process Information - Trivial Information"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware"))
    def do_invoke(self, args):
        ptid = gdb.selected_thread().ptid
        gef_print("TID: {:d}".format(ptid[1] or ptid[2]))
        return


@register_command
class FilenameCommand(GenericCommand):
    """Display the filename of the program being debugged."""

    _cmdline_ = "filename"
    _category_ = "02-d. Process Information - Trivial Information"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--symbol", action="store_true", help="show the local symbol file path.")
    group.add_argument("--runtime", action="store_true", help="show the running executable path.")
    _syntax_ = parser.format_help()

    @parse_args
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware"))
    def do_invoke(self, args):
        if args.runtime:
            if is_core_file():
                # `info proc` of a core file shows pr_psargs, which includes the arguments
                filepath = Path.get_binary_map_path()
            else:
                filepath = Path.get_filepath_from_info_proc()
                if filepath is None and is_remote_debug():
                    filepath = Path.get_binary_map_path()
        else:
            filepath = Path.get_filepath()
        # the filename of the progspace keeps `target:` even after the remote target exits
        if filepath is None and not args.symbol and not args.runtime:
            filepath = Path.get_remote_filepath()
        if filepath:
            gef_print(repr(filepath))
            return
        err("Failed to get filename")
        return


@register_command
class ErrnoCommand(GenericCommand, BufferingOutput):
    """Convert errno (or argument) to its string representation."""

    _cmdline_ = "errno"
    _category_ = "02-d. Process Information - Trivial Information"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("errno", metavar="ERRNO", nargs="?", type=AddressUtil.parse_address,
                        help="show specific errno definitions.")
    parser.add_argument("-a", "--all", action="store_true", help="show all errno definitions.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    @staticmethod
    def get_errno_dict():
        ERRNO_BASE_DICT = {
            0   : ["-",               "No error"],
            # include/uapi/asm-generic/errno-base.h
            1   : ["EPERM",           "Operation not permitted"],
            2   : ["ENOENT",          "No such file or directory"],
            3   : ["ESRCH",           "No such process"],
            4   : ["EINTR",           "Interrupted system call"],
            5   : ["EIO",             "I/O error"],
            6   : ["ENXIO",           "No such device or address"],
            7   : ["E2BIG",           "Argument list too long"],
            8   : ["ENOEXEC",         "Exec format error"],
            9   : ["EBADF",           "Bad file number"],
            10  : ["ECHILD",          "No child processes"],
            11  : ["EAGAIN",          "Try again"],
            12  : ["ENOMEM",          "Out of memory"],
            13  : ["EACCES",          "Permission denied"],
            14  : ["EFAULT",          "Bad address"],
            15  : ["ENOTBLK",         "Block device required"],
            16  : ["EBUSY",           "Device or resource busy"],
            17  : ["EEXIST",          "File exists"],
            18  : ["EXDEV",           "Cross-device link"],
            19  : ["ENODEV",          "No such device"],
            20  : ["ENOTDIR",         "Not a directory"],
            21  : ["EISDIR",          "Is a directory"],
            22  : ["EINVAL",          "Invalid argument"],
            23  : ["ENFILE",          "File table overflow"],
            24  : ["EMFILE",          "Too many open files"],
            25  : ["ENOTTY",          "Not a typewriter"],
            26  : ["ETXTBSY",         "Text file busy"],
            27  : ["EFBIG",           "File too large"],
            28  : ["ENOSPC",          "No space left on device"],
            29  : ["ESPIPE",          "Illegal seek"],
            30  : ["EROFS",           "Read-only file system"],
            31  : ["EMLINK",          "Too many links"],
            32  : ["EPIPE",           "Broken pipe"],
            33  : ["EDOM",            "Math argument out of domain of func"],
            34  : ["ERANGE",          "Math result not representable"],
        }

        ERRNO_DICT = {
            # include/uapi/asm-generic/errno.h
            35  : ["EDEADLK",         "Resource deadlock would occur"],
            36  : ["ENAMETOOLONG",    "File name too long"],
            37  : ["ENOLCK",          "No record locks available"],
            38  : ["ENOSYS",          "Invalid system call number"],
            39  : ["ENOTEMPTY",       "Directory not empty"],
            40  : ["ELOOP",           "Too many symbolic links encountered"],
            # 41
            42  : ["ENOMSG",          "No message of desired type"],
            43  : ["EIDRM",           "Identifier removed"],
            44  : ["ECHRNG",          "Channel number out of range"],
            45  : ["EL2NSYNC",        "Level 2 not synchronized"],
            46  : ["EL3HLT",          "Level 3 halted"],
            47  : ["EL3RST",          "Level 3 reset"],
            48  : ["ELNRNG",          "Link number out of range"],
            49  : ["EUNATCH",         "Protocol driver not attached"],
            50  : ["ENOCSI",          "No CSI structure available"],
            51  : ["EL2HLT",          "Level 2 halted"],
            52  : ["EBADE",           "Invalid exchange"],
            53  : ["EBADR",           "Invalid request descriptor"],
            54  : ["EXFULL",          "Exchange full"],
            55  : ["ENOANO",          "No anode"],
            56  : ["EBADRQC",         "Invalid request code"],
            57  : ["EBADSLT",         "Invalid slot"],
            # 58
            59  : ["EBFONT",          "Bad font file format"],
            60  : ["ENOSTR",          "Device not a stream"],
            61  : ["ENODATA",         "No data available"],
            62  : ["ETIME",           "Timer expired"],
            63  : ["ENOSR",           "Out of streams resources"],
            64  : ["ENONET",          "Machine is not on the network"],
            65  : ["ENOPKG",          "Package not installed"],
            66  : ["EREMOTE",         "Object is remote"],
            67  : ["ENOLINK",         "Link has been severed"],
            68  : ["EADV",            "Advertise error"],
            69  : ["ESRMNT",          "Srmount error"],
            70  : ["ECOMM",           "Communication error on send"],
            71  : ["EPROTO",          "Protocol error"],
            72  : ["EMULTIHOP",       "Multihop attempted"],
            73  : ["EDOTDOT",         "RFS specific error"],
            74  : ["EBADMSG",         "Not a data message"],
            75  : ["EOVERFLOW",       "Value too large for defined data type"],
            76  : ["ENOTUNIQ",        "Name not unique on network"],
            77  : ["EBADFD",          "File descriptor in bad state"],
            78  : ["EREMCHG",         "Remote address changed"],
            79  : ["ELIBACC",         "Can not access a needed shared library"],
            80  : ["ELIBBAD",         "Accessing a corrupted shared library"],
            81  : ["ELIBSCN",         ".lib section in a.out corrupted"],
            82  : ["ELIBMAX",         "Attempting to link in too many shared libraries"],
            83  : ["ELIBEXEC",        "Cannot exec a shared library directly"],
            84  : ["EILSEQ",          "Illegal byte sequence"],
            85  : ["ERESTART",        "Interrupted system call should be restarted"],
            86  : ["ESTRPIPE",        "Streams pipe error"],
            87  : ["EUSERS",          "Too many users"],
            88  : ["ENOTSOCK",        "Socket operation on non-socket"],
            89  : ["EDESTADDRREQ",    "Destination address required"],
            90  : ["EMSGSIZE",        "Message too long"],
            91  : ["EPROTOTYPE",      "Protocol wrong type for socket"],
            92  : ["ENOPROTOOPT",     "Protocol not available"],
            93  : ["EPROTONOSUPPORT", "Protocol not supported"],
            94  : ["ESOCKTNOSUPPORT", "Socket type not supported"],
            95  : ["EOPNOTSUPP",      "Operation not supported on transport endpoint"],
            96  : ["EPFNOSUPPORT",    "Protocol family not supported"],
            97  : ["EAFNOSUPPORT",    "Address family not supported by protocol"],
            98  : ["EADDRINUSE",      "Address already in use"],
            99  : ["EADDRNOTAVAIL",   "Cannot assign requested address"],
            100 : ["ENETDOWN",        "Network is down"],
            101 : ["ENETUNREACH",     "Network is unreachable"],
            102 : ["ENETRESET",       "Network dropped connection because of reset"],
            103 : ["ECONNABORTED",    "Software caused connection abort"],
            104 : ["ECONNRESET",      "Connection reset by peer"],
            105 : ["ENOBUFS",         "No buffer space available"],
            106 : ["EISCONN",         "Transport endpoint is already connected"],
            107 : ["ENOTCONN",        "Transport endpoint is not connected"],
            108 : ["ESHUTDOWN",       "Cannot send after transport endpoint shutdown"],
            109 : ["ETOOMANYREFS",    "Too many references: cannot splice"],
            110 : ["ETIMEDOUT",       "Connection timed out"],
            111 : ["ECONNREFUSED",    "Connection refused"],
            112 : ["EHOSTDOWN",       "Host is down"],
            113 : ["EHOSTUNREACH",    "No route to host"],
            114 : ["EALREADY",        "Operation already in progress"],
            115 : ["EINPROGRESS",     "Operation now in progress"],
            116 : ["ESTALE",          "Stale file handle"],
            117 : ["EUCLEAN",         "Structure needs cleaning"],
            118 : ["ENOTNAM",         "Not a XENIX named type file"],
            119 : ["ENAVAIL",         "No XENIX semaphores available"],
            120 : ["EISNAM",          "Is a named type file"],
            121 : ["EREMOTEIO",       "Remote I/O error"],
            122 : ["EDQUOT",          "Quota exceeded"],
            123 : ["ENOMEDIUM",       "No medium found"],
            124 : ["EMEDIUMTYPE",     "Wrong medium type"],
            125 : ["ECANCELED",       "Operation Canceled"],
            126 : ["ENOKEY",          "Required key not available"],
            127 : ["EKEYEXPIRED",     "Key has expired"],
            128 : ["EKEYREVOKED",     "Key has been revoked"],
            129 : ["EKEYREJECTED",    "Key was rejected by service"],
            130 : ["EOWNERDEAD",      "Owner died"],
            131 : ["ENOTRECOVERABLE", "State not recoverable"],
            132 : ["ERFKILL",         "Operation not possible due to RF-kill"],
            133 : ["EHWPOISON",       "Memory page has hardware error"],
        }

        if is_alpha():
            ERRNO_DICT = {
                # arch/alpha/include/uapi/asm/errno.h
                11  : ["EDEADLK",         "Resource deadlock would occur"], # override
                #
                35  : ["EAGAIN",          "Try again"],
                36  : ["EINPROGRESS",     "Operation now in progress"],
                37  : ["EALREADY",        "Operation already in progress"],
                38  : ["ENOTSOCK",        "Socket operation on non-socket"],
                39  : ["EDESTADDRREQ",    "Destination address required"],
                40  : ["EMSGSIZE",        "Message too long"],
                41  : ["EPROTOTYPE",      "Protocol wrong type for socket"],
                42  : ["ENOPROTOOPT",     "Protocol not available"],
                43  : ["EPROTONOSUPPORT", "Protocol not supported"],
                44  : ["ESOCKTNOSUPPORT", "Socket type not supported"],
                45  : ["EOPNOTSUPP",      "Operation not supported on transport endpoint"],
                46  : ["EPFNOSUPPORT",    "Protocol family not supported"],
                47  : ["EAFNOSUPPORT",    "Address family not supported by protocol"],
                48  : ["EADDRINUSE",      "Address already in use"],
                49  : ["EADDRNOTAVAIL",   "Cannot assign requested address"],
                50  : ["ENETDOWN",        "Network is down"],
                51  : ["ENETUNREACH",     "Network is unreachable"],
                52  : ["ENETRESET",       "Network dropped connection because of reset"],
                53  : ["ECONNABORTED",    "Software caused connection abort"],
                54  : ["ECONNRESET",      "Connection reset by peer"],
                55  : ["ENOBUFS",         "No buffer space available"],
                56  : ["EISCONN",         "Transport endpoint is already connected"],
                57  : ["ENOTCONN",        "Transport endpoint is not connected"],
                58  : ["ESHUTDOWN",       "Cannot send after transport endpoint shutdown"],
                59  : ["ETOOMANYREFS",    "Too many references: cannot splice"],
                60  : ["ETIMEDOUT",       "Connection timed out"],
                61  : ["ECONNREFUSED",    "Connection refused"],
                62  : ["ELOOP",           "Too many symbolic links encountered"],
                63  : ["ENAMETOOLONG",    "File name too long"],
                64  : ["EHOSTDOWN",       "Host is down"],
                65  : ["EHOSTUNREACH",    "No route to host"],
                66  : ["ENOTEMPTY",       "Directory not empty"],
                # 67
                68  : ["EUSERS",          "Too many users"],
                69  : ["EDQUOT",          "Quota exceeded"],
                70  : ["ESTALE",          "Stale file handle"],
                71  : ["EREMOTE",         "Object is remote"],
                # 72-76
                77  : ["ENOLCK",          "No record locks available"],
                78  : ["ENOSYS",          "Function not implemented"],
                # 79
                80  : ["ENOMSG",          "No message of desired type"],
                81  : ["EIDRM",           "Identifier removed"],
                82  : ["ENOSR",           "Out of streams resources"],
                83  : ["ETIME",           "Timer expired"],
                84  : ["EBADMSG",         "Not a data message"],
                85  : ["EPROTO",          "Protocol error"],
                86  : ["ENODATA",         "No data available"],
                87  : ["ENOSTR",          "Device not a stream"],
                88  : ["ECHRNG",          "Channel number out of range"],
                89  : ["EL2NSYNC",        "Level 2 not synchronized"],
                90  : ["EL3HLT",          "Level 3 halted"],
                91  : ["EL3RST",          "Level 3 reset"],
                92  : ["ENOPKG",          "Package not installed"],
                93  : ["ELNRNG",          "Link number out of range"],
                94  : ["EUNATCH",         "Protocol driver not attached"],
                95  : ["ENOCSI",          "No CSI structure available"],
                96  : ["EL2HLT",          "Level 2 halted"],
                97  : ["EBADE",           "Invalid exchange"],
                98  : ["EBADR",           "Invalid request descriptor"],
                99  : ["EXFULL",          "Exchange full"],
                100 : ["ENOANO",          "No anode"],
                101 : ["EBADRQC",         "Invalid request code"],
                102 : ["EBADSLT",         "Invalid slot"],
                # 103
                104 : ["EBFONT",          "Bad font file format"],
                105 : ["ENONET",          "Machine is not on the network"],
                106 : ["ENOLINK",         "Link has been severed"],
                107 : ["EADV",            "Advertise error"],
                108 : ["ESRMNT",          "Srmount error"],
                109 : ["ECOMM",           "Communication error on send"],
                110 : ["EMULTIHOP",       "Multihop attempted"],
                111 : ["EDOTDOT",         "RFS specific error"],
                112 : ["EOVERFLOW",       "Value too large for defined data type"],
                113 : ["ENOTUNIQ",        "Name not unique on network"],
                114 : ["EBADFD",          "File descriptor in bad state"],
                115 : ["EREMCHG",         "Remote address changed"],
                116 : ["EILSEQ",          "Illegal byte sequence"],
                117 : ["EUCLEAN",         "Structure needs cleaning"],
                118 : ["ENOTNAM",         "Not a XENIX named type file"],
                119 : ["ENAVAIL",         "No XENIX semaphores available"],
                120 : ["EISNAM",          "Is a named type file"],
                121 : ["EREMOTEIO",       "Remote I/O error"],
                122 : ["ELIBACC",         "Can not access a needed shared library"],
                123 : ["ELIBBAD",         "Accessing a corrupted shared library"],
                124 : ["ELIBSCN",         ".lib section in a.out corrupted"],
                125 : ["ELIBMAX",         "Attempting to link in too many shared libraries"],
                126 : ["ELIBEXEC",        "Cannot exec a shared library directly"],
                127 : ["ERESTART",        "Interrupted system call should be restarted"],
                128 : ["ESTRPIPE",        "Streams pipe error"],
                129 : ["ENOMEDIUM",       "No medium found"],
                130 : ["EMEDIUMTYPE",     "Wrong medium type"],
                131 : ["ECANCELED",       "Operation Canceled"],
                132 : ["ENOKEY",          "Required key not available"],
                133 : ["EKEYEXPIRED",     "Key has expired"],
                134 : ["EKEYREVOKED",     "Key has been revoked"],
                135 : ["EKEYREJECTED",    "Key was rejected by service"],
                136 : ["EOWNERDEAD",      "Owner died"],
                137 : ["ENOTRECOVERABLE", "State not recoverable"],
                138 : ["ERFKILL",         "Operation not possible due to RF-kill"],
                139 : ["EHWPOISON",       "Memory page has hardware error"],
            }
        elif is_mips():
            ERRNO_DICT = {
                35  : ["ENOMSG",          "No message of desired type"],
                36  : ["EIDRM",           "Identifier removed"],
                37  : ["ECHRNG",          "Channel number out of range"],
                38  : ["EL2NSYNC",        "Level 2 not synchronized"],
                39  : ["EL3HLT",          "Level 3 halted"],
                40  : ["EL3RST",          "Level 3 reset"],
                41  : ["ELNRNG",          "Link number out of range"],
                42  : ["EUNATCH",         "Protocol driver not attached"],
                43  : ["ENOCSI",          "No CSI structure available"],
                44  : ["EL2HLT",          "Level 2 halted"],
                45  : ["EDEADLK",         "Resource deadlock would occur"],
                46  : ["ENOLCK",          "No record locks available"],
                # 47-49
                50  : ["EBADE",           "Invalid exchange"],
                51  : ["EBADR",           "Invalid request descriptor"],
                52  : ["EXFULL",          "Exchange full"],
                53  : ["ENOANO",          "No anode"],
                54  : ["EBADRQC",         "Invalid request code"],
                55  : ["EBADSLT",         "Invalid slot"],
                56  : ["EDEADLOCK",       "File locking deadlock error"],
                # 57-58
                59  : ["EBFONT",          "Bad font file format"],
                60  : ["ENOSTR",          "Device not a stream"],
                61  : ["ENODATA",         "No data available"],
                62  : ["ETIME",           "Timer expired"],
                63  : ["ENOSR",           "Out of streams resources"],
                64  : ["ENONET",          "Machine is not on the network"],
                65  : ["ENOPKG",          "Package not installed"],
                66  : ["EREMOTE",         "Object is remote"],
                67  : ["ENOLINK",         "Link has been severed"],
                68  : ["EADV",            "Advertise error"],
                69  : ["ESRMNT",          "Srmount error"],
                70  : ["ECOMM",           "Communication error on send"],
                71  : ["EPROTO",          "Protocol error"],
                # 72
                73  : ["EDOTDOT",         "RFS specific error"],
                74  : ["EMULTIHOP",       "Multihop attempted"],
                # 75-76
                77  : ["EBADMSG",         "Not a data message"],
                78  : ["ENAMETOOLONG",    "File name too long"],
                79  : ["EOVERFLOW",       "Value too large for defined data type"],
                80  : ["ENOTUNIQ",        "Name not unique on network"],
                81  : ["EBADFD",          "File descriptor in bad state"],
                82  : ["EREMCHG",         "Remote address changed"],
                83  : ["ELIBACC",         "Can not access a needed shared library"],
                84  : ["ELIBBAD",         "Accessing a corrupted shared library"],
                85  : ["ELIBSCN",         ".lib section in a.out corrupted"],
                86  : ["ELIBMAX",         "Attempting to link in too many shared libraries"],
                87  : ["ELIBEXEC",        "Cannot exec a shared library directly"],
                88  : ["EILSEQ",          "Illegal byte sequence"],
                89  : ["ENOSYS",          "Function not implemented"],
                90  : ["ELOOP",           "Too many symbolic links encountered"],
                91  : ["ERESTART",        "Interrupted system call should be restarted"],
                92  : ["ESTRPIPE",        "Streams pipe error"],
                93  : ["ENOTEMPTY",       "Directory not empty"],
                94  : ["EUSERS",          "Too many users"],
                95  : ["ENOTSOCK",        "Socket operation on non-socket"],
                96  : ["EDESTADDRREQ",    "Destination address required"],
                97  : ["EMSGSIZE",        "Message too long"],
                98  : ["EPROTOTYPE",      "Protocol wrong type for socket"],
                99  : ["ENOPROTOOPT",     "Protocol not available"],
                # 100-119
                120 : ["EPROTONOSUPPORT", "Protocol not supported"],
                121 : ["ESOCKTNOSUPPORT", "Socket type not supported"],
                122 : ["EOPNOTSUPP",      "Operation not supported on transport endpoint"],
                123 : ["EPFNOSUPPORT",    "Protocol family not supported"],
                124 : ["EAFNOSUPPORT",    "Address family not supported by protocol"],
                125 : ["EADDRINUSE",      "Address already in use"],
                126 : ["EADDRNOTAVAIL",   "Cannot assign requested address"],
                127 : ["ENETDOWN",        "Network is down"],
                128 : ["ENETUNREACH",     "Network is unreachable"],
                129 : ["ENETRESET",       "Network dropped connection because of reset"],
                130 : ["ECONNABORTED",    "Software caused connection abort"],
                131 : ["ECONNRESET",      "Connection reset by peer"],
                132 : ["ENOBUFS",         "No buffer space available"],
                133 : ["EISCONN",         "Transport endpoint is already connected"],
                134 : ["ENOTCONN",        "Transport endpoint is not connected"],
                135 : ["EUCLEAN",         "Structure needs cleaning"],
                # 136
                137 : ["ENOTNAM",         "Not a XENIX named type file"],
                138 : ["ENAVAIL",         "No XENIX semaphores available"],
                139 : ["EISNAM",          "Is a named type file"],
                140 : ["EREMOTEIO",       "Remote I/O error"],
                141 : ["EINIT",           "Reserved"],
                142 : ["EREMDEV",         "Error 142"],
                143 : ["ESHUTDOWN",       "Cannot send after transport endpoint shutdown"],
                144 : ["ETOOMANYREFS",    "Too many references: cannot splice"],
                145 : ["ETIMEDOUT",       "Connection timed out"],
                146 : ["ECONNREFUSED",    "Connection refused"],
                147 : ["EHOSTDOWN",       "Host is down"],
                148 : ["EHOSTUNREACH",    "No route to host"],
                149 : ["EALREADY",        "Operation already in progress"],
                150 : ["EINPROGRESS",     "Operation now in progress"],
                151 : ["ESTALE",          "Stale file handle"],
                # 152-157
                158 : ["ECANCELED",       "AIO operation canceled"],
                159 : ["ENOMEDIUM",       "No medium found"],
                160 : ["EMEDIUMTYPE",     "Wrong medium type"],
                161 : ["ENOKEY",          "Required key not available"],
                162 : ["EKEYEXPIRED",     "Key has expired"],
                163 : ["EKEYREVOKED",     "Key has been revoked"],
                164 : ["EKEYREJECTED",    "Key was rejected by service"],
                165 : ["EOWNERDEAD",      "Owner died"],
                166 : ["ENOTRECOVERABLE", "State not recoverable"],
                167 : ["ERFKILL",         "Operation not possible due to RF-kill"],
                168 : ["EHWPOISON",       "Memory page has hardware error"],
                #
                1133: ["EDQUOT",          "Quota exceeded"],
            }
        elif is_hppa32():
            ERRNO_DICT = {
                35 :  ["ENOMSG",          "No message of desired type"],
                36 :  ["EIDRM",           "Identifier removed"],
                37 :  ["ECHRNG",          "Channel number out of range"],
                38 :  ["EL2NSYNC",        "Level 2 not synchronized"],
                39 :  ["EL3HLT",          "Level 3 halted"],
                40 :  ["EL3RST",          "Level 3 reset"],
                41 :  ["ELNRNG",          "Link number out of range"],
                42 :  ["EUNATCH",         "Protocol driver not attached"],
                43 :  ["ENOCSI",          "No CSI structure available"],
                44 :  ["EL2HLT",          "Level 2 halted"],
                45 :  ["EDEADLK",         "Resource deadlock would occur"],
                46 :  ["ENOLCK",          "No record locks available"],
                47 :  ["EILSEQ",          "Illegal byte sequence"],
                # 48-49
                50 :  ["ENONET",          "Machine is not on the network"],
                51 :  ["ENODATA",         "No data available"],
                52 :  ["ETIME",           "Timer expired"],
                53 :  ["ENOSR",           "Out of streams resources"],
                54 :  ["ENOSTR",          "Device not a stream"],
                55 :  ["ENOPKG",          "Package not installed"],
                # 56
                57 :  ["ENOLINK",         "Link has been severed"],
                58 :  ["EADV",            "Advertise error"],
                59 :  ["ESRMNT",          "Srmount error"],
                60 :  ["ECOMM",           "Communication error on send"],
                61 :  ["EPROTO",          "Protocol error"],
                # 62-63
                64 :  ["EMULTIHOP",       "Multihop attempted"],
                # 65
                66 :  ["EDOTDOT",         "RFS specific error"],
                67 :  ["EBADMSG",         "Not a data message"],
                68 :  ["EUSERS",          "Too many users"],
                69 :  ["EDQUOT",          "Quota exceeded"],
                70 :  ["ESTALE",          "Stale file handle"],
                71 :  ["EREMOTE",         "Object is remote"],
                72 :  ["EOVERFLOW",       "Value too large for defined data type"],
                # 73-159
                160 : ["EBADE",           "Invalid exchange"],
                161 : ["EBADR",           "Invalid request descriptor"],
                162 : ["EXFULL",          "Exchange full"],
                163 : ["ENOANO",          "No anode"],
                164 : ["EBADRQC",         "Invalid request code"],
                165 : ["EBADSLT",         "Invalid slot"],
                166 : ["EBFONT",          "Bad font file format"],
                167 : ["ENOTUNIQ",        "Name not unique on network"],
                168 : ["EBADFD",          "File descriptor in bad state"],
                169 : ["EREMCHG",         "Remote address changed"],
                170 : ["ELIBACC",         "Can not access a needed shared library"],
                171 : ["ELIBBAD",         "Accessing a corrupted shared library"],
                172 : ["ELIBSCN",         ".lib section in a.out corrupted"],
                173 : ["ELIBMAX",         "Attempting to link in too many shared libraries"],
                174 : ["ELIBEXEC",        "Cannot exec a shared library directly"],
                175 : ["ERESTART",        "Interrupted system call should be restarted"],
                176 : ["ESTRPIPE",        "Streams pipe error"],
                177 : ["EUCLEAN",         "Structure needs cleaning"],
                178 : ["ENOTNAM",         "Not a XENIX named type file"],
                179 : ["ENAVAIL",         "No XENIX semaphores available"],
                180 : ["EISNAM",          "Is a named type file"],
                181 : ["EREMOTEIO",       "Remote I/O error"],
                182 : ["ENOMEDIUM",       "No medium found"],
                183 : ["EMEDIUMTYPE",     "Wrong medium type"],
                184 : ["ENOKEY",          "Required key not available"],
                185 : ["EKEYEXPIRED",     "Key has expired"],
                186 : ["EKEYREVOKED",     "Key has been revoked"],
                187 : ["EKEYREJECTED",    "Key was rejected by service"],
                # 188-215
                216 : ["ENOTSOCK",        "Socket operation on non-socket"],
                217 : ["EDESTADDRREQ",    "Destination address required"],
                218 : ["EMSGSIZE",        "Message too long"],
                219 : ["EPROTOTYPE",      "Protocol wrong type for socket"],
                220 : ["ENOPROTOOPT",     "Protocol not available"],
                221 : ["EPROTONOSUPPORT", "Protocol not supported"],
                222 : ["ESOCKTNOSUPPORT", "Socket type not supported"],
                223 : ["EOPNOTSUPP",      "Operation not supported on transport endpoint"],
                224 : ["EPFNOSUPPORT",    "Protocol family not supported"],
                225 : ["EAFNOSUPPORT",    "Address family not supported by protocol"],
                226 : ["EADDRINUSE",      "Address already in use"],
                227 : ["EADDRNOTAVAIL",   "Cannot assign requested address"],
                228 : ["ENETDOWN",        "Network is down"],
                229 : ["ENETUNREACH",     "Network is unreachable"],
                230 : ["ENETRESET",       "Network dropped connection because of reset"],
                231 : ["ECONNABORTED",    "Software caused connection abort"],
                232 : ["ECONNRESET",      "Connection reset by peer"],
                233 : ["ENOBUFS",         "No buffer space available"],
                234 : ["EISCONN",         "Transport endpoint is already connected"],
                235 : ["ENOTCONN",        "Transport endpoint is not connected"],
                236 : ["ESHUTDOWN",       "Cannot send after transport endpoint shutdown"],
                237 : ["ETOOMANYREFS",    "Too many references: cannot splice"],
                238 : ["ETIMEDOUT",       "Connection timed out"],
                239 : ["ECONNREFUSED",    "Connection refused"],
                # 240
                241 : ["EHOSTDOWN",       "Host is down"],
                242 : ["EHOSTUNREACH",    "No route to host"],
                # 243
                244 : ["EALREADY",        "Operation already in progress"],
                245 : ["EINPROGRESS",     "Operation now in progress"],
                # 246
                247 : ["ENOTEMPTY",       "Directory not empty"],
                248 : ["ENAMETOOLONG",    "File name too long"],
                249 : ["ELOOP",           "Too many symbolic links encountered"],
                # 250
                251 : ["ENOSYS",          "Function not implemented"],
                # 252
                253 : ["ECANCELLED",      "aio request was canceled before complete (POSIX.4 / HPUX)"],
                254 : ["EOWNERDEAD",      "Owner died"],
                255 : ["ENOTRECOVERABLE", "State not recoverable"],
                256 : ["ERFKILL",         "Operation not possible due to RF-kill"],
                257 : ["EHWPOISON",       "Memory page has hardware error"],
            }
        elif is_sparc():
            ERRNO_DICT = {
                36  : ["EINPROGRESS",     "Operation now in progress"],
                37  : ["EALREADY",        "Operation already in progress"],
                38  : ["ENOTSOCK",        "Socket operation on non-socket"],
                39  : ["EDESTADDRREQ",    "Destination address required"],
                40  : ["EMSGSIZE",        "Message too long"],
                41  : ["EPROTOTYPE",      "Protocol wrong type for socket"],
                42  : ["ENOPROTOOPT",     "Protocol not available"],
                43  : ["EPROTONOSUPPORT", "Protocol not supported"],
                44  : ["ESOCKTNOSUPPORT", "Socket type not supported"],
                45  : ["EOPNOTSUPP",      "Op not supported on transport endpoint"],
                46  : ["EPFNOSUPPORT",    "Protocol family not supported"],
                47  : ["EAFNOSUPPORT",    "Address family not supported by protocol"],
                48  : ["EADDRINUSE",      "Address already in use"],
                49  : ["EADDRNOTAVAIL",   "Cannot assign requested address"],
                50  : ["ENETDOWN",        "Network is down"],
                51  : ["ENETUNREACH",     "Network is unreachable"],
                52  : ["ENETRESET",       "Net dropped connection because of reset"],
                53  : ["ECONNABORTED",    "Software caused connection abort"],
                54  : ["ECONNRESET",      "Connection reset by peer"],
                55  : ["ENOBUFS",         "No buffer space available"],
                56  : ["EISCONN",         "Transport endpoint is already connected"],
                57  : ["ENOTCONN",        "Transport endpoint is not connected"],
                58  : ["ESHUTDOWN",       "No send after transport endpoint shutdown"],
                59  : ["ETOOMANYREFS",    "Too many references: cannot splice"],
                60  : ["ETIMEDOUT",       "Connection timed out"],
                61  : ["ECONNREFUSED",    "Connection refused"],
                62  : ["ELOOP",           "Too many symbolic links encountered"],
                63  : ["ENAMETOOLONG",    "File name too long"],
                64  : ["EHOSTDOWN",       "Host is down"],
                65  : ["EHOSTUNREACH",    "No route to host"],
                66  : ["ENOTEMPTY",       "Directory not empty"],
                67  : ["EPROCLIM",        "SUNOS: Too many processes"],
                68  : ["EUSERS",          "Too many users"],
                69  : ["EDQUOT",          "Quota exceeded"],
                70  : ["ESTALE",          "Stale file handle"],
                71  : ["EREMOTE",         "Object is remote"],
                72  : ["ENOSTR",          "Device not a stream"],
                73  : ["ETIME",           "Timer expired"],
                74  : ["ENOSR",           "Out of streams resources"],
                75  : ["ENOMSG",          "No message of desired type"],
                76  : ["EBADMSG",         "Not a data message"],
                77  : ["EIDRM",           "Identifier removed"],
                78  : ["EDEADLK",         "Resource deadlock would occur"],
                79  : ["ENOLCK",          "No record locks available"],
                80  : ["ENONET",          "Machine is not on the network"],
                81  : ["ERREMOTE",        "SunOS: Too many lvls of remote in path"],
                82  : ["ENOLINK",         "Link has been severed"],
                83  : ["EADV",            "Advertise error"],
                84  : ["ESRMNT",          "Srmount error"],
                85  : ["ECOMM",           "Communication error on send"],
                86  : ["EPROTO",          "Protocol error"],
                87  : ["EMULTIHOP",       "Multihop attempted"],
                88  : ["EDOTDOT",         "RFS specific error"],
                89  : ["EREMCHG",         "Remote address changed"],
                90  : ["ENOSYS",          "Function not implemented"],
                91  : ["ESTRPIPE",        "Streams pipe error"],
                92  : ["EOVERFLOW",       "Value too large for defined data type"],
                93  : ["EBADFD",          "File descriptor in bad state"],
                94  : ["ECHRNG",          "Channel number out of range"],
                95  : ["EL2NSYNC",        "Level 2 not synchronized"],
                96  : ["EL3HLT",          "Level 3 halted"],
                97  : ["EL3RST",          "Level 3 reset"],
                98  : ["ELNRNG",          "Link number out of range"],
                99  : ["EUNATCH",         "Protocol driver not attached"],
                100 : ["ENOCSI",          "No CSI structure available"],
                101 : ["EL2HLT",          "Level 2 halted"],
                102 : ["EBADE",           "Invalid exchange"],
                103 : ["EBADR",           "Invalid request descriptor"],
                104 : ["EXFULL",          "Exchange full"],
                105 : ["ENOANO",          "No anode"],
                106 : ["EBADRQC",         "Invalid request code"],
                107 : ["EBADSLT",         "Invalid slot"],
                108 : ["EDEADLOCK",       "File locking deadlock error"],
                109 : ["EBFONT",          "Bad font file format"],
                110 : ["ELIBEXEC",        "Cannot exec a shared library directly"],
                111 : ["ENODATA",         "No data available"],
                112 : ["ELIBBAD",         "Accessing a corrupted shared library"],
                113 : ["ENOPKG",          "Package not installed"],
                114 : ["ELIBACC",         "Can not access a needed shared library"],
                115 : ["ENOTUNIQ",        "Name not unique on network"],
                116 : ["ERESTART",        "Interrupted syscall should be restarted"],
                117 : ["EUCLEAN",         "Structure needs cleaning"],
                118 : ["ENOTNAM",         "Not a XENIX named type file"],
                119 : ["ENAVAIL",         "No XENIX semaphores available"],
                120 : ["EISNAM",          "Is a named type file"],
                121 : ["EREMOTEIO",       "Remote I/O error"],
                122 : ["EILSEQ",          "Illegal byte sequence"],
                123 : ["ELIBMAX",         "Atmpt to link in too many shared libs"],
                124 : ["ELIBSCN",         ".lib section in a.out corrupted"],
                125 : ["ENOMEDIUM",       "No medium found"],
                126 : ["EMEDIUMTYPE",     "Wrong medium type"],
                127 : ["ECANCELED",       "Operation Cancelled"],
                128 : ["ENOKEY",          "Required key not available"],
                129 : ["EKEYEXPIRED",     "Key has expired"],
                130 : ["EKEYREVOKED",     "Key has been revoked"],
                131 : ["EKEYREJECTED",    "Key was rejected by service"],
                132 : ["EOWNERDEAD",      "Owner died"],
                133 : ["ENOTRECOVERABLE", "State not recoverable"],
                134 : ["ERFKILL",         "Operation not possible due to RF-kill"],
                135 : ["EHWPOISON",       "Memory page has hardware error"],
            }

        if is_ppc():
            ERRNO_DICT[58] = ["EDEADLOCK", "File locking deadlock error"]

        return {**ERRNO_BASE_DICT, **ERRNO_DICT}

    @parse_args
    @exclude_specific_gdb_mode(mode=("wine",))
    @require_arch_set
    def do_invoke(self, args):
        ERRNO_DICT = ErrnoCommand.get_errno_dict()

        if args.all:
            self.out = []
            for val, (sym, desc) in sorted(ERRNO_DICT.items()):
                self.out.append('{:3d} (={:#4x}): {:<15s}: "{:s}"'.format(val, val, sym, desc))
            self.print_output(check_terminal_size=True)
            return

        if args.errno is None:
            if not is_alive():
                warn("No debugging session active")
                return
            # SH4 gdb drops the leading underscore of symbols, and bionic and newlib have `__errno`
            for func_name in ["__errno_location", "_errno_location", "__errno"]:
                if Symbol.resolve_address(func_name) is not None:
                    break
            else:
                func_name = "__errno_location"
            # do not stay in the call on a signal (e.g., TLS is not set yet at `starti`), nor resume other threads
            try:
                with ContextManager.gdb_parameter("unwindonsignal", "on"):
                    with ContextManager.gdb_parameter("scheduler-locking", "on", ignore_error=True):
                        val = AddressUtil.parse_address("*(int *){:s}()".format(func_name))
            except gdb.error as e:
                err("Failed to get *{:s}(): {!s}".format(func_name, e))
                return
        else:
            val = args.errno

        if val > 0xffff:
            if runtime.current_arch and runtime.current_arch.ptrsize == 4:
                val = u2i(val, 32)
            elif runtime.current_arch and runtime.current_arch.ptrsize == 8:
                # an int in a 64-bit register (e.g., $rax after `finish`) is not sign-extended
                if val < 1 << 32:
                    val = u2i(val, 32)
                else:
                    val = u2i(val)
            elif runtime.current_arch is None:
                val = u2i(val)
            else:
                err("Not supported this pointer size")
                return

        if val < 0:
            val = -val

        if val in ERRNO_DICT:
            sym, desc = ERRNO_DICT[val]
            gef_print('{:3d} (={:#4x}): {:<15s}: "{:s}"'.format(val, val, sym, desc))
        else:
            err("Could not find value in ERRNO_DICT")
        return


@register_command
class StackFrameCommand(GenericCommand):
    """Display the entire stack of the current frame."""

    _cmdline_ = "stack-frame"
    _category_ = "02-d. Process Information - Trivial Information"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):
        from gef.commands.debugging.context import DereferenceCommand

        ptrsize = runtime.current_arch.ptrsize
        try:
            frame = gdb.selected_frame()
        except (gdb.error, RuntimeError):
            # gdb.selected_frame() may error for unknown reasons (often during kernel startup).
            err("Failed to get frame information")
            return

        if not frame.older():
            reason_str = gdb.frame_stop_reason_string(frame.unwind_stop_reason())
            warn("Cannot determine frame boundary, reason: {:s}".format(reason_str))
            return

        saved_ip = frame.older().pc()
        stack_hi = int(frame.older().read_register("sp"))
        stack_lo = int(frame.read_register("sp"))
        if is_sparc64():
            stack_hi += 0x7ff
            stack_lo += 0x7ff
        results = []

        if runtime.current_arch.stack_grow_down:
            addr_lo = stack_lo
            addr_hi = stack_hi
        else:
            addr_lo = stack_hi + runtime.current_arch.ptrsize
            addr_hi = stack_lo + runtime.current_arch.ptrsize

        for offset, address in enumerate(range(addr_lo, addr_hi, ptrsize)):
            pprint_str = DereferenceCommand.pprint_dereferenced(addr_lo, offset)
            if AddressUtil.dereference(address) == saved_ip:
                pprint_str += " ($savedip)"
            results.append(pprint_str)

        if not runtime.current_arch.stack_grow_down:
            results.reverse()
            gef_print(titlify("Stack top (higher address)"))
        else:
            gef_print(titlify("Stack top (lower address)"))

        for res in results:
            gef_print(res)

        if not runtime.current_arch.stack_grow_down:
            gef_print(titlify("Stack bottom (lower address)"))
        else:
            gef_print(titlify("Stack bottom (higher address)"))
        return
