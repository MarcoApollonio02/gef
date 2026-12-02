"""GEF debugging commands (category 01-b) extracted from the monolithic gef.py.

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""
import argparse
import os
import re

import gdb

from gef.arch.ppc import PPC64
from gef.commands.base import (
    ContextManager,
    GenericCommand,
    exclude_specific_gdb_mode,
    only_if_gdb_running,
    parse_args,
    register_command,
    require_arch_set,
)
from gef.core import runtime
from gef.core.address import AddressUtil, Permission
from gef.core.cache import Cache
from gef.core.color import Color, err, gef_print, info, titlify, warn
from gef.core.config import Config
from gef.core.elf import Elf
from gef.core.events import EventHandler, EventHooking
from gef.core.instruction import Disasm, get_insn, get_insn_next
from gef.core.memory import is_valid_addr, read_int_from_memory
from gef.core.process import (
    Path,
    ProcessMap,
    is_alive,
    is_arm32,
    is_arm32_cortex_m,
    is_core_file,
    is_hppa32,
    is_ppc32,
    is_ppc64,
    is_remote_debug,
    is_x86_32,
)
from gef.core.registers import get_register
from gef.core.symbols import Symbol
from gef.core.utils import GefUtil

@register_command
class BreakRelativeVirtualAddressCommand(GenericCommand):
    """Set a breakpoint at relative offset from codebase."""

    _cmdline_ = "break-rva"
    _category_ = "01-b. Debugging Support - Breakpoint"
    _aliases_ = ["brva"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("offset", metavar="OFFSET", type=lambda x: AddressUtil.parse_address(x, signed=True),
                        help="the offset from codebase to set a breakpoint.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__()
        RelativeVirtualAddressFunction()
        return

    @parse_args
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @require_arch_set
    def do_invoke(self, args):
        if not 0 <= args.offset <= AddressUtil.get_vmem_end_mask():
            err("Invalid offset")
            return

        if is_alive() and ProcessMap.get_codebase() is None:
            err("Could not find the codebase")
            return

        try:
            gdb.execute("b *$gef_rva({:#x})".format(args.offset))
        except gdb.error as e:
            err("{}".format(e))
            return
        if not is_alive():
            info("Add delayed breakpoint to codebase+{:#x}".format(args.offset))
        return



@register_command
class MultiBreakCommand(GenericCommand):
    """Set multiple breakpoints easily."""

    _cmdline_ = "multi-break"
    _category_ = "01-b. Debugging Support - Breakpoint"

    parser = argparse.ArgumentParser(prog=_cmdline_, add_help=False)
    parser.add_argument("location", metavar="LOCATION", nargs="+",
                        help="the address(es) to set breakpoint.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "This command is intended to improve the readability of history",
        "by allowing you to set multiple breakpoints on a single line.",
    ])

    @parse_args
    def do_invoke(self, args):
        for bp in args.location:
            try:
                gdb.execute("b {:s}".format(AddressUtil.breakpoint_spec(bp)))
            except (gdb.error, ValueError) as e:
                err(str(e))
        return

@register_command
class MainBreakCommand(GenericCommand):
    """Set a breakpoint at the beginning of main with or without symbols, then continue."""

    _cmdline_ = "main-break"
    _category_ = "01-b. Debugging Support - Breakpoint"

    parser = argparse.ArgumentParser(prog=_cmdline_, add_help=False)
    _syntax_ = parser.format_help()

    def get_libc_start_main(self):
        try:
            libc_start_main = AddressUtil.parse_address("__libc_start_main")
        except gdb.error:
            libc_start_main = None
        if libc_start_main is not None:
            if is_ppc32() or is_ppc64():
                symbol = Symbol.lookup_gdb(libc_start_main)
                if symbol and symbol[0].endswith("@plt"):
                    return 0
            return libc_start_main

        ret = gdb.execute("got --no-pager --quiet __libc_start_main", to_string=True)
        ret = ret.strip()
        if not ret:
            err("Failed to resolve __libc_start_main")
            return None
        elem = Color.remove_color(ret).splitlines()[0].split()
        if elem[-1].endswith(">"):
            value = int(elem[-2], 16)
        else:
            value = int(elem[-1], 16)
        if not is_valid_addr(value):
            return 0
        return value

    def search_main(self):
        libc_start_main = self.get_libc_start_main()
        if libc_start_main is None:
            return None

        if libc_start_main == 0:
            elf = Elf.get_elf()
            if elf is None or not elf.is_valid():
                return None

            entry = elf.e_entry
            if elf.is_pie():
                codebase = ProcessMap.get_codebase()
                if codebase is None:
                    return None
                entry += codebase
            if is_arm32() or is_arm32_cortex_m():
                entry &= ~1
            if is_ppc64():
                if PPC64.is_elfv1():
                    entry = read_int_from_memory(entry)
                    if elf.is_pie() and entry < codebase:
                        entry += codebase
            bp = EntryBreakBreakpoint("*{:#x}".format(entry))
            try:
                with ContextManager.hidden_context():
                    gdb.execute("continue") # do not use c wrapper
            except gdb.error as e:
                err(str(e))
                return None
            finally:
                if bp.is_valid():
                    bp.delete()
            if not bp.hit:
                if is_alive():
                    gdb.execute("context")
                    warn("Stopped before the entry point")
                return None
            libc_start_main = self.get_libc_start_main()

        if libc_start_main is None or libc_start_main == 0:
            # something is wrong
            return None

        bp = EntryBreakBreakpoint("*{:#x}".format(libc_start_main))
        try:
            with ContextManager.hidden_context():
                gdb.execute("continue") # do not use c wrapper
        except gdb.error as e:
            err(str(e))
            return None
        finally:
            if bp.is_valid():
                bp.delete()
        if not bp.hit:
            if is_alive():
                gdb.execute("context")
                warn("Stopped before __libc_start_main")
            return None

        # get first arg when break at __libc_start_main
        _, val = runtime.current_arch.get_ith_parameter(0)
        if is_ppc32() or is_ppc64():
            if GefUtil.get_libc() != "musl":
                val = read_int_from_memory(get_register("$r8") + runtime.current_arch.ptrsize)
        if is_x86_32():
            try:
                insn = get_insn(val)
            except gdb.error:
                insn = None
            if insn is not None and insn.mnemonic == "jmp" and len(insn.operands) == 1:
                try:
                    target = AddressUtil.parse_address(insn.operands[0])
                    section = ProcessMap.lookup(val).section
                    if section is not None and ProcessMap.lookup(target).section is section:
                        val = target
                except (gdb.error, ValueError):
                    pass
        if is_ppc64():
            if PPC64.is_elfv1():
                val = read_int_from_memory(val)
        elif is_hppa32():
            if val & 2:
                val = read_int_from_memory(val & ~3)
        elif is_arm32() or is_arm32_cortex_m():
            val &= ~1
        return val

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("core", "qemu-system", "kgdb", "vmware", "wine"))
    def do_invoke(self, args):
        try:
            main_address = AddressUtil.parse_address("main")
        except gdb.error:
            main_address = None

        if main_address is not None and gdb.newest_frame().pc() == main_address:
            info("Already at main")
            return

        startup_functions = ("__libc_start_call_main", "__libc_start_main", "__libc_start_main_impl")
        try:
            frame = gdb.newest_frame()
            while frame:
                caller = frame.older()
                if frame.name() == "main":
                    break
                if frame.name() not in startup_functions and caller is not None:
                    if caller.name() in startup_functions:
                        break
                frame = caller
        except gdb.error:
            frame = None
        if frame is not None:
            info("Already in main")
            return

        if main_address is None:
            main_address = self.search_main()

        if main_address is None:
            err("Failed to set a breakpoint to main")
            return

        bp = EntryBreakBreakpoint("*{:#x}".format(main_address))
        try:
            with ContextManager.hidden_context():
                gdb.execute("continue") # do not use c wrapper
        except gdb.error as e:
            if bp.is_valid():
                bp.delete()
            err(str(e))
            return
        if not bp.hit:
            if is_alive():
                gdb.execute("context")
                warn("Stopped before main; temporary breakpoint remains at {:#x}".format(main_address))
                return
            if bp.is_valid():
                bp.delete()
            err("Did not reach main")
            return
        if bp.is_valid():
            bp.delete()
        gdb.execute("context")
        return

@register_command
class LoadBreakCommand(GenericCommand):
    """Break if something is loaded (wrapper of `set stop-on-solib-events 1`)."""

    _cmdline_ = "load-break"
    _category_ = "01-b. Debugging Support - Breakpoint"
    _repeat_ = True

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("core",))
    def do_invoke(self, args):
        if gdb.parameter("stop-on-solib-events"):
            err("stop-on-solib-events is already 1")
            return

        before = gdb.execute("vmmap --quiet --no-pager", to_string=True)
        with ContextManager.gdb_parameter("stop-on-solib-events", "1"):
            gdb.execute("continue")

        if not is_alive():
            return

        after = gdb.execute("vmmap --quiet --no-pager", to_string=True)

        import difflib
        res = difflib.ndiff(before.splitlines(), after.splitlines())
        res = [line for line in res if line.startswith(("+", "-"))]
        if res:
            gef_print(titlify("Memory map diff"))
            gef_print("\n".join(res))
        return

class EntryBreakBreakpoint(gdb.Breakpoint):
    """Breakpoint used internally to stop execution at the most convenient entry point."""

    def __init__(self, location):
        super().__init__(location, gdb.BP_BREAKPOINT, internal=True, temporary=True)
        self.silent = True
        self.hit = False
        return

    def stop(self):
        self.hit = True
        EventHandler.__gef_check_disabled_bp__ = True
        self.enabled = False
        Cache.reset_gef_caches()
        return True

@register_command
class EntryBreakCommand(GenericCommand):
    """Run the program (kill it first if running) and stop at the best entry point."""

    _cmdline_ = "entry-break"
    _category_ = "01-b. Debugging Support - Breakpoint"
    _aliases_ = ["start"]

    parser = argparse.ArgumentParser(prog=_cmdline_, add_help=False)
    parser.add_argument("args", metavar="ARGS", nargs="*",
                        help="the arguments passed to `run` as is (e.g., redirections and wildcards).")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "If the program is running, it is killed and started again.",
        "It stops at the first symbol of entry_break.entrypoint_symbols found in the code of the main ELF,",
        "or at the ELF entry point (after ld.so maps a PIE).",
    ])

    def __init__(self, *args, **kwargs):
        super().__init__(complete=gdb.COMPLETE_FILENAME)
        self.add_setting(
            "entrypoint_symbols",
            " ".join([
                "main", # glibc
                "__libc_start_main", # glibc
                "__uClibc_main", # uClibc
                "_start", # glibc
                "__start", # used by MIPS
                "'main.main'", # Golang
                "'start._start'", # zig
            ]),
            "Possible symbols for entry points",
        )
        return

    @staticmethod
    def stop_callback(event):
        from gef.commands.debugging.context import ContextCommand
        ContextCommand.unhide_context()

        # get section
        fpath = Path.get_filepath()
        executable_section = ProcessMap.process_lookup_path(fpath, perm_mask=Permission.EXECUTE)

        if executable_section is None:
            # for context.disable_vmmap
            next_insn = get_insn_next(runtime.current_arch.pc)
            info("Breaking at: {:#x}".format(next_insn.address))
            EntryBreakBreakpoint("*{:#x}".format(next_insn.address))
        elif executable_section.page_start <= runtime.current_arch.pc < executable_section.page_end:
            # already stopped around entry point.
            # However, it automatically resumes execution, so we need a breakpoint.
            next_insn = get_insn_next(runtime.current_arch.pc)
            info("Breaking at: {:#x}".format(next_insn.address))
            EntryBreakBreakpoint("*{:#x}".format(next_insn.address))
        else:
            # stopped in ld, so continue to entry-point.
            base_address = ProcessMap.process_lookup_path(fpath).page_start
            entry_address = base_address + Elf.get_elf(fpath).e_entry
            info("Breaking at entry-point: {:#x}".format(entry_address))
            EntryBreakBreakpoint("*{:#x}".format(entry_address))

        # automatically continue
        return

    def run(self):
        try:
            gdb.execute("run {:s}".format(self.command_args))
        except gdb.error as e:
            err(str(e))
        if not is_alive():
            for bp in gdb.breakpoints():
                if isinstance(bp, EntryBreakBreakpoint) and not bp.hit:
                    bp.delete()
        return

    # Need not @parse_args because argparse can't stop interpreting argument for start.
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    def do_invoke(self, argv):
        if is_alive() and is_remote_debug():
            err("Unsupported gdb mode")
            return

        fpath = Path.get_filepath()
        if fpath is None:
            warn("No executable to debug, use `file` to load a binary")
            return

        if not os.access(fpath, os.X_OK):
            warn("The file {!r} is not executable".format(fpath))
            return

        elf = Elf.get_elf(fpath)
        if elf is None or not elf.is_valid():
            warn("Invalid ELF")
            return

        # use symbol if loaded
        if is_alive() and not is_core_file():
            gdb.execute("kill", to_string=True)

        entrypoints = Config.get("entry_break.entrypoint_symbols").split()
        for sym in entrypoints:
            try:
                value = AddressUtil.parse_address(sym)
            except gdb.error:
                continue

            where = gdb.execute("info symbol {:#x}".format(value), to_string=True).strip()
            section = re.search(r" in section (\S+)(?: of (.+))?$", where)
            if section is None:
                continue
            section_name, objfile_name = section.groups()
            if objfile_name is not None and objfile_name != gdb.current_progspace().filename:
                continue
            if section_name.startswith(".plt"):
                continue

            info("Breaking at {:s}".format(sym))
            EntryBreakBreakpoint(sym)
            self.run()
            return

        # no symbols. use elf entry point
        # non-PIE
        if not elf.is_pie():
            entry = elf.e_entry
            info("Breaking at entry-point: {:#x}".format(entry))
            EntryBreakBreakpoint("*{:#x}".format(entry))
            self.run()
            return

        # PIE
        warn("PIC binary detected, retrieving text base address")
        # Some ELF does not use ld. (e.g., ELF built by zig)
        # So use gef_on_new_hook (use gdb.events.new_objfile internally),
        # instead of `set stop-on-solib-events 1` because shared object are never loaded.
        # At least gdb 10.1 (Ubuntu 18.04) supports gdb.events.new_objfile.
        with ContextManager.hidden_context(), \
                EventHooking.temporary("new_objfile", EntryBreakCommand.stop_callback, once=True):
            self.run()
        return

class CommandBreakBreakpoint(gdb.Breakpoint):
    """Breakpoint which executes user-defined command silently and continues."""

    def __init__(self, loc, cmd):
        super().__init__(AddressUtil.breakpoint_spec(loc), gdb.BP_BREAKPOINT, internal=False, temporary=False)
        self.cmd = cmd
        return

    def stop(self):
        Cache.reset_gef_caches()
        gdb.execute(self.cmd)
        return False

@register_command
class CommandBreakCommand(GenericCommand):
    """Set a breakpoint which executes user-defined command silently and continues, if hit."""

    _cmdline_ = "command-break"
    _category_ = "01-b. Debugging Support - Breakpoint"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", nargs="?",
                        help="the address to set a breakpoint. (default: current_arch.pc)")
    parser.add_argument("command", metavar="COMMAND", type=str, help="the command executed when the breakpoint is hit.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        '{0:s} 0x55555555aab9 "hexdump -n $sp+0x120"',
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "If COMMAND fails, it stops at the breakpoint instead of continuing.",
        "COMMAND is executed while GDB decides whether to stop, so it cannot resume the target.",
        "Commands that resume it (e.g., `stepi`, `continue`) fail, and calling a function of it",
        "(e.g., `call getpid()`, `print strlen($rdi)`) may hang GDB. Use `commands` of GDB for them.",
    ])

    @parse_args
    def do_invoke(self, args):
        location = args.location
        if location is None:
            if runtime.current_arch:
                location = runtime.current_arch.pc
            else:
                location = None
        if location is None:
            err("Specify a location")
            return
        CommandBreakBreakpoint(location, args.command)
        return

class RegisterDumpBreakBreakpoint(gdb.Breakpoint):
    """Breakpoint which dumps registers silently and continues."""

    def __init__(self, loc, tag, regs):
        super().__init__(AddressUtil.breakpoint_spec(loc), gdb.BP_BREAKPOINT, internal=False, temporary=False)
        self.tag = tag
        self.regs = regs
        return

    def stop(self):
        Cache.reset_gef_caches()
        out = []
        for r in self.regs:
            try:
                value = gdb.parse_and_eval("$" + r.lstrip("$"))
            except gdb.error:
                continue
            if value.type.code == gdb.TYPE_CODE_VOID:
                continue
            if value.type.strip_typedefs().code == gdb.TYPE_CODE_FLT:
                v = None
            else:
                v = get_register(r)
            if v is None:
                text = value.format_string(pretty_structs=False, pretty_arrays=False, array_indexes=False)
                out.append("{:s}={:s}".format(r, text))
            else:
                out.append("{:s}={:#x}".format(r, v))

        if not out:
            warn("No requested registers could be read: {:s}".format(", ".join(self.regs)))
            return False

        pc = runtime.current_arch.pc
        if is_arm32() or is_arm32_cortex_m():
            pc &= ~1
        colored_addr = Color.colorify_hex(pc, "bold yellow")
        if self.tag:
            tag = "{:s}: ".format(self.tag)
        else:
            tag = ""
        gef_print("{:s}: {:s}{:s}".format(colored_addr, tag, ", ".join(out)))
        return False

@register_command
class RegisterDumpBreakCommand(GenericCommand):
    """Set a breakpoint which dumps registers silently and continues, if hit."""

    _cmdline_ = "regdump-break"
    _category_ = "01-b. Debugging Support - Breakpoint"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", nargs="?",
                        help="the address to set a breakpoint. (default: current_arch.pc)")
    parser.add_argument("-t", "--tag", help="the tag printed when the breakpoint is hit.")
    parser.add_argument("-r", "--regs", action="append", help="the register name dumped when the breakpoint is hit.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0x55555555aab9 -r rax",
        '{0:s} 0x55555555aab9 -t "state changed" -r rax',
    ]).format(_cmdline_)

    @parse_args
    @require_arch_set
    def do_invoke(self, args):
        if not args.regs:
            self.usage()
            return
        if is_alive():
            for r in args.regs:
                try:
                    value = gdb.parse_and_eval("$" + r.lstrip("$"))
                except gdb.error:
                    value = None
                if value is None or value.type.code == gdb.TYPE_CODE_VOID:
                    err("Invalid register name: {:s}".format(r))
                    return
        location = args.location
        if location is None:
            location = runtime.current_arch.pc
        if location is None:
            err("Specify a location")
            return
        RegisterDumpBreakBreakpoint(location, args.tag, args.regs)
        return

class TakenOrNotBreakpoint(gdb.Breakpoint):
    """Breakpoint which stops only if the branch is taken (or not taken)."""

    def __init__(self, loc, taken, is_hwbp):
        if is_hwbp:
            bp_type = gdb.BP_HARDWARE_BREAKPOINT
        else:
            bp_type = gdb.BP_BREAKPOINT
        super().__init__(AddressUtil.breakpoint_spec(loc), bp_type, internal=False)
        self.taken = taken
        return

    def stop(self):
        Cache.reset_gef_caches()
        insn = get_insn()
        pc = runtime.current_arch.pc

        if is_arm32() or is_arm32_cortex_m():
            pc &= ~1
            if insn.mnemonic.startswith("it") and self.location.startswith("*"):
                requested = int(self.location[1:], 16) & ~1
                for x in Disasm.gef_disassemble(insn.address, 5):
                    if (x.address & ~1) == requested:
                        insn, pc = x, requested
                        break

        if not runtime.current_arch.is_conditional_branch(insn):
            warn("Breakpoint at {:#x} is not a conditional branch".format(pc))
            return True

        taken, reason = runtime.current_arch.is_branch_taken(insn)
        if taken is None:
            warn("Could not determine branch condition: {:s}".format(reason))
            return True
        if self.taken:
            return taken
        else:
            return not taken

@register_command
class BreakIfTakenCommand(GenericCommand):
    """Set a breakpoint which breaks if branch is taken."""

    _cmdline_ = "break-if-taken"
    _category_ = "01-b. Debugging Support - Breakpoint"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION",
                        help="the address to set a breakpoint.")
    parser.add_argument("--hw", action="store_true", help="use hardware breakpoint.")
    _syntax_ = parser.format_help()

    @parse_args
    @require_arch_set
    def do_invoke(self, args):
        try:
            TakenOrNotBreakpoint(args.location, True, args.hw)
        except gdb.error as e:
            err(str(e))
        return

@register_command
class BreakIfNotTakenCommand(GenericCommand):
    """Set a breakpoint which breaks if branch is not taken."""

    _cmdline_ = "break-if-not-taken"
    _category_ = "01-b. Debugging Support - Breakpoint"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION",
                        help="the address to set a breakpoint.")
    parser.add_argument("--hw", action="store_true", help="use hardware breakpoint.")
    _syntax_ = parser.format_help()

    @parse_args
    @require_arch_set
    def do_invoke(self, args):
        try:
            TakenOrNotBreakpoint(args.location, False, args.hw)
        except gdb.error as e:
            err(str(e))
        return


class RelativeVirtualAddressFunction(gdb.Function):
    """Resolve an offset from the current codebase."""

    def __init__(self):
        super().__init__("gef_rva")
        return

    def invoke(self, offset): # noqa: V105
        if is_alive():
            codebase = ProcessMap.get_codebase()
        else:
            codebase = 0
        if codebase is None:
            raise gdb.GdbError("Could not find the codebase")
        return (codebase + int(offset)) & AddressUtil.get_vmem_end_mask()
