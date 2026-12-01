"""GEF memory commands (category 03-d) extracted from the monolithic gef.py.

Memory patch/write commands: the `patch` family, `memory set/copy/swap/insert`,
and `stub` (with its `StubBreakpoint` helper).

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""

import argparse
import codecs
import contextlib
import functools
import re
import struct
import sys

import gdb

from gef.arch.mips import MIPS
from gef.arch.sparc import SPARC
from gef.commands.base import (
    BufferingOutput,
    ContextManager,
    GenericCommand,
    exclude_specific_gdb_mode,
    only_if_gdb_running,
    parse_args,
    register_command,
    require_arch_set,
)
from gef.core import runtime
from gef.core.address import AddressUtil, Endian
from gef.core.color import Color, err, gef_print, info, ok, titlify, warn
from gef.core.elf import Elf
from gef.core.kernel import Kernel
from gef.core.memory import read_memory, write_memory
from gef.core.pagewalk import PageTable
from gef.core.registers import get_register
from gef.core.process import (
    is_arc32,
    is_arc64,
    get_arch,
    get_pagesize,
    is_alive,
    is_arm32,
    is_arm32_cortex_m,
    is_microblaze,
    is_qemu_system,
    is_riscv,
    is_rr,
    is_xtensa,
    ProcessMap,
)
from gef.core.qemu import QemuMonitor, read_physmem, write_physmem
from gef.core.symbols import Symbol
from gef.core.utils import GefUtil

class StubBreakpoint(gdb.Breakpoint):
    """Create a breakpoint to permanently disable a call (fork/alarm/signal/etc.)."""

    def __init__(self, func, retval):
        super().__init__(func, gdb.BP_BREAKPOINT, internal=False)
        self.func = func
        self.retval = retval

        m = "All calls to '{:s}' will be skipped".format(self.func)
        if self.retval is not None:
            m += " (with return value set to {:#x})".format(self.retval)
        info(m)
        return

    def stop(self):
        # Another stub at the same address may have already returned, and `return` here returns from the caller.
        # The addresses are unknown for a symbol before gdb 13, but do_invoke does not stub the same symbol twice.
        addresses = GefUtil.get_breakpoint_addresses(self)
        if addresses and get_register("$pc") not in addresses:
            return False

        m = "Ignoring call to '{:s}' ".format(self.func)
        if self.retval is None:
            gdb.execute("return")
        else:
            m += "(setting return value to {:#x})".format(self.retval)
            if runtime.current_arch.ptrsize == 8 or self.retval > 0xffff_ffff:
                ret_type = "unsigned long long"
            else:
                ret_type = "unsigned int"
            gdb.execute("return ({:s}){:#x}".format(ret_type, self.retval))
        ok(m)
        return False


@register_command
class StubCommand(GenericCommand):
    """Stub out the specified function to skip it. (e.g., fork)"""

    _cmdline_ = "stub"
    _category_ = "03-d. Memory - Patch"
    _aliases_ = ["deactivate"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-r", "--retval", type=AddressUtil.parse_address, default=0,
                        help="the return value from stub. (default: %(default)s)")
    parser.add_argument("location", metavar="LOCATION",
                        help="address/symbol to stub out.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -r 0 fork",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        # A symbol is passed as is, so gdb places the breakpoint after the prologue.
        # Then it also stops the calls to the local entry of PPC64 ELFv2, which skip the TOC setup.
        try:
            loc = AddressUtil.breakpoint_spec(args.location)
        except (gdb.error, ValueError):
            err("Invalid address")
            return

        # A second stub at the same address would `return` again from the caller, so update the existing one.
        if loc.startswith("*"):
            address = int(loc[1:], 16)
        else:
            address = None
        for bp in gdb.breakpoints():
            if not isinstance(bp, StubBreakpoint):
                continue
            if bp.func != loc and address not in GefUtil.get_breakpoint_addresses(bp):
                continue
            bp.retval = args.retval
            info("The return value of '{:s}' is updated to {:#x}".format(bp.func, bp.retval))
            return

        StubBreakpoint(loc, args.retval)
        return


@register_command
class PatchCommand(GenericCommand):
    """The base command to write specified values to the specified address."""

    _cmdline_ = "patch"
    _category_ = "03-d. Memory - Patch"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    if (sys.version_info.major, sys.version_info.minor) >= (3, 7):
        subparsers = parser.add_subparsers(title="command", dest="command", required=True)
    else:
        subparsers = parser.add_subparsers(title="command")
    subparsers.add_parser("byte")
    subparsers.add_parser("word")
    subparsers.add_parser("dword")
    subparsers.add_parser("qword")
    subparsers.add_parser("string")
    subparsers.add_parser("hex")
    subparsers.add_parser("pattern")
    subparsers.add_parser("nop")
    subparsers.add_parser("inf")
    subparsers.add_parser("trap")
    subparsers.add_parser("ret")
    subparsers.add_parser("syscall")
    subparsers.add_parser("range-replace")
    subparsers.add_parser("history")
    subparsers.add_parser("revert")
    subparsers.add_parser("undo")
    subparsers.add_parser("redo")
    _syntax_ = parser.format_help()

    patch_history = [] # [ [patch1a, patch1b], [patch2a], ...]
    redo_history = []
    history_epochs = {}

    def __init__(self, *args, **kwargs):
        prefix = kwargs.get("prefix", True)
        complete = kwargs.get("complete", gdb.COMPLETE_NONE)
        super().__init__(prefix=prefix, complete=complete)
        self.format = None
        return

    @staticmethod
    def history_context():
        inferior = gdb.selected_inferior()
        return (
            inferior, inferior.pid, getattr(inferior, "connection_num", None),
            PatchCommand.history_epochs.get(inferior.num, 0)
        )

    @staticmethod
    def get_history(redo=False):
        context = PatchCommand.history_context()
        if redo:
            history = PatchCommand.redo_history
        else:
            history = PatchCommand.patch_history
        return [hist for hist in history if hist[0].context == context]

    @staticmethod
    def clear_redo_history():
        context = PatchCommand.history_context()
        PatchCommand.redo_history[:] = [hist for hist in PatchCommand.redo_history if hist[0].context != context]
        return

    @staticmethod
    def invalidate_history(inferior=None, connection_num=None, progspace=None):
        if inferior is not None:
            inferiors = [inferior]
        else:
            inferiors = gdb.inferiors()
        for target in inferiors:
            if connection_num is not None and getattr(target, "connection_num", None) != connection_num:
                continue
            if progspace is not None and target.progspace != progspace:
                continue
            PatchCommand.history_epochs[target.num] = PatchCommand.history_epochs.get(target.num, 0) + 1
        for history in (PatchCommand.patch_history, PatchCommand.redo_history):
            history[:] = [
                hist for hist in history
                if hist[0].context[0].is_valid()
                and hist[0].context[3] == PatchCommand.history_epochs.get(hist[0].context[0].num, 0)
                and (connection_num is None or hist[0].context[2] != connection_num)
            ]
        return

    def get_patch_insn(self, addr, name):
        big_endian = Endian.is_big_endian()
        mode = getattr(self.args, "mode", None)
        if is_arm32() or is_arm32_cortex_m():
            if mode is None:
                if is_arm32_cortex_m() or addr & 1:
                    mode = "thumb"
                elif not self.args.phys and addr == (runtime.current_arch.pc & ~1):
                    if runtime.current_arch.is_thumb():
                        mode = "thumb"
                    else:
                        mode = "arm"
                else:
                    raise gdb.error("Cannot determine target instruction mode; specify --mode arm or --mode thumb")
            if mode == "arm" and (is_arm32_cortex_m() or addr & 1):
                raise gdb.error("ARM mode conflicts with the Thumb target")
            addr &= ~1
            interworking = getattr(self.args, "interworking", None)
            if name == "ret" and mode == "thumb" and interworking is False:
                raise gdb.error("--no-interworking is only supported for ARM mode returns")
            insn = runtime.current_arch.get_mode_insn(name, mode == "thumb", interworking=interworking)
            if insn is None and name == "ret":
                raise gdb.error("Cannot determine ARM BX support; specify --interworking or --no-interworking")
            if big_endian:
                elf = Elf.get_elf()
            else:
                elf = None
            if elf and elf.is_valid() and elf.e_flags & 0x00800000: # EF_ARM_BE8
                big_endian = False
        else:
            if mode is not None:
                raise gdb.error("--mode is only supported on ARM32")
            insn = getattr(runtime.current_arch, name + "_insn")
        if insn is None:
            raise gdb.error("This command is not supported on this architecture")
        if big_endian:
            return addr, insn[::-1]
        else:
            return addr, insn

    class PatchInfo:
        def __init__(self, addr, data, length=None, phys=None, tag=None):
            if not isinstance(addr, int):
                raise ValueError
            self.addr = addr

            if not isinstance(data, bytes):
                raise ValueError
            self.data = data

            if length is None:
                self.length = len(self.data)
            else:
                self.length = length

            self.phys = phys
            self.context = PatchCommand.history_context()
            self.space = self.get_space()

            # tag: A key to group multiple patches together
            if tag is None:
                self.tag = PatchCommand.PatchInfo.get_unique_tag()
            else:
                self.tag = tag
            return

        def __repr__(self):
            if isinstance(self.tag, int):
                tag = hex(self.tag)
            else:
                tag = self.tag
            return '<{:s}.{:s} object at {:#x}, addr={:#x}, data={}, length={:#x}, phys={}, tag={}>'.format(
                self.__module__, self.__class__.__name__, id(self),
                self.addr, self.data, self.length, self.phys,
                tag,
            )

        @staticmethod
        def get_unique_tag():
            import random
            tags = PatchCommand.PatchInfo.get_tag_set()
            while True:
                v = random.randint(1, 0xffff_ffff)
                if v not in tags:
                    break
            return v

        @staticmethod
        def get_tag_set():
            return {x[0].tag for x in PatchCommand.patch_history + PatchCommand.redo_history}

        @staticmethod
        def format_bytes(data):
            s = " ".join(["{:02x}".format(x) for x in data[:0x10]])
            if len(data) > 0x10:
                s += " ..."
            return s

        def format_addr(self):
            # a physical address has no symbol, and it may be above the target width (e.g., ARM32 LPAE)
            if self.phys:
                return "{:#0{:d}x}".format(self.addr, runtime.current_arch.ptrsize * 2 + 2)
            return Symbol.format(self.addr, show_address=True)

        def a(self):
            return self.format_bytes(self.after_data)

        def b(self):
            return self.format_bytes(self.before_data)

        def get_space(self):
            """Return the physical address that the virtual address is translated to now."""
            # In qemu-system, the stub translates a virtual address by the page table of a cpu.
            # So after a context switch or `thread N`, the same address may point to another process.
            if self.phys:
                return None
            if not is_qemu_system():
                return None
            try:
                # write_memory() uses the cpu of the selected thread (see MemoryCache.is_other_cpu_selected)
                res = PageTable.execute_monitor("gva2gpa {:#x}".format(self.addr))
            except gdb.error:
                return None
            r = re.search(r"gpa: (0x[0-9a-fA-F]+|0)\b", res)
            if r:
                return int(r.group(1), 16)
            return None

        def read(self, safe=False):
            if not self.phys:
                return read_memory(self.addr, self.length, safe=safe)
            # read_physmem also reaches an address above the target width (e.g., 4GiB on ARM32 LPAE)
            data = read_physmem(self.addr, self.length)
            if data is None and not safe:
                raise gdb.MemoryError("Cannot access physical memory at {:#x}".format(self.addr))
            return data

        def write(self, data):
            if not self.phys:
                write_memory(self.addr, data)
                return
            if write_physmem(self.addr, data) is None:
                raise gdb.MemoryError("Cannot write physical memory at {:#x}".format(self.addr))
            return

        def recover_failed_patch(self, redo):
            changed = self.read(safe=True)
            if changed != self.before_data:
                try:
                    self.write(self.before_data)
                except Exception:
                    pass

            remaining = self.read(safe=True)
            if remaining is None:
                warn("Patch failed; memory could not be checked after rollback")
                return
            if remaining == self.before_data:
                return

            differences = bytes(before != after for before, after in zip(self.before_data, remaining))
            for match in re.finditer(b"\x01+", differences):
                start, end = match.span()
                partial = PatchCommand.PatchInfo(
                    self.addr + start, remaining[start:end], phys=self.phys, tag=self.tag,
                )
                partial.before_data = self.before_data[start:end]
                partial.after_data = remaining[start:end]
                partial.insert_history()
            if redo:
                self.remove_history(redo=True)
            else:
                PatchCommand.clear_redo_history()
            warn("Patch failed; remaining changed bytes were added to patch history")
            return

        def patch(self, silent=False, redo=False):
            if self.length < 0:
                raise ValueError("Patch length must not be negative")
            if self.length == 0:
                return
            if self.context != PatchCommand.history_context():
                raise gdb.error("Patch belongs to a different inferior or execution")
            if redo:
                if self.space != self.get_space():
                    raise gdb.error("Patch belongs to a different address space")
            if self.phys:
                target_mode = "phys"
            else:
                target_mode = "virt"
            with QemuMonitor.use_mmu_mode(target_mode) as available:
                # read_physmem and write_physmem also work without the physical mode (before qemu 4.1.0)
                if not available and not self.phys:
                    raise gdb.error("Could not select {:s} memory mode".format(target_mode))
                current = self.read()
                if redo:
                    if current != self.before_data:
                        warn("Memory at {:#x} was changed after the undo".format(self.addr))
                    data = self.after_data
                else:
                    data = self.data
                # the next undo restores the memory just before this write
                self.before_data = current
                try:
                    self.write(data)
                except Exception:
                    self.recover_failed_patch(redo)
                    raise
                if not redo:
                    self.after_data = self.data
                self.insert_history()
                if redo:
                    self.remove_history(redo=True)
                else:
                    PatchCommand.clear_redo_history()
                self.after_data = self.read()

            # print
            if not silent:
                ok("Patch success: {:s}: {:s} -> {:s}".format(self.format_addr(), self.b(), self.a()))

            return

        def insert_history(self, redo=False):
            if redo:
                history = PatchCommand.redo_history
            else:
                history = PatchCommand.patch_history
            for hist in history:
                if hist[0].tag == self.tag and hist[0].context == self.context:
                    if redo:
                        hist.insert(0, self)
                    else:
                        hist.append(self)
                    break
            else:
                history.insert(0, [self])
            return

        def revert(self, silent=False, undo=False):
            if self.context != PatchCommand.history_context():
                raise gdb.error("Patch belongs to a different inferior or execution")
            if self.space != self.get_space():
                raise gdb.error("Patch belongs to a different address space")
            if self.phys:
                target_mode = "phys"
            else:
                target_mode = "virt"
            with QemuMonitor.use_mmu_mode(target_mode) as available:
                # read_physmem and write_physmem also work without the physical mode (before qemu 4.1.0)
                if not available and not self.phys:
                    raise gdb.error("Could not select {:s} memory mode".format(target_mode))
                current = self.read()
                if current != self.after_data:
                    warn("Memory at {:#x} was changed after the patch".format(self.addr))
                self.write(self.before_data)
                self.remove_history()
                if undo:
                    self.insert_history(redo=True)
                else:
                    PatchCommand.clear_redo_history()

            # print
            if not silent:
                ok("Revert success: {:s}: {:s} -> {:s}".format(self.format_addr(), self.format_bytes(current), self.b()))

            return

        def remove_history(self, redo=False):
            if redo:
                history = PatchCommand.redo_history
            else:
                history = PatchCommand.patch_history
            for i, hist in enumerate(history):
                if hist[0].tag == self.tag and hist[0].context == self.context:
                    hist.remove(self)
                    if not hist:
                        history.pop(i)
                    break
            return

        @staticmethod
        def revert_to_tag(tag, silent=False):
            history = PatchCommand.get_history()
            if tag not in {hist[0].tag for hist in history}:
                err("Tag not found")
                return
            for hist in history:
                hist_tag = hist[0].tag
                for patch_info in reversed(hist[:]):
                    try:
                        patch_info.revert(silent)
                    except Exception as e:
                        err(e)
                        return
                if tag == hist_tag:
                    break
            return

    # for qword, dword, word, byte sub-commands
    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("rr",))
    def do_invoke(self, args):
        SUPPORTED_SIZES = {
            "qword": (8, "Q"),
            "dword": (4, "L"),
            "word": (2, "H"),
            "byte": (1, "B"),
        }
        if self.format not in SUPPORTED_SIZES:
            self.usage()
            return

        if args.phys:
            if not is_qemu_system():
                err("Unsupported in this gdb mode.")
                return

        addr = args.location
        size, fcode = SUPPORTED_SIZES[self.format]

        d = Endian.arrow_str(reverse=args.endian_reverse)

        try:
            values = []
            for value in args.values:
                # parse_address(signed=False) truncates an expression to the pointer width (e.g., a qword of a 32-bit target)
                number = AddressUtil.parse_address(value, signed=True)
                if not AddressUtil.fits_width(number, size * 8):
                    raise ValueError("{:s} value out of range: {:s}".format(self.format.upper(), value))
                values.append(struct.pack(d + fcode, number & ((1 << size * 8) - 1)))
        except Exception as e:
            err(e)
            return

        tag = PatchCommand.PatchInfo.get_unique_tag()
        for vstr in values:
            try:
                self.PatchInfo(addr, vstr, size, phys=args.phys, tag=tag).patch()
            except Exception as e:
                err(e)
                return
            addr += size
        return


@register_command
class PatchQwordCommand(PatchCommand):
    """Write specified QWORD to the specified address."""

    _cmdline_ = "patch qword"
    _category_ = "03-d. Memory - Patch"
    _aliases_ = ["patch q"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-e", dest="endian_reverse", action="store_true", help="reverse endian.")
    parser.add_argument("--phys", action="store_true",
                        help="treat LOCATION as a physical address (qemu-system only).")
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address,
                        help="the memory address to patch.")
    parser.add_argument("values", metavar="QWORD", nargs="+", help="the value to patch.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}    $rip 0x4142434445464748  # write `HGFEDCBA` to [rip]",
        "{0:s} -e $rip 0x4142434445464748  # write `ABCDEFGH` to [rip]",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        self.format = "qword"
        return


@register_command
class PatchDwordCommand(PatchCommand):
    """Write specified DWORD to the specified address."""

    _cmdline_ = "patch dword"
    _category_ = "03-d. Memory - Patch"
    _aliases_ = ["patch d"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-e", dest="endian_reverse", action="store_true", help="reverse endian.")
    parser.add_argument("--phys", action="store_true",
                        help="treat LOCATION as a physical address (qemu-system only).")
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address,
                        help="the memory address to patch.")
    parser.add_argument("values", metavar="DWORD", nargs="+", help="the value to patch.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}    $rip 0x41424344  # write `DCBA` to [rip]",
        "{0:s} -e $rip 0x41424344  # write `ABCD` to [rip]",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        self.format = "dword"
        return


@register_command
class PatchWordCommand(PatchCommand):
    """Write specified WORD to the specified address."""

    _cmdline_ = "patch word"
    _category_ = "03-d. Memory - Patch"
    _aliases_ = ["patch w"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-e", dest="endian_reverse", action="store_true", help="reverse endian.")
    parser.add_argument("--phys", action="store_true",
                        help="treat LOCATION as a physical address (qemu-system only).")
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address,
                        help="the memory address to patch.")
    parser.add_argument("values", metavar="WORD", nargs="+", help="the value to patch.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}    $rip 0x4142  # write `BA` to [rip]",
        "{0:s} -e $rip 0x4142  # write `AB` to [rip]",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        self.format = "word"
        return


@register_command
class PatchByteCommand(PatchCommand):
    """Write specified BYTE to the specified address."""

    _cmdline_ = "patch byte"
    _category_ = "03-d. Memory - Patch"
    _aliases_ = ["patch b"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-e", dest="endian_reverse", action="store_true", help="reverse endian.")
    parser.add_argument("--phys", action="store_true",
                        help="treat LOCATION as a physical address (qemu-system only).")
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address,
                        help="the memory address to patch.")
    parser.add_argument("values", metavar="BYTE", nargs="+", help="the value to patch.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}    $rip 0x41 0x41 0x41 0x41 0x41",
        "{0:s} -e $rip 0x41 0x41 0x41 0x41 0x41  # -e is ignored",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        self.format = "byte"
        return


@register_command
class PatchStringCommand(PatchCommand):
    """Write specified string to the specified memory address."""

    _cmdline_ = "patch string"
    _category_ = "03-d. Memory - Patch"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--phys", action="store_true",
                        help="treat LOCATION as a physical address (qemu-system only).")
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address,
                        help="the memory address to patch.")
    parser.add_argument("vstr", metavar='"double backslash-escaped string"',
                        type=lambda x: codecs.escape_decode(x)[0], help="the string to write to memory.")
    parser.add_argument("length", metavar="LENGTH", nargs="?", type=AddressUtil.parse_address,
                        help="the number of bytes to patch, repeating or truncating the input. (default: the input length)")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        '{0:s} $sp "AAAABBBB"',
        '{0:s} $sp "\\\\x41\\\\x41\\\\x41\\\\x41\\\\x42\\\\x42\\\\x42\\\\x42"',
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("rr",))
    def do_invoke(self, args):
        if args.phys:
            if not is_qemu_system():
                err("Unsupported in this gdb mode.")
                return

        if args.length is not None:
            if args.length < 0:
                err("LENGTH must not be negative")
                return
            if args.length == 0:
                return
            if not args.vstr:
                err("Cannot repeat empty input")
                return
            vstr = (args.vstr * ((args.length + len(args.vstr) - 1) // len(args.vstr)))[:args.length]
        else:
            vstr = args.vstr

        try:
            self.PatchInfo(args.location, vstr, phys=args.phys).patch()
        except Exception as e:
            err(e)
        return


@register_command
class PatchHexCommand(PatchCommand):
    """Write specified hex string to the specified address."""

    _cmdline_ = "patch hex"
    _category_ = "03-d. Memory - Patch"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--phys", action="store_true",
                        help="treat LOCATION as a physical address (qemu-system only).")
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address,
                        help="the memory address to patch.")
    parser.add_argument("hstr", metavar='"hex-string"', type=lambda x: bytes.fromhex(x),
                        help="the string to write to memory.")
    parser.add_argument("length", metavar="LENGTH", nargs="?", type=AddressUtil.parse_address,
                        help="the number of bytes to patch, repeating or truncating the input. (default: the input length)")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        '{0:s} $sp "4141414142424242"',
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("rr",))
    def do_invoke(self, args):
        if args.phys:
            if not is_qemu_system():
                err("Unsupported in this gdb mode.")
                return

        if args.length is not None:
            if args.length < 0:
                err("LENGTH must not be negative")
                return
            if args.length == 0:
                return
            if not args.hstr:
                err("Cannot repeat empty input")
                return
            hstr = (args.hstr * ((args.length + len(args.hstr) - 1) // len(args.hstr)))[:args.length]
        else:
            hstr = args.hstr

        try:
            self.PatchInfo(args.location, hstr, phys=args.phys).patch()
        except Exception as e:
            err(e)
        return


@register_command
class PatchPatternCommand(PatchCommand):
    """Write a pattern string to the specified memory address."""

    _cmdline_ = "patch pattern"
    _category_ = "03-d. Memory - Patch"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--phys", action="store_true",
                        help="treat LOCATION as a physical address (qemu-system only).")
    parser.add_argument("-c", "--charset", help="the charset of the pattern. (default: abc..z)")
    parser.add_argument("-d", "--dry-run", action="store_true",
                        help="only generate patterns (do not patch memory).")
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address,
                        help="the memory address to patch.")
    parser.add_argument("length", metavar="LENGTH", type=AddressUtil.parse_address,
                        help="the number of bytes to patch.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} $sp 128",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    def do_invoke(self, args):
        if not args.dry_run:
            if not is_alive():
                warn("No debugging session active")
                return
            if is_rr():
                warn("This command is not supported in this gdb mode")
                return
            if args.phys and not is_qemu_system():
                err("Unsupported in this gdb mode.")
                return

        try:
            pats = PatternCreateCommand.generate_cyclic_pattern(args.length, args.charset)
        except ValueError as e:
            err(e)
            return
        if args.dry_run:
            info("Generated pattern: {}".format(pats))
            return

        try:
            self.PatchInfo(args.location, pats, phys=args.phys).patch()
        except Exception as e:
            err(e)
        return


@register_command
class PatchNopCommand(PatchCommand):
    """Patch the instruction(s) at the given address with NOP."""

    _cmdline_ = "patch nop"
    _category_ = "03-d. Memory - Patch"
    _aliases_ = ["nop"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--mode", choices=("arm", "thumb"),
                        help="select the instruction mode at LOCATION (ARM32 only).")
    parser.add_argument("--phys", action="store_true",
                        help="treat LOCATION as a physical address (qemu-system only).")
    parser.add_argument("location", metavar="LOCATION", nargs="?", type=AddressUtil.parse_address,
                        help="the memory address to patch. (default: current_arch.pc)")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-b", dest="byte_length", type=AddressUtil.parse_address,
                       help="the patch length in bytes instead of -i.")
    group.add_argument("-i", dest="inst_count", type=AddressUtil.parse_address, default=1,
                       help="the number of instructions to patch. (default: %(default)s)")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} $pc -i 2",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        return

    def get_insns(self, addr, num_insts):
        if num_insts < 0:
            raise ValueError("Instruction count must not be negative")
        if self.args.phys:
            target_mode = "phys"
        else:
            target_mode = "virt"
        with QemuMonitor.use_mmu_mode(target_mode) as available:
            if not available:
                raise gdb.error("Could not select {:s} memory mode".format(target_mode))
            arm = is_arm32() or is_arm32_cortex_m()
            with contextlib.ExitStack() as force_mode:
                if arm:
                    nop = self.get_patch_insn(addr, "nop")[1]
                    if len(nop) == 2:
                        mode = "thumb"
                    else:
                        mode = "arm"
                    force_mode.enter_context(ContextManager.gdb_parameter("arm force-mode", mode))
                if arm:
                    location = addr & ~1
                else:
                    location = addr
                if num_insts:
                    insns = gdb.selected_frame().architecture().disassemble(location, count=num_insts)
                else:
                    insns = []
                # the mnemonic decides the nop of a 32-bit Thumb instruction
                return [(insn["length"], insn["asm"].split()[0]) for insn in insns]

    def patch_nop(self, addr, insns):
        num_bytes = sum(size for size, _ in insns)
        if num_bytes == 0:
            info("Not patching since num_bytes == 0")
            return

        addr, insn = self.get_patch_insn(addr, "nop")
        nop_op_len = len(insn)

        # make nops for each instruction, or for the length of -b (its mnemonic is None)
        code = b""
        for size, mnemonic in insns:
            if (is_arm32() or is_arm32_cortex_m()) and nop_op_len == 2 and size == 4:
                # An IT block counts instructions, so a 32-bit Thumb instruction needs nop.w. But ARMv6-M, ARMv8-M Baseline
                # and Thumb-1 have neither IT nor nop.w, and these are the only 32-bit ones of ARMv6-M and Thumb-1.
                if mnemonic not in (None, "bl", "blx", "dmb", "dsb", "isb", "mrs", "msr") and get_arch() != "armv8-m.base":
                    code += b"\xaf\xf3\x00\x80" # nop.w
                    continue
            elif is_riscv():
                # a 2-byte instruction means the C extension, so use c.nop for the 2-byte remainder
                if size % nop_op_len == 2:
                    code += insn * (size // nop_op_len) + b"\x01\x00" # c.nop
                    continue
            elif is_xtensa():
                # nop.n needs the Code Density option, so use the 3-byte nop as much as possible
                if Endian.is_big_endian():
                    nop3 = b"\x0f\x02\x00" # nop (NOP_INSN in arch/xtensa/kernel/jump_label.c)
                else:
                    nop3 = b"\xf0\x20\x00" # nop
                count3, remain = divmod(size, 3)
                if remain == 1 and count3 > 0:
                    count3 -= 1
                    remain += 3
                if remain % nop_op_len == 0:
                    code += nop3 * count3 + insn * (remain // nop_op_len)
                    continue

            if nop_op_len > size:
                err("Cannot patch instruction at {:#x} (nop_size is {:d}, insn_size is {:d})".format(
                    addr, nop_op_len, size,
                ))
                return

            if size % nop_op_len:
                err("Cannot patch instruction at {:#x} (nop instruction does not evenly fit in requested size)".format(addr))
                return

            code += insn * (size // nop_op_len)

        self.PatchInfo(addr, code, length=num_bytes, phys=self.args.phys).patch()
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("rr",))
    @require_arch_set
    def do_invoke(self, args):
        if runtime.current_arch.nop_insn is None:
            err("This command is not supported on this architecture")
            return

        if args.phys:
            if not is_qemu_system():
                err("Unsupported in this gdb mode.")
                return

        if args.location is None:
            # $pc is a virtual address
            if args.phys:
                err("--phys requires LOCATION")
                return
            location = runtime.current_arch.pc
        else:
            location = args.location

        try:
            self.get_patch_insn(location, "nop")
            if args.byte_length is not None:
                insns = [(args.byte_length, None)]
            else:
                insns = self.get_insns(location, args.inst_count)
        except Exception as e:
            err("Failed to get patch bytes: {!s}".format(e))
            return

        try:
            self.patch_nop(location, insns)
        except Exception as e:
            err(e)
        return


@register_command
class PatchInfloopCommand(PatchCommand):
    """Patch the instruction(s) at the given address with an infinite loop."""

    _cmdline_ = "patch inf"
    _category_ = "03-d. Memory - Patch"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--mode", choices=("arm", "thumb"),
                        help="select the instruction mode at LOCATION (ARM32 only).")
    parser.add_argument("--phys", action="store_true",
                        help="treat LOCATION as a physical address (qemu-system only).")
    parser.add_argument("location", metavar="LOCATION", nargs="?", type=AddressUtil.parse_address,
                        help="the memory address to patch. (default: current_arch.pc)")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} $pc",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        return

    def patch_infloop(self, addr):
        addr, insn = self.get_patch_insn(addr, "infloop")
        if is_arc32() or is_arc64():
            # b_s has no delay slot (b_s.d has)
            if addr % 4 == 2:
                insn = runtime.current_arch.infloop_insn2
                if Endian.is_big_endian():
                    insn = insn[::-1]
        elif is_microblaze():
            # bri has no delay slot (brid has)
            pass
        elif runtime.current_arch.has_delay_slot:
            nop = runtime.current_arch.nop_insn
            if Endian.is_big_endian():
                insn += nop[::-1]
            else:
                insn += nop

        self.PatchInfo(addr, insn, phys=self.args.phys).patch()
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("rr",))
    @require_arch_set
    def do_invoke(self, args):
        if runtime.current_arch.infloop_insn is None:
            err("This command is not supported on this architecture")
            return

        if args.phys:
            if not is_qemu_system():
                err("Unsupported in this gdb mode.")
                return

        if args.location is None:
            # $pc is a virtual address
            if args.phys:
                err("--phys requires LOCATION")
                return
            location = runtime.current_arch.pc
        else:
            location = args.location
            if not args.phys:
                # the callers in the same module of PPC64 ELFv2 enter the local entry, skipping the TOC setup
                location = Kernel.get_local_entry(location)

        try:
            self.patch_infloop(location)
        except Exception as e:
            err(e)
        return


@register_command
class PatchTrapCommand(PatchCommand):
    """Patch the instruction(s) at the given address with a breakpoint or trap instruction (if available)."""

    _cmdline_ = "patch trap"
    _category_ = "03-d. Memory - Patch"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--mode", choices=("arm", "thumb"),
                        help="select the instruction mode at LOCATION (ARM32 only).")
    parser.add_argument("--phys", action="store_true",
                        help="treat LOCATION as a physical address (qemu-system only).")
    parser.add_argument("location", metavar="LOCATION", nargs="?", type=AddressUtil.parse_address,
                        help="the memory address to patch. (default: current_arch.pc)")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} $pc",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        return

    def patch_trap(self, addr):
        addr, insn = self.get_patch_insn(addr, "trap")
        if runtime.current_arch.has_delay_slot and not isinstance(runtime.current_arch, MIPS):
            nop = runtime.current_arch.nop_insn
            if Endian.is_big_endian():
                insn += nop[::-1]
            else:
                insn += nop

        self.PatchInfo(addr, insn, phys=self.args.phys).patch()
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("rr",))
    @require_arch_set
    def do_invoke(self, args):
        if runtime.current_arch.trap_insn is None:
            err("This command is not supported on this architecture")
            return

        if args.phys:
            if not is_qemu_system():
                err("Unsupported in this gdb mode.")
                return

        if args.location is None:
            # $pc is a virtual address
            if args.phys:
                err("--phys requires LOCATION")
                return
            location = runtime.current_arch.pc
        else:
            location = args.location
            if not args.phys:
                # the callers in the same module of PPC64 ELFv2 enter the local entry, skipping the TOC setup
                location = Kernel.get_local_entry(location)

        try:
            self.patch_trap(location)
        except Exception as e:
            err(e)
        return


@register_command
class PatchRetCommand(PatchCommand):
    """Patch the instruction(s) at the given address with a return instruction."""

    _cmdline_ = "patch ret"
    _category_ = "03-d. Memory - Patch"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--mode", choices=("arm", "thumb"),
                        help="select the instruction mode at LOCATION (ARM32 only).")
    parser.add_argument("--phys", action="store_true",
                        help="treat LOCATION as a physical address (qemu-system only).")
    parser.add_argument("location", metavar="LOCATION", nargs="?", type=AddressUtil.parse_address,
                        help="the memory address to patch. (default: current_arch.pc)")
    parser.add_argument("--return-mode", choices=("leaf", "windowed", "call0"),
                        help="select the return form: retl/nop (leaf) or ret/restore (windowed) of SPARC, "
                        "retw.n (windowed) or ret.n (call0) of Xtensa.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--interworking", action="store_const", const=True, dest="interworking",
                       help="use BX LR when ARM interworking support cannot be detected.")
    group.add_argument("--no-interworking", action="store_const", const=False, dest="interworking",
                       help="use MOV PC, LR for ARM CPUs without interworking support.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} $pc",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        return

    def patch_ret(self, addr):
        if self.args.interworking is not None and not (is_arm32() or is_arm32_cortex_m()):
            raise gdb.error("Interworking options are only supported on ARM32")
        addr, insn = self.get_patch_insn(addr, "ret")
        if isinstance(runtime.current_arch, SPARC):
            return_mode = self.args.return_mode
            if return_mode == "call0":
                raise gdb.error("--return-mode call0 is only supported on Xtensa")
            if return_mode is None:
                if self.args.phys:
                    target_mode = "phys"
                else:
                    target_mode = "virt"
                with QemuMonitor.use_mmu_mode(target_mode) as available:
                    if not available:
                        raise gdb.error("Could not select {:s} memory mode".format(target_mode))
                    data = read_memory(addr, 8)
                order = Endian.endian_str()
                first = int.from_bytes(data[:4], order)
                second = int.from_bytes(data[4:], order)
                if first == 0x81c3_e008 or first & 0xc1f8_0000 == 0x81e0_0000:
                    return_mode = "leaf"
                elif (first, second) in ((0x81c7_e008, 0x81e8_0000), (0x81cf_e008, 0x0100_0000)):
                    return_mode = "windowed"
                else:
                    raise gdb.error("Cannot determine SPARC return form; specify --return-mode leaf or windowed")
            if return_mode == "leaf":
                insn = bytes.fromhex("81c3e00801000000")
            else:
                insn = bytes.fromhex("81c7e00881e80000")
            if Endian.is_little_endian():
                insn = insn[:4][::-1] + insn[4:][::-1]
        elif is_xtensa():
            if self.args.return_mode == "leaf":
                raise gdb.error("--return-mode leaf is only supported on SPARC")
            if self.args.return_mode == "call0":
                # the functions of the call0 ABI return by `ret.n`, which does not rotate back the window
                if Endian.is_big_endian():
                    insn = b"\xd0\x0f" # ret.n (the fields of big endian are placed in the mirrored positions)
                else:
                    insn = b"\x0d\xf0" # ret.n
            else:
                # Until `entry` rotates the window, a0 is the return address of the caller, and retw.n returns
                # from the caller. So patch the next instruction instead.
                if self.args.phys:
                    target_mode = "phys"
                else:
                    target_mode = "virt"
                with QemuMonitor.use_mmu_mode(target_mode) as available:
                    if not available:
                        raise gdb.error("Could not select {:s} memory mode".format(target_mode))
                    data = read_memory(addr, 1)
                if Endian.is_big_endian():
                    entry = 0x6c # op0=6, n=3 and m=0 of `entry` in the mirrored positions
                else:
                    entry = 0x36 # op0=6, n=3 and m=0 of `entry`
                if data[0] == entry:
                    addr += 3
        else:
            if self.args.return_mode is not None:
                raise gdb.error("--return-mode is only supported on SPARC and Xtensa")
            if is_arc32() or is_arc64():
                # j_s has no delay slot (j_s.d has)
                pass
            elif runtime.current_arch.has_ret_delay_slot:
                nop = runtime.current_arch.nop_insn
                if Endian.is_big_endian():
                    insn += nop[::-1]
                else:
                    insn += nop

        self.PatchInfo(addr, insn, phys=self.args.phys).patch()
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("rr",))
    @require_arch_set
    def do_invoke(self, args):
        if not (is_arm32() or is_arm32_cortex_m()) and runtime.current_arch.ret_insn is None:
            err("This command is not supported on this architecture")
            return

        if args.phys:
            if not is_qemu_system():
                err("Unsupported in this gdb mode.")
                return

        if args.location is None:
            # $pc is a virtual address
            if args.phys:
                err("--phys requires LOCATION")
                return
            location = runtime.current_arch.pc
        else:
            location = args.location
            if not args.phys:
                # the callers in the same module of PPC64 ELFv2 enter the local entry, skipping the TOC setup
                location = Kernel.get_local_entry(location)

        try:
            self.patch_ret(location)
        except Exception as e:
            err(e)
        return


@register_command
class PatchSyscallCommand(PatchCommand):
    """Patch the instruction(s) at the given address with a syscall instruction."""

    _cmdline_ = "patch syscall"
    _category_ = "03-d. Memory - Patch"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--mode", choices=("arm", "thumb"),
                        help="select the instruction mode at LOCATION (ARM32 only).")
    parser.add_argument("--phys", action="store_true",
                        help="treat LOCATION as a physical address (qemu-system only).")
    parser.add_argument("location", metavar="LOCATION", nargs="?", type=AddressUtil.parse_address,
                        help="the memory address to patch. (default: current_arch.pc)")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} $pc",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        return

    def patch_syscall(self, addr):
        addr, insn = self.get_patch_insn(addr, "syscall")
        # has_syscall_delay_slot is kept for the other users (e.g., ExecUntil), but only `be,l` of HPPA has a delay slot.
        # The kernel returns right after `ta` of SPARC, `brki` of MicroBlaze, `trap #0` of m68k, etc.
        if is_hppa32():
            nop = runtime.current_arch.nop_insn
            if Endian.is_big_endian():
                insn += nop[::-1]
            else:
                insn += nop

        self.PatchInfo(addr, insn, phys=self.args.phys).patch()
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("rr", "wine"))
    @require_arch_set
    def do_invoke(self, args):
        if runtime.current_arch.syscall_insn is None:
            err("This command is not supported on this architecture")
            return

        if args.phys:
            if not is_qemu_system():
                err("Unsupported in this gdb mode.")
                return

        if args.location is None:
            # $pc is a virtual address
            if args.phys:
                err("--phys requires LOCATION")
                return
            location = runtime.current_arch.pc
        else:
            location = args.location
            if not args.phys:
                # the callers in the same module of PPC64 ELFv2 enter the local entry, skipping the TOC setup
                location = Kernel.get_local_entry(location)

        try:
            self.patch_syscall(location)
        except Exception as e:
            err(e)
        return


@register_command
class PatchHistoryCommand(PatchCommand, BufferingOutput):
    """Display the patch history stack."""

    _cmdline_ = "patch history"
    _category_ = "03-d. Memory - Patch"
    _aliases_ = ["patch list"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="verbose output.")
    parser.add_argument("--redo", action="store_true", help="display patches available to redo.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("rr",))
    def do_invoke(self, args):
        self.out = []

        history = PatchCommand.get_history(redo=args.redo)
        if history:
            if args.redo:
                self.out.append(titlify("REDO"))
            else:
                self.out.append(titlify("NEW"))
            self.out.append("[{:s}] (current state)".format(Color.boldify("0")))
            for i, hist in enumerate(history, start=1):
                for j, patch_info in enumerate(hist):
                    if not self.args.verbose:
                        if j > 8:
                            self.out.append("    ...")
                            break
                    self.out.append("    {:s}: {:s} -> {:s}".format(patch_info.format_addr(), patch_info.b(), patch_info.a()))
                self.out.append("[{:s}]".format(Color.boldify("{:d}".format(i))))
            if args.redo:
                self.out.append(titlify("FUTURE"))
            else:
                self.out.append(titlify("OLD"))
        else:
            if args.redo:
                self.info_add_out("Patch redo stack is empty")
            else:
                self.info_add_out("Patch history stack is empty")

        self.print_output(check_terminal_size=True)
        return


@register_command
class PatchRevertCommand(PatchCommand):
    """Revert patches recorded in the patch history stack."""

    _cmdline_ = "patch revert"
    _category_ = "03-d. Memory - Patch"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("target_state", metavar="TARGET_STATE", nargs="?", type=int,
                        help="the history state index number to revert.")
    group.add_argument("--all", action="store_true", help="revert all patches.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0  # do nothing (keep the current state).",
        "{0:s} 2  # roll back to history state [2].",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("rr",))
    def do_invoke(self, args):
        history = PatchCommand.get_history()
        if not history:
            info("Patch history stack is empty")
            return

        if args.all:
            revert_count = len(history) + 1
        else:
            if not (0 <= args.target_state < len(history) + 1):
                err("Invalid target index")
                gef_print(titlify("Patch history stack"))
                gdb.execute("patch history")
                return
            revert_count = args.target_state

        for hist in history[:revert_count]:
            for patch_info in reversed(hist[:]):
                try:
                    patch_info.revert()
                except Exception as e:
                    err(e)
                    return
        return


@register_command
class PatchUndoCommand(PatchCommand):
    """Undo the most recent patch groups."""

    _cmdline_ = "patch undo"
    _category_ = "03-d. Memory - Patch"

    redo = False

    parser = argparse.ArgumentParser(prog=_cmdline_)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("count", metavar="COUNT", nargs="?", type=int, default=1,
                       help="the number of patch groups to undo. (default: %(default)s)")
    group.add_argument("--all", action="store_true", help="undo all patch groups.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}        # undo the last patch command.",
        "{0:s} 2      # undo the last two patch commands.",
        "{0:s} --all  # undo all patch commands.",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "A new patch or a successful patch revert discards the redo history for the current target.",
    ])

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("rr",))
    def do_invoke(self, args):
        if args.count < 1:
            err("COUNT must be positive")
            return
        history = PatchCommand.get_history(redo=self.redo)
        if not history:
            if self.redo:
                info("Patch redo stack is empty")
            else:
                info("Patch history stack is empty")
            return
        if args.all:
            count = len(history)
        else:
            count = args.count
        if count > len(history):
            err("COUNT exceeds the available patch groups")
            return
        for hist in history[:count]:
            if self.redo:
                selected_history = hist[:]
            else:
                selected_history = reversed(hist[:])
            for patch_info in selected_history:
                try:
                    if self.redo:
                        patch_info.patch(redo=True)
                    else:
                        patch_info.revert(undo=True)
                except Exception as e:
                    err(e)
                    return
        return


@register_command
class PatchRedoCommand(PatchUndoCommand):
    """Reapply the most recently undone patch groups."""

    _cmdline_ = "patch redo"
    _category_ = "03-d. Memory - Patch"

    redo = True

    parser = argparse.ArgumentParser(prog=_cmdline_)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("count", metavar="COUNT", nargs="?", type=int, default=1,
                       help="the number of patch groups to redo. (default: %(default)s)")
    group.add_argument("--all", action="store_true", help="redo all undone patch groups.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}        # redo the last undone patch command.",
        "{0:s} 2      # redo the next two undone patch commands.",
        "{0:s} --all  # redo all undone patch commands.",
    ]).format(_cmdline_)


@register_command
class PatchRangeReplaceCommand(PatchCommand):
    """Replace all occurrences of a specific byte sequence in the specified range with another byte sequence."""

    _cmdline_ = "patch range-replace"
    _category_ = "03-d. Memory - Patch"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--phys", action="store_true",
                        help="treat START_ADDR and END_ADDR as physical addresses (qemu-system only).")
    parser.add_argument("range_start", metavar="START_ADDR", type=AddressUtil.parse_address,
                        help="start address to search.")
    parser.add_argument("range_end", metavar="END_ADDR", type=AddressUtil.parse_address,
                        help="exclusive end address for searching and writing.")
    parser.add_argument("hstr_from", metavar="HEX_STR_FROM", type=lambda x: bytes.fromhex(x),
                        help="the hex string to search for (source pattern).")
    parser.add_argument("hstr_to", metavar="HEX_STR_TO", type=lambda x: bytes.fromhex(x),
                        help="the replacement bytes; all writes must fit in the range and must not overlap.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        '{0:s} 0x400000 0x401000 "ebfe" "9090"',
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        return

    def patch_range_replace(self):
        if not self.args.hstr_from:
            err("Search pattern must not be empty")
            return
        if not self.args.hstr_to:
            err("Replacement must not be empty")
            return
        if self.args.range_end < self.args.range_start:
            err("END_ADDR must not precede START_ADDR")
            return

        # A process reads only the readable mappings, since the range may be huge (e.g., 0x400000-0x7ffffffff000).
        # Others (e.g., qemu-system) read the range in chunks, and the unreadable pages of a chunk are skipped.
        areas = [(self.args.range_start, self.args.range_end)]
        if not self.args.phys:
            maps = ProcessMap.get_process_maps()
            if maps:
                areas = []
                for m in maps:
                    if not m.is_readable():
                        continue
                    if m.page_end <= self.args.range_start or self.args.range_end <= m.page_start:
                        continue
                    areas.append((max(m.page_start, self.args.range_start), min(m.page_end, self.args.range_end)))

        if self.args.phys:
            target_mode = "phys"
        else:
            target_mode = "virt"
        reader = functools.partial(read_memory, safe=True)
        regions = [] # [(address, contiguous readable bytes), ...]
        with QemuMonitor.use_mmu_mode(target_mode) as available:
            if not available:
                raise gdb.error("Could not select {:s} memory mode".format(target_mode))
            for area_start, area_end in areas:
                chunks = GefUtil.iter_readable_chunks(area_start, area_end, 0x400 * get_pagesize(), reader, merge_adjacent=True)
                for addr, data in chunks:
                    if data is None:
                        continue
                    # adjacent mappings are joined, so that an occurrence across them is found
                    if regions and regions[-1][0] + len(regions[-1][1]) == addr:
                        regions[-1][1].extend(data)
                    else:
                        regions.append((addr, bytearray(data)))

        current = self.args.range_start
        for addr, data in regions:
            if current < addr:
                warn("Skipped unreadable memory: {:#x}-{:#x}".format(current, addr))
            current = addr + len(data)
        if current < self.args.range_end:
            warn("Skipped unreadable memory: {:#x}-{:#x}".format(current, self.args.range_end))

        positions = []
        for addr, data in regions:
            pos = 0
            while True:
                found_pos = data.find(self.args.hstr_from, pos)
                if found_pos == -1:
                    break
                if found_pos + len(self.args.hstr_to) > len(data):
                    err("Replacement at {:#x} would exceed END_ADDR or the readable memory; no patches applied".format(
                        addr + found_pos))
                    return
                if positions and addr + found_pos < positions[-1] + len(self.args.hstr_to):
                    err("Replacement at {:#x} would overlap a previous replacement; no patches applied".format(
                        addr + found_pos))
                    return
                positions.append(addr + found_pos)
                pos = found_pos + len(self.args.hstr_from)

        if not positions:
            info("No occurrences found")
            return

        tag = PatchCommand.PatchInfo.get_unique_tag()
        for position in positions:
            self.PatchInfo(position, self.args.hstr_to, phys=self.args.phys, tag=tag).patch()
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("rr",))
    def do_invoke(self, args):
        if args.phys:
            if not is_qemu_system():
                err("Unsupported in this gdb mode.")
                return

        try:
            self.patch_range_replace()
        except Exception as e:
            err(e)
        return


@register_command
class MemorySetCommand(GenericCommand):
    """Set the value to the memory range."""

    _cmdline_ = "memset"
    _category_ = "03-d. Memory - Patch"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--phys", action="store_true", help="treat TO_ADDRESS as a physical address.")
    parser.add_argument("to_addr", metavar="TO_ADDRESS", type=AddressUtil.parse_address, help="destination of memset.")
    parser.add_argument("value", metavar="VALUE", type=AddressUtil.parse_address, help="the value to write.")
    parser.add_argument("size", metavar="SIZE", type=AddressUtil.parse_address, help="the size for memset.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} $rsp 0xff 0x20",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "If you want to specify a large value for `VALUE`, use the `patch string` command.",
    ])

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    def memset(self, to_phys, to_addr, value, size):
        try:
            data = bytes([value]) * size
        except (MemoryError, OverflowError):
            err("Too large size: {:#x}".format(size))
            return

        try:
            PatchCommand.PatchInfo(to_addr, data, length=size, phys=to_phys).patch()
        except Exception as e:
            err("Write error {:#x}: {}".format(to_addr, e))
            return
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        if args.phys:
            if not is_qemu_system():
                err("Unsupported `--phys` option in this gdb mode")
                return

        if args.size == 0:
            info("The size is zero, maybe wrong")

        if args.value < 0 or 256 <= args.value:
            err("Wrong value (it must be 0x00-0xff)")
            return

        self.memset(args.phys, args.to_addr, args.value, args.size)
        return


@register_command
class MemoryCopyCommand(GenericCommand):
    """Copy the contents of one memory to another."""

    _cmdline_ = "memcpy"
    _category_ = "03-d. Memory - Patch"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--phys1", action="store_true", help="treat TO_ADDRESS as a physical address.")
    parser.add_argument("to_addr", metavar="TO_ADDRESS", type=AddressUtil.parse_address, help="destination of memcpy.")
    parser.add_argument("--phys2", action="store_true", help="treat FROM_ADDRESS as a physical address.")
    parser.add_argument("from_addr", metavar="FROM_ADDRESS", type=AddressUtil.parse_address, help="source of memcpy.")
    parser.add_argument("size", metavar="SIZE", type=AddressUtil.parse_address, help="the size for memcpy.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "memcpy dst src 8",
        "                                 <--size-->",
        "            dst                   src",
        "  Before: [ AAAAAAAA | BBBBBBBB | CCCCCCCC ]",
        "  After : [ CCCCCCCC | BBBBBBBB | CCCCCCCC ]",
        "",
        "memswap dst src 8",
        "                                 <--size-->",
        "            dst                   src",
        "  Before: [ AAAAAAAA | BBBBBBBB | CCCCCCCC ]",
        "  After : [ CCCCCCCC | BBBBBBBB | AAAAAAAA ]",
        "",
        "meminsert dst src 16 8",
        "           <-------size1-------> <--size2->",
        "            dst                   src",
        "  Before: [ AAAAAAAA | BBBBBBBB | CCCCCCCC ]",
        "  After : [ CCCCCCCC | AAAAAAAA | BBBBBBBB ]",
    ])

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    @staticmethod
    def get_data(from_phys, from_addr, size):
        try:
            if from_phys:
                data = read_physmem(from_addr, size)
            else:
                # PatchInfo writes it in the virtual mode, so read it in the same mode even in the physical mode
                with QemuMonitor.use_mmu_mode("virt") as available:
                    if available:
                        data = read_memory(from_addr, size)
                    else:
                        data = None
            if data is None or len(data) != size:
                raise gdb.MemoryError
        except (gdb.MemoryError, ValueError, OverflowError, MemoryError):
            err("Read error {:#x}".format(from_addr))
            return None

        info("Read count: {:#x}".format(len(data)))
        return data

    def memcpy(self, to_phys, to_addr, from_phys, from_addr, size):
        data = MemoryCopyCommand.get_data(from_phys, from_addr, size)
        if data is None:
            return

        try:
            PatchCommand.PatchInfo(to_addr, data, length=size, phys=to_phys).patch()
        except Exception as e:
            err("Write error {:#x}: {}".format(to_addr, e))
            return
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        if args.phys1 or args.phys2:
            if not is_qemu_system():
                err("Unsupported `--phys` option in this gdb mode")
                return

        if args.size == 0:
            info("The size is zero, maybe wrong")

        self.memcpy(args.phys1, args.to_addr, args.phys2, args.from_addr, args.size)
        return


@register_command
class MemorySwapCommand(GenericCommand):
    """Swap the contents of one memory with another."""

    _cmdline_ = "memswap"
    _category_ = "03-d. Memory - Patch"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--phys1", action="store_true", help="treat SWAP_ADDRESS1 as a physical address.")
    parser.add_argument("swap_addr1", metavar="SWAP_ADDRESS1", type=AddressUtil.parse_address,
                        help="swap target address.")
    parser.add_argument("--phys2", action="store_true", help="treat SWAP_ADDRESS2 as a physical address.")
    parser.add_argument("swap_addr2", metavar="SWAP_ADDRESS2", type=AddressUtil.parse_address,
                        help="another swap target address.")
    parser.add_argument("size", metavar="SIZE", type=AddressUtil.parse_address, help="the size for memory swap.")
    _syntax_ = parser.format_help()

    _note_ = MemoryCopyCommand._note_

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    def memswap(self, phys1, addr1, phys2, addr2, size):
        data1 = MemoryCopyCommand.get_data(phys1, addr1, size)
        if data1 is None:
            return
        data2 = MemoryCopyCommand.get_data(phys2, addr2, size)
        if data2 is None:
            return

        tag = PatchCommand.PatchInfo.get_unique_tag()
        patches = []
        redo_history = PatchCommand.redo_history[:]
        for phys, addr, data in ((phys1, addr1, data2), (phys2, addr2, data1)):
            patch = PatchCommand.PatchInfo(addr, data, length=size, phys=phys, tag=tag)
            patches.append(patch)
            try:
                patch.patch()
            except Exception as error:
                err("Write error {:#x}: {}".format(addr, error))
                restored = True
                for patch in reversed(patches):
                    if not hasattr(patch, "before_data"):
                        continue
                    patch.after_data = patch.data
                    if not any(patch in history for history in PatchCommand.get_history()):
                        patch.insert_history()
                    try:
                        if patch.phys:
                            target_mode = "phys"
                        else:
                            target_mode = "virt"
                        with QemuMonitor.use_mmu_mode(target_mode) as available:
                            if not available:
                                raise gdb.error("Could not select {:s} memory mode".format(target_mode))
                            patch.after_data = read_memory(patch.addr, patch.length)
                            if patch.after_data != patch.before_data:
                                write_memory(patch.addr, patch.before_data)
                        patch.remove_history()
                    except Exception as error:
                        restored = False
                        err("Restore failed at {:#x}: {}; use patch revert to retry".format(patch.addr, error))
                if restored:
                    PatchCommand.redo_history[:] = redo_history
                    info("Original memory restored")
                else:
                    PatchCommand.clear_redo_history()
                return
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        if args.phys1 or args.phys2:
            if not is_qemu_system():
                err("Unsupported `--phys` option in this gdb mode")
                return

        if args.size == 0:
            info("The size is zero, maybe wrong")

        if args.phys1 == args.phys2:
            # the second write would overwrite the result of the first one
            if args.swap_addr1 < args.swap_addr2 + args.size and args.swap_addr2 < args.swap_addr1 + args.size:
                err("The ranges must not overlap")
                return

        self.memswap(args.phys1, args.swap_addr1, args.phys2, args.swap_addr2, args.size)
        return


@register_command
class MemoryInsertCommand(GenericCommand):
    """Insert the contents of one memory into another."""

    _cmdline_ = "meminsert"
    _category_ = "03-d. Memory - Patch"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--phys1", action="store_true", help="treat TO_ADDRESS as a physical address.")
    parser.add_argument("to_addr", metavar="TO_ADDRESS", type=AddressUtil.parse_address,
                        help="destination of meminsert.")
    parser.add_argument("--phys2", action="store_true", help="treat FROM_ADDRESS as a physical address.")
    parser.add_argument("from_addr", metavar="FROM_ADDRESS", type=AddressUtil.parse_address,
                        help="source of meminsert.")
    parser.add_argument("size1", metavar="SIZE1", type=AddressUtil.parse_address,
                        help="the pushed back size for meminsert.")
    parser.add_argument("size2", metavar="SIZE2", type=AddressUtil.parse_address,
                        help="the inserted (slid) size for meminsert.")
    _syntax_ = parser.format_help()

    _note_ = MemoryCopyCommand._note_

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    def meminsert(self, phys1, addr1, size1, phys2, addr2, size2):
        data1 = MemoryCopyCommand.get_data(phys1, addr1, size1)
        if data1 is None:
            return
        data2 = MemoryCopyCommand.get_data(phys2, addr2, size2)
        if data2 is None:
            return

        to_write_data = data2 + data1

        try:
            PatchCommand.PatchInfo(addr1, to_write_data, phys=phys1).patch()
        except Exception as e:
            err("Write error {:#x}: {}".format(addr1, e))
            return
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        if args.phys1 or args.phys2:
            if not is_qemu_system():
                err("Unsupported `--phys` option in this gdb mode")
                return

        # nothing is inserted, and writing SIZE1 bytes back would only clear the redo history
        if args.size2 == 0:
            info("The size2 is zero, maybe wrong")
            return

        self.meminsert(args.phys1, args.to_addr, args.size1, args.phys2, args.from_addr, args.size2)
        return


