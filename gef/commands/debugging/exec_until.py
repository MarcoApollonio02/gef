"""GEF debugging execution commands, auto-discovered by the package bootstrap."""
import argparse
import functools
import math
import os
import re
import signal
import sys
import time

import gdb

from gef.arch.x86 import X86
from gef.commands.base import (
    ContextManager, GenericCommand, exclude_specific_arch, exclude_specific_gdb_mode,
    only_if_gdb_running, only_if_specific_arch, only_if_specific_gdb_mode, parse_args,
    register_command, require_arch_set,
)
from gef.core import runtime
from gef.core.address import AddressUtil, Permission
from gef.core.cache import Cache
from gef.core.color import Color, err, gef_print, info, warn
from gef.core.config import Config
from gef.core.events import EventHandler, EventHooking
from gef.core.instruction import Disasm, get_insn, get_insn_prev
from gef.core.memory import MemoryCache, read_cstring_from_memory
from gef.core.process import (
    Path, Pid, ProcessMap, is_alive, is_alpha, is_arc32, is_arc64, is_arm32,
    is_arm32_cortex_m, is_arm64, is_cris, is_csky, is_hppa32, is_in_secure,
    is_kgdb, is_m68k, is_microblaze, is_mips, is_nios2, is_or1k, is_pin,
    is_qemu_system, is_qemu_user, is_remote_debug, is_s390x, is_sh4, is_sparc,
    is_support_secure_world, is_vmware, is_x86, is_x86_16, is_xtensa,
)
from gef.core.registers import get_register
from gef.core.strings import String
from gef.core.syscall import Syscall
from gef.core.utils import GefUtil


@register_command
class StringsContinueCommand(GenericCommand):
    """Single-step and print ASCII strings referenced by general-purpose registers."""

    _cmdline_ = "strings-continue"
    _category_ = "01-d. Debugging Support - Execution"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-m", "--max-length", type=AddressUtil.parse_address, default=0x100,
                        help="maximum C-string length to inspect. (default: %(default)s)")
    parser.add_argument("-n", "--min-length", type=AddressUtil.parse_address, default=4,
                        help="minimum C-string length to display. (default: %(default)s)")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Context output is hidden while stepping.",
        "Only registers whose values change are inspected after the initial stop.",
        "Stops on a user breakpoint, a signal, inferior exit, or Ctrl+C.",
        "Duplicate strings are suppressed for each invocation.",
    ])

    def dump_new_strings(self, seen, previous_registers, min_length, max_length):
        from gef.commands.debugging.context import DereferenceCommand
        string_color = Config.get("theme.dereference_string")
        changed = []
        for regname in DereferenceCommand.get_target_registers():
            if regname in ("$pc", "$eip", "$rip", "$pswa"):
                continue
            try:
                addr = get_register(regname)
            except (gdb.error, ValueError):
                continue
            if previous_registers.get(regname) == addr:
                continue
            previous_registers[regname] = addr
            if not addr:
                continue
            changed.append((regname, addr))

        if not changed:
            return

        MemoryCache.reset()
        strings = {}
        for regname, addr in changed:
            if addr not in strings:
                string = read_cstring_from_memory(addr, max_length=max_length, safe=True)
                # a string longer than max_length is truncated with `[...]`, so compare the bytes in memory
                raw = read_cstring_from_memory(addr, max_length=max_length, safe=True, raw=True)
                strings[addr] = (string, raw)
            string, raw = strings[addr]

            if not string or len(string) < min_length:
                continue
            duplicate = False
            for seen_addr, seen_raw in seen:
                offset = addr - seen_addr
                if 0 <= offset < len(seen_raw) and raw == seen_raw[offset:]:
                    duplicate = True
                    break
            if duplicate:
                continue

            seen.append((addr, raw))
            gef_print("{:s} = {:#x} -> {:s}".format(Color.greenify(regname), addr, Color.colorify(repr(string), string_color)))
        return

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):
        if args.min_length <= 0:
            err("--min-length must be greater than zero")
            return
        if args.max_length <= 0:
            err("--max-length must be greater than zero")
            return
        if args.min_length > args.max_length:
            err("--min-length must not exceed --max-length")
            return

        seen = []
        previous_registers = {}
        stop_event = None

        def remember_stop(event):
            nonlocal stop_event
            stop_event = event
            return

        info("Single-stepping for register strings. Stop with a breakpoint or Ctrl+C.")

        stopped = False
        inferior_exited = False
        execution_error = None
        try:
            with ContextManager.suspend_stop_handler(), \
                    ContextManager.gdb_parameter("suppress-cli-notifications", "on", ignore_error=True):
                with EventHooking.temporary("stop", remember_stop):
                    self.dump_new_strings(seen, previous_registers, args.min_length, args.max_length)
                    while is_alive():
                        stop_event = None
                        if ExecUntilCommand.requires_continue(get_insn()):
                            gdb.execute("xuntil", to_string=True)
                        else:
                            gdb.execute("si", to_string=True) # use si wrapper
                        if not is_alive():
                            inferior_exited = True
                            break

                        self.dump_new_strings(seen, previous_registers, args.min_length, args.max_length)
                        if ExecUntilCommand.is_user_stop(stop_event):
                            stopped = True
                            break
        except KeyboardInterrupt:
            stopped = True
        except gdb.error as e:
            if is_alive():
                execution_error = e
            else:
                inferior_exited = True
        finally:
            Cache.reset_gef_caches()

        if inferior_exited:
            info("Inferior exited")
        elif execution_error is not None:
            err(execution_error)
        elif stopped and is_alive():
            gdb.execute("context")
        return


@register_command
class XUntilCommand(GenericCommand):
    """Execute until specified address easily."""

    _cmdline_ = "xuntil"
    _category_ = "01-d. Debugging Support - Execution"
    _repeat_ = True
    _aliases_ = ["exec-next", "stepover", "until-next"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", metavar="ADDRESS", nargs="?", type=AddressUtil.parse_address,
                        help="the address to stop.")
    parser.add_argument("--from-wrapper", action="store_true",
                        help="[FOR DEVELOPER] used internally in gef, please don't use it.")
    _syntax_ = parser.format_help()

    @staticmethod
    def is_delayed_branch(insn):
        if runtime.current_arch.is_syscall(insn):
            # has_syscall_delay_slot is also true for s390x, SPARC, etc., but only `be,l` of HPPA has a delay slot
            return is_hppa32()
        if runtime.current_arch.is_ret(insn):
            delay_slot = runtime.current_arch.has_ret_delay_slot
        elif runtime.current_arch.is_jump(insn) or runtime.current_arch.is_call(insn):
            delay_slot = runtime.current_arch.has_delay_slot
        else:
            return False

        if is_arc32() or is_arc64():
            delay_slot = insn.mnemonic.endswith(".d") or insn.mnemonic.endswith(".d.nt")
        elif is_mips():
            if insn.mnemonic.endswith("c") or insn.mnemonic in ["jraddiusp", "jrcaddiusp"]:
                # the compact branches of R6 (e.g., `bc`, `beqzc` and `jrc`) and microMIPS have no delay slot
                delay_slot = False
        elif is_microblaze():
            # only the branches with `d` (e.g., `brid`, `bneid` and `rtsd`) have the delay slot
            delay_slot = insn.mnemonic.endswith("d")
        elif is_sh4():
            # `bt` and `bf` have no delay slot (`bt.s` and `bf.s` have)
            if insn.mnemonic in ["bt", "bf"]:
                delay_slot = False
        return delay_slot

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("core",))
    @require_arch_set
    def do_invoke(self, args):
        from gef.commands.debugging.other import SimpleInternalTemporaryBreakpoint
        try:
            if args.address is None:
                # the next of a branch with the delay slot is after the slot (e.g., the return address of `jal` of MIPS)
                if self.is_delayed_branch(get_insn()):
                    stop_addr = Disasm.gef_instruction_n(runtime.current_arch.pc, 2).address
                else:
                    stop_addr = Disasm.gef_instruction_n(runtime.current_arch.pc, 1).address
                # gdb warns about the LSB of Thumb, and finds the mode from the symbols or the current frame
                if is_arm32() or is_arm32_cortex_m():
                    stop_addr &= ~1
            else:
                stop_addr = args.address
        except gdb.error as e:
            err(e)
            return
        # `until` command has a bug(?) because sometimes fail,
        # so we should use `tbreak` and `continue` instead of `until`.
        bp = SimpleInternalTemporaryBreakpoint(loc=stop_addr)
        try:
            # gdb moves a breakpoint in an IT block of Thumb to the `it` instruction (gdb 13.1~ reports it)
            if args.address is None and stop_addr not in GefUtil.get_breakpoint_addresses(bp):
                bp.delete()
                gdb.execute("nexti")
            elif args.from_wrapper:
                gdb.execute("continue") # do not use c wrapper because cycle reference
            else:
                gdb.execute("c")
        except gdb.error as e:
            err(e)
        finally:
            if bp.is_valid():
                bp.delete()
        return


@register_command
class XSkipCommand(GenericCommand):
    """Skip instructions easily."""

    _cmdline_ = "xskip"
    _category_ = "01-d. Debugging Support - Execution"
    _repeat_ = True

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("count", nargs="?", default=1, type=lambda x: AddressUtil.parse_address(x, signed=True),
                        help="the count to skip.")
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("core",))
    @require_arch_set
    def do_invoke(self, args):
        if args.count <= 0:
            err("Invalid count")
            return

        try:
            delay_slot = False
            if runtime.current_arch.has_delay_slot or runtime.current_arch.has_ret_delay_slot:
                # when stopped at a delay slot (e.g., by `si` of SPARC), the pending branch is also skipped
                insn = get_insn_prev()
                if insn is not None and XUntilCommand.is_delayed_branch(insn):
                    delay_slot = True
                for insn in Disasm.gef_disassemble(runtime.current_arch.pc, args.count):
                    if XUntilCommand.is_delayed_branch(insn):
                        delay_slot = True
            if delay_slot:
                warn("Since this is a delay slot enabled architecture, there may be side effects. Please be careful.")

            pc = runtime.current_arch.pc
            for _ in range(args.count):
                pc = Disasm.gef_instruction_n(pc, 1).address
            if is_hppa32():
                gdb.execute("set $pcoqh = {:#x}".format(pc))
                gdb.execute("set $pcoqt = {:#x}".format(Disasm.gef_instruction_n(pc, 1).address))
            elif is_sparc():
                gdb.execute("set $pc = {:#x}".format(pc))
                gdb.execute("set $npc = {:#x}".format(Disasm.gef_instruction_n(pc, 1).address))
            elif is_x86_16():
                # runtime.current_arch.pc is the linear address of CS:IP, but $pc is IP
                gdb.execute("set $pc = {:#x}".format(pc - runtime.current_arch.real2phys("$cs", 0)))
            elif is_arm32() or is_arm32_cortex_m():
                # `set $pc` does not advance ITSTATE (bit 10-15, 25-26), so the skipped ones in an IT block shift it
                cpsr = get_register(runtime.current_arch.flag_register)
                itstate = ((cpsr >> 8) & 0xfc) | ((cpsr >> 25) & 0b11)
                gdb.execute("set $pc = {:#x}".format(pc))
                if itstate:
                    for _ in range(args.count):
                        # ITAdvance() of the Arm ARM
                        if itstate & 0x7:
                            itstate = (itstate & 0xe0) | ((itstate << 1) & 0x1f)
                        else:
                            itstate = 0
                    cpsr = (cpsr & ~0x0600_fc00) | ((itstate & 0xfc) << 8) | ((itstate & 0b11) << 25)
                    gdb.execute("set {:s} = {:#x}".format(runtime.current_arch.flag_register, cpsr))
            else:
                gdb.execute("set $pc = {:#x}".format(pc))
        except gdb.error as e:
            err(e)
            return
        gdb.execute("context")
        return


@register_command
class InterruptAfterCommand(GenericCommand):
    """Continue and interrupt after the specified seconds."""

    _cmdline_ = "interrupt-after"
    _category_ = "01-d. Debugging Support - Execution"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("seconds", metavar="SECONDS", type=float, help="the seconds to wait before interrupting.")
    parser.add_argument("-q", "--quiet", action="store_true", help="do not show the countdown.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 3      # continue and interrupt after 3 seconds",
        "{0:s} 0.5    # continue and interrupt after 0.5 seconds",
        "{0:s} -q 3   # same as above, but do not show the countdown",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "If the inferior stops earlier (e.g., breakpoint, Ctrl+C), the interrupt is canceled.",
        "Only when qemu-user or pin, SIGTRAP is sent instead of `interrupt`, as with `continue-for-qemu-user`.",
    ])

    # GDB API is not thread-safe, so the countdown thread posts the following to the main thread.
    # They do nothing once the inferior has stopped by itself.
    def show(self, msg, stopped):
        if stopped.is_set():
            return
        # The leading `\r` overwrites `^C` echoed by the terminal, and the trailing one lets the inferior's output
        # overwrite the countdown. The stop message of GDB starts with a newline, so the countdown is left.
        gef_print("\r" + msg + "\r", end="")
        gdb.flush()
        return

    def interrupt(self, pid, stopped, interrupted):
        if stopped.is_set():
            return
        interrupted.set()
        if pid:
            os.kill(pid, signal.SIGTRAP)
            return
        # It does not work without the PID, as warned at the start
        if is_qemu_user() or is_pin():
            return
        gdb.execute("interrupt")
        return

    def countdown(self, args, fmt, pid, stopped, interrupted):
        width = len(fmt.format(args.seconds))
        end_time = time.monotonic() + args.seconds
        while True:
            remain = end_time - time.monotonic()
            if remain <= 0:
                break
            if not args.quiet:
                gdb.post_event(functools.partial(self.show, fmt.format(remain).ljust(width), stopped))
            if stopped.wait(min(remain, 0.1)):
                return
        # erase the countdown
        if not args.quiet:
            gdb.post_event(functools.partial(self.show, " " * width, stopped))
        # The inferior may have stopped but GDB has not processed it yet. Interrupting it now leaves the signal
        # pending, which stops the next continue. So post it again to let GDB process such stop first.
        interrupt = functools.partial(self.interrupt, pid, stopped, interrupted)
        gdb.post_event(functools.partial(gdb.post_event, interrupt))
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        if not math.isfinite(args.seconds):
            err("Invalid seconds")
            return
        if args.seconds <= 0:
            err("Invalid seconds")
            return

        import threading

        # `interrupt` (= Ctrl+C) does not work for qemu-user or pin
        pid = None
        if is_qemu_user() or is_pin():
            pid = Pid.get_pid()
            if pid is None:
                warn("Could not get the PID of qemu-user or pin, so the inferior cannot be interrupted")

        fmt = "{:s} Interrupting in {{:.1f}} seconds".format(Color.colorify("[+]", "bold blue"))
        # Not kept in self, since a late posted event may run while the next invocation is waiting
        stopped = threading.Event()
        interrupted = threading.Event()
        thread = threading.Thread(target=self.countdown, args=(args, fmt, pid, stopped, interrupted), daemon=True)
        thread.start()
        try:
            gdb.execute("c") # use c wrapper
        except gdb.error as e:
            err(e)
        finally:
            stopped.set()
            thread.join()
        # the countdown is left above the stop message
        if not args.quiet and not interrupted.is_set():
            info("Canceled the interrupt")
        return


@register_command
class ContinueAfterCommand(GenericCommand):
    """Continue after the specified seconds."""

    _cmdline_ = "continue-after"
    _category_ = "01-d. Debugging Support - Execution"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("seconds", metavar="SECONDS", type=float, help="the seconds to wait before continuing.")
    parser.add_argument("-q", "--quiet", action="store_true", help="do not show the countdown.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 3      # continue after 3 seconds",
        "{0:s} 0.5    # continue after 0.5 seconds",
        "{0:s} -q 3   # same as above, but do not show the countdown",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Waiting can be canceled with Ctrl+C.",
    ])

    def countdown(self, args):
        fmt = "{:s} Continuing in {{:.1f}} seconds (Ctrl+C to cancel)".format(Color.colorify("[+]", "bold blue"))
        width = len(fmt.format(args.seconds))
        end_time = time.monotonic() + args.seconds
        try:
            while True:
                remain = end_time - time.monotonic()
                if remain <= 0:
                    break
                if not args.quiet:
                    gef_print("\r" + fmt.format(remain).ljust(width) + "\r", end="")
                    gdb.flush()
                time.sleep(min(remain, 0.1))
        except KeyboardInterrupt:
            # also erase `^C` echoed by the terminal
            gef_print("\r" + " " * width + "\r", end="")
            info("Canceled")
            return False

        if not args.quiet:
            gef_print("\r" + " " * width + "\r", end="")
        return True

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        if not math.isfinite(args.seconds):
            err("Invalid seconds")
            return
        if args.seconds <= 0:
            err("Invalid seconds")
            return

        if not self.countdown(args):
            return
        try:
            gdb.execute("c") # use c wrapper
        except gdb.error as e:
            err(e)
        return


@register_command
class ExecUntilCommand(GenericCommand):
    """The base command to execute until specific condition."""

    _cmdline_ = "exec-until"
    _category_ = "01-d. Debugging Support - Execution"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    if (sys.version_info.major, sys.version_info.minor) >= (3, 7):
        subparsers = parser.add_subparsers(title="command", dest="command", required=True)
    else:
        subparsers = parser.add_subparsers(title="command")
    subparsers.add_parser("call")
    subparsers.add_parser("jmp")
    subparsers.add_parser("syscall")
    subparsers.add_parser("ret")
    subparsers.add_parser("all-branch")
    subparsers.add_parser("indirect-branch")
    subparsers.add_parser("memaccess")
    subparsers.add_parser("keyword")
    subparsers.add_parser("cond")
    subparsers.add_parser("user-code")
    subparsers.add_parser("libc-code")
    subparsers.add_parser("secure-world")
    subparsers.add_parser("region-change")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} call                                 # execute until call instruction",
        "{0:s} jmp                                  # execute until jmp instruction",
        "{0:s} syscall                              # execute until syscall instruction",
        "{0:s} ret                                  # execute until ret instruction",
        "{0:s} all-branch                           # execute until call/jmp/ret instruction",
        "{0:s} indirect-branch                      # execute until indirect branch instruction (x64/x86 only)",
        "{0:s} memaccess                            # execute until memory access instruction",
        '{0:s} keyword "call +r[ab]x"               # execute until specified keyword (regex)',
        '{0:s} cond "$rax==0xdead && $rbx==0xcafe"  # execute until the specified condition is met',
        "{0:s} user-code                            # execute until user code",
        "{0:s} libc-code                            # execute until libc code",
        "{0:s} secure-world                         # execute until secure world (ARM/ARM64 only)",
        "{0:s} region-change                        # execute until a different region (e.g., binary itself -> libc)",
    ]).format(_cmdline_)

    def __init__(self, *args, **kwargs):
        prefix = kwargs.get("prefix", True)
        super().__init__(prefix=prefix)
        return

    def check_jump_taken(self, insn):
        if not runtime.current_arch.is_jump(insn):
            return False

        if (self.args.only_taken, self.args.only_not_taken) == (False, False):
            return True

        if (self.args.only_taken, self.args.only_not_taken) == (True, False):
            if runtime.current_arch.is_conditional_branch(insn):
                taken, _reason = runtime.current_arch.is_branch_taken(insn)
                return taken
            else:
                return True # non-conditional, so always jump

        if (self.args.only_taken, self.args.only_not_taken) == (False, True):
            if runtime.current_arch.is_conditional_branch(insn):
                taken, _reason = runtime.current_arch.is_branch_taken(insn)
                return taken is False
            else:
                return False # non-conditional, so always jump
        raise ValueError("check_jump_taken: unexpected filter combination")

    def remember_stop(self, event):
        self.stop_event = event
        Cache.reset_gef_caches()
        return

    @staticmethod
    def is_caught_syscall():
        from gef.commands.debugging.context import SyscallArgsCommand
        caught = []
        for line in gdb.execute("info breakpoints", to_string=True).splitlines():
            m = re.match(r"\d+\s+catchpoint\s+\S+\s+y\s+syscalls? \"(.+)\"", line)
            if m:
                caught += [x.strip() for x in m.group(1).split(",")]
        if not caught:
            return False
        _reg, nr = SyscallArgsCommand.get_nr()
        names = ["<any syscall>", str(nr)]
        syscall_table = Syscall.get_syscall_table(current_insn=True)
        if syscall_table and nr in syscall_table.nr_table:
            names.append(syscall_table.nr_table[nr].name)
        return any(name in caught for name in names)

    @staticmethod
    def requires_continue(insn):
        # A single-step never stops at syscall entry, and some hypervisors drop x86 watchpoint hits during it.
        if is_qemu_system() or is_kgdb() or is_vmware():
            return False
        # `c` of xuntil runs backward in the reverse execution, so the breakpoint at the next address is never hit
        if gdb.parameter("exec-direction") == "reverse":
            return False
        if runtime.current_arch.is_syscall(insn):
            # has_syscall_delay_slot is also true for s390x, SPARC, etc., but only `be,l` of HPPA has a delay slot
            if is_hppa32():
                return False
            return ExecUntilCommand.is_caught_syscall()
        if not is_x86() or insn.is_branch:
            return False
        watchpoint_types = (gdb.BP_HARDWARE_WATCHPOINT, gdb.BP_READ_WATCHPOINT, gdb.BP_ACCESS_WATCHPOINT)
        if not any(bp.enabled and bp.type in watchpoint_types for bp in gdb.breakpoints()):
            return False
        return ExecUntilMemaccessCommand.is_memory_access(insn)

    @staticmethod
    def is_user_stop(event):
        from gef.commands.debugging.other import SecondBreakpoint, SimpleInternalTemporaryBreakpoint
        if isinstance(event, gdb.SignalEvent):
            return True
        reason = getattr(event, "details", {}).get("reason")
        if reason in ("end-stepping-range", "function-finished"):
            return False
        if isinstance(event, gdb.BreakpointEvent):
            return any(not isinstance(bp, (SimpleInternalTemporaryBreakpoint, SecondBreakpoint)) for bp in event.breakpoints)
        if reason is not None:
            return True
        stop = GefUtil.get_stop_reason()
        return stop is None or not stop["stepped"]

    def exec_step(self, command, insn=None):
        from gef.commands.debugging.other import TimeoutCommand

        if insn and command in ("si", "ni") and self.requires_continue(insn):
            command = "xuntil"
        self.stop_event = None
        gdb.execute(command)
        if not is_alive():
            return True
        # SIGTRAP sent by timeout to qemu-user or pin is taken as the end of the stepi
        if TimeoutCommand.expired:
            return True
        return ExecUntilCommand.is_user_stop(self.stop_event)

    def exec_next(self):
        from gef.commands.debugging.context import ContextCodeCommand

        self.err = None

        prev_addr = -1
        with ContextManager.redirect_output() as write_stdout, ContextManager.suspend_stop_handler():
            try:
                with EventHooking.temporary("stop", self.remember_stop):
                    count = 0
                    while True:
                        # progress
                        if not self.args.print_insn and count % 100 == 0:
                            write_stdout([b"\r|", b"\r/", b"\r-", b"\r\\"][count // 100 % 4])

                        # backup
                        prev_prev_addr = prev_addr
                        prev_addr = runtime.current_arch.pc

                        # execute 1 instruction
                        insn = get_insn()
                        is_lib_call = False
                        if self.args.skip_lib:
                            # e.g., `bl <0000001a.plt_call.puts@@GLIBC_2.17>` of PPC64 calls a stub in the binary
                            if re.search(r"@plt>|\.plt_call\.", str(insn)):
                                is_lib_call = True
                            # e.g., `jalr t9` of MIPS and `call QWORD PTR [rip+0x2e9f]` of -fno-plt call the library
                            elif runtime.current_arch.is_call(insn):
                                target = ContextCodeCommand.get_branch_addr(insn)
                                if target is not None:
                                    target_section = ProcessMap.lookup(target).section
                                    section = ProcessMap.lookup(insn.address).section
                                    if target_section and section and target_section.path != section.path:
                                        is_lib_call = True
                        if self.args.use_ni or is_lib_call:
                            stopped = self.exec_step("ni", insn) # use ni wrapper
                        else:
                            stopped = self.exec_step("si", insn) # use si wrapper

                        if stopped:
                            break
                        insn = get_insn()

                        # $pc is not changed
                        if (
                            prev_prev_addr == prev_addr == runtime.current_arch.pc and runtime.current_arch.is_jump(insn)
                            and not runtime.current_arch.is_conditional_branch(insn)
                        ):
                            self.err = "Detected infinite loop at {:#x}".format(prev_addr)
                            break

                        if self.args.print_insn:
                            write_stdout((str(insn) + "\n").encode())

                        # found and break
                        if self.is_target_insn(insn) and (self.err or runtime.current_arch.pc not in self.args.exclude):
                            break

                        count += 1

            except KeyboardInterrupt:
                pass

            except Exception:
                if is_alive():
                    exc_type, exc_value, exc_traceback = sys.exc_info()
                    self.err = exc_value
                else:
                    pass

            # erase the progress also when stopped by others (e.g., breakpoint, exit)
            if not self.args.print_insn:
                write_stdout(b"\r \r")

        Cache.reset_gef_caches()
        if self.err:
            err(self.err)
        elif is_alive():
            gdb.execute("context")
        else:
            # GDB's message of the exit is also discarded with the output during the execution
            exitcode = gdb.convenience_variable("_exitcode")
            if exitcode is None:
                info("Inferior exited")
            else:
                info("Inferior exited with code {:d}".format(int(exitcode)))
        return

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):
        self.usage()
        return


@register_command
class ExecUntilCallCommand(ExecUntilCommand):
    """Execute until call instruction."""

    _cmdline_ = "exec-until call"
    _category_ = "01-d. Debugging Support - Execution"
    _repeat_ = True
    _aliases_ = ["next-call"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-I", "--print-insn", action="store_true", help="print each instruction during execution.")
    parser.add_argument("-n", "--use-ni", action="store_true", help="use `ni` instead of `si`.")
    parser.add_argument("-N", "--skip-lib", action="store_true",
                        help="use `ni` instead of `si` for a call to a library (e.g., `call xxx@plt`).")
    parser.add_argument("-e", "--exclude", action="append", type=AddressUtil.parse_address, default=[],
                        help="the address of the target instruction to ignore.")
    _syntax_ = parser.format_help()
    _example_ = None

    def __init__(self):
        super().__init__(prefix=False)
        return

    def is_target_insn(self, insn):
        return runtime.current_arch.is_call(insn)

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):
        self.exec_next()
        return


@register_command
class ExecUntilJumpCommand(ExecUntilCommand):
    """Execute until jmp instruction."""

    _cmdline_ = "exec-until jmp"
    _category_ = "01-d. Debugging Support - Execution"
    _repeat_ = True
    _aliases_ = ["next-jmp"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-I", "--print-insn", action="store_true", help="print each instruction during execution.")
    parser.add_argument("-n", "--use-ni", action="store_true", help="use `ni` instead of `si`.")
    parser.add_argument("-N", "--skip-lib", action="store_true",
                        help="use `ni` instead of `si` for a call to a library (e.g., `call xxx@plt`).")
    parser.add_argument("-e", "--exclude", action="append", type=AddressUtil.parse_address, default=[],
                        help="the address of the target instruction to ignore.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-t", "--only-taken", action="store_true", help="break only if jump will be taken.")
    group.add_argument("-T", "--only-not-taken", action="store_true", help="break only if jump will not be taken.")
    _syntax_ = parser.format_help()
    _example_ = None

    def __init__(self):
        super().__init__(prefix=False)
        return

    def is_target_insn(self, insn):
        return self.check_jump_taken(insn)

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):
        self.exec_next()
        return


@register_command
class ExecUntilIndirectBranchCommand(ExecUntilCommand):
    """Execute until indirect call/jmp instruction (x64/x86 only)."""

    _cmdline_ = "exec-until indirect-branch"
    _category_ = "01-d. Debugging Support - Execution"
    _repeat_ = True
    _aliases_ = ["next-indirect-branch"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-I", "--print-insn", action="store_true", help="print each instruction during execution.")
    parser.add_argument("-n", "--use-ni", action="store_true", help="use `ni` instead of `si`.")
    parser.add_argument("-N", "--skip-lib", action="store_true",
                        help="use `ni` instead of `si` for a call to a library (e.g., `call xxx@plt`).")
    parser.add_argument("-e", "--exclude", action="append", type=AddressUtil.parse_address, default=[],
                        help="the address of the target instruction to ignore.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-t", "--only-taken", action="store_true", help="break only if jump will be taken.")
    group.add_argument("-T", "--only-not-taken", action="store_true", help="break only if jump will not be taken.")
    _syntax_ = parser.format_help()
    _example_ = None

    def __init__(self):
        super().__init__(prefix=False)
        return

    def is_target_insn(self, insn):
        if runtime.current_arch.is_call(insn) or self.check_jump_taken(insn):
            operands = insn.split_last_operands(insn.operands)[0]
            operand = re.sub(r"<[^>]*>", "", X86.get_mnemonic_operands(insn, operands)[1]).strip()
            if "[" in operand or operand.startswith("*") or re.search(r"\b(?:cs|ds|es|fs|gs|ss):", operand, re.I):
                return True
            return operand.lstrip("%") in [reg.lstrip("$") for reg in runtime.current_arch.general_registers]
        return False

    @parse_args
    @only_if_gdb_running
    @only_if_specific_arch(arch=("x86_32", "x86_64"))
    def do_invoke(self, args):
        self.exec_next()
        return


@register_command
class ExecUntilAllBranchCommand(ExecUntilCommand):
    """Execute until call/jump/ret instruction."""

    _cmdline_ = "exec-until all-branch"
    _category_ = "01-d. Debugging Support - Execution"
    _repeat_ = True
    _aliases_ = ["next-all-branch"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-I", "--print-insn", action="store_true", help="print each instruction during execution.")
    parser.add_argument("-n", "--use-ni", action="store_true", help="use `ni` instead of `si`.")
    parser.add_argument("-N", "--skip-lib", action="store_true",
                        help="use `ni` instead of `si` for a call to a library (e.g., `call xxx@plt`).")
    parser.add_argument("-e", "--exclude", action="append", type=AddressUtil.parse_address, default=[],
                        help="the address of the target instruction to ignore.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-t", "--only-taken", action="store_true", help="break only if jump will be taken.")
    group.add_argument("-T", "--only-not-taken", action="store_true", help="break only if jump will not be taken.")
    _syntax_ = parser.format_help()
    _example_ = None

    def __init__(self):
        super().__init__(prefix=False)
        return

    def is_target_insn(self, insn):
        return runtime.current_arch.is_call(insn) or self.check_jump_taken(insn) or runtime.current_arch.is_ret(insn)

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):
        self.exec_next()
        return


@register_command
class ExecUntilSyscallCommand(ExecUntilCommand):
    """Execute until syscall instruction."""

    _cmdline_ = "exec-until syscall"
    _category_ = "01-d. Debugging Support - Execution"
    _repeat_ = True
    _aliases_ = ["next-syscall"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-I", "--print-insn", action="store_true", help="print each instruction during execution.")
    parser.add_argument("-n", "--use-ni", action="store_true", help="use `ni` instead of `si`.")
    parser.add_argument("-N", "--skip-lib", action="store_true",
                        help="use `ni` instead of `si` for a call to a library (e.g., `call xxx@plt`).")
    parser.add_argument("-f", "--filter", action="append", default=[], help="filter by specified syscall.")
    parser.add_argument("-i", "--ignore", action="append", default=[], help="ignore specified syscall.")
    parser.add_argument("-e", "--exclude", action="append", type=AddressUtil.parse_address, default=[],
                        help="the address of the target instruction to ignore.")
    _syntax_ = parser.format_help()
    _example_ = None

    def __init__(self):
        super().__init__(prefix=False)
        return

    def is_target_insn(self, insn):
        from gef.commands.debugging.context import SyscallArgsCommand
        if runtime.current_arch.is_syscall(insn):
            if not self.args.filter and not self.args.ignore:
                return True
            _reg, nr = SyscallArgsCommand.get_nr()
            syscall_table = Syscall.get_syscall_table(current_insn=True)
            if syscall_table is None:
                return True # for debug
            if nr not in syscall_table.nr_table:
                return True # for debug
            syscall_name = syscall_table.nr_table[nr].name
            if self.args.ignore and syscall_name in self.args.ignore:
                return False
            if self.args.filter:
                return syscall_name in self.args.filter
            else:
                return True
        return False

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("wine",))
    @require_arch_set
    def do_invoke(self, args):
        self.exec_next()
        return


@register_command
class ExecUntilRetCommand(ExecUntilCommand):
    """Execute until ret instruction."""

    _cmdline_ = "exec-until ret"
    _category_ = "01-d. Debugging Support - Execution"
    _repeat_ = True
    _aliases_ = ["next-ret"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-I", "--print-insn", action="store_true", help="print each instruction during execution.")
    parser.add_argument("-n", "--use-ni", action="store_true", help="use `ni` instead of `si`.")
    parser.add_argument("-N", "--skip-lib", action="store_true",
                        help="use `ni` instead of `si` for a call to a library (e.g., `call xxx@plt`).")
    parser.add_argument("-e", "--exclude", action="append", type=AddressUtil.parse_address, default=[],
                        help="the address of the target instruction to ignore.")
    _syntax_ = parser.format_help()
    _example_ = None

    def __init__(self):
        super().__init__(prefix=False)
        return

    def is_target_insn(self, insn):
        return runtime.current_arch.is_ret(insn)

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):
        self.exec_next()
        return


@register_command
class ExecUntilMemaccessCommand(ExecUntilCommand):
    """Execute until memory access instruction."""

    _cmdline_ = "exec-until memaccess"
    _category_ = "01-d. Debugging Support - Execution"
    _repeat_ = True
    _aliases_ = ["next-mem"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-I", "--print-insn", action="store_true", help="print each instruction during execution.")
    parser.add_argument("-n", "--use-ni", action="store_true", help="use `ni` instead of `si`.")
    parser.add_argument("-N", "--skip-lib", action="store_true",
                        help="use `ni` instead of `si` for a call to a library (e.g., `call xxx@plt`).")
    parser.add_argument("-e", "--exclude", action="append", type=AddressUtil.parse_address, default=[],
                        help="the address of the target instruction to ignore.")
    _syntax_ = parser.format_help()
    _example_ = None

    _note_ = "\n".join([
        "Classifies potential data accesses by instruction family for each architecture.",
        "Implicit stack accesses (e.g., push, pop, call, and ret on x86) are included.",
        "Address computations (e.g., lea on x86) and register-indirect branches are excluded.",
    ])

    def __init__(self):
        super().__init__(prefix=False)
        return

    @staticmethod
    def is_memory_access(insn):
        operands = insn.split_last_operands(insn.operands)[0]
        operand = re.sub(r"<[^>]*>", "", ",".join(operands))
        mnemo = insn.mnemonic.lower()
        if is_x86():
            mnemo, operand = X86.get_mnemonic_operands(insn, operands)
            operand = re.sub(r"<[^>]*>", "", operand)
            if mnemo in ("lea", "leaw", "leal", "leaq") or mnemo.startswith("nop"):
                return False
            if mnemo.startswith(("push", "pop", "enter", "leave", "xlat")) and mnemo != "popcnt":
                return True
            # also the far forms (e.g., `lcall`, `lret` of AT&T), but `sysret` and `sysexit` do not use the stack
            if X86.get_branch_mnemonic(insn) in ("call", "ret", "retf", "iret"):
                return True
            if re.fullmatch(r"(?:movs|cmps|scas|lods|stos|ins|outs)[bwlqd]?", mnemo) \
                    and not re.search(r"\b[xyz]mm\d+\b", operand):
                return True
            # the x87 registers (e.g., `st(1)`) are not memory
            operand = re.sub(r"\bst\(\d\)", "", operand)
            return "[" in operand or "(" in operand or bool(re.search(r"\b(?:[cdefgs]s):", operand))
        if is_arm32() or is_arm32_cortex_m():
            # `lda` and `stl` are acquire/release of ARMv8 (e.g., `ldaex`, `stlb`)
            return mnemo.startswith((
                "ldr", "str", "ldm", "stm", "lda", "stl", "push", "pop",
                "vld", "vst", "vpush", "vpop", "swp", "tbb", "tbh", "ldc", "stc", "srs", "rfe"
            ))
        if is_arm64():
            # FEAT_MOPS (e.g., `cpyfp`, `setp`, but not `cpy` and `setf8`), and `dc zva` zeroes a cache line
            if re.fullmatch(r"cpyf?[pme]\w*|setg?[pme]\w*", mnemo):
                return True
            if mnemo == "dc" and operands and operands[0] in ("zva", "gva", "gzva"):
                return True
            return mnemo.startswith(("ld", "st", "cas", "swp"))
        if runtime.current_arch.arch == "RISCV":
            return bool(re.fullmatch(
                r"(?:c\.)?(?:f?[ls][bdhwq](?:u|sp)?|(?:amo\w+|lr|sc)\.[wd](?:\.\w+)?)"
                r"|v[ls](?:e\d|[ou]x|se|s?seg|[1248]r).*|v[ls]m\.v|cm\.(?:push|pop\w*)", mnemo
            ))
        if runtime.current_arch.arch == "MIPS":
            # also `save` and `restore` of MIPS16e, `lwm` and `swp` of microMIPS, and the PC-relative loads of R6
            return bool(re.fullmatch(
                r"[ls][bdhw](?:u|l|r)?|ll[d]?|sc[d]?|[ls][dw]c[123]|[ls][dw]xc1|u[ls][hw]"
                r"|save|restore(?:\.jrc)?|[ls][wd][mp](?:16|32)?|l(?:w|wu|d)pc", mnemo
            ))
        if is_or1k():
            return bool(re.fullmatch(r"l\.(?:l[bhw][sz]|s[bhw]|lwa|swa)", mnemo))
        if runtime.current_arch.arch == "SPARC":
            # `st %g0, [ %o0 ]` is shown as `clr [ %o0 ]`, while `clr %o0` is a register move
            if mnemo.startswith("clr"):
                return "[" in operand
            return mnemo != "stbar" and mnemo.startswith(("ld", "st", "cas", "swap"))
        if runtime.current_arch.arch in ("PPC", "LOONGARCH"):
            # `lvsl` and `lvsr` of PPC only compute a permutation, and `vldi` of LoongArch loads an immediate
            if mnemo in ("lwsync", "lvsl", "lvsr", "vldi", "xvldi"):
                return False
            # `dcbz` of PPC zeroes a cache line
            if mnemo in ("dcbz", "dcbzl"):
                return True
            # the prefixed instructions of Power10 (e.g., `pld`, `pstd`, but not `pla`)
            if runtime.current_arch.arch == "PPC" and mnemo.startswith("p"):
                mnemo = mnemo[1:]
            return mnemo.startswith((
                "ld", "st", "lb", "lh", "lw", "lq", "lf", "lv", "lx", "fld", "fst",
                "vld", "vst", "xvld", "xvst", "ll.", "sc.", "am", "cas", "swap"
            ))
        if is_s390x():
            if re.fullmatch(
                r"(?:l(?:g|gf|lgf|h|gh|lh|lgh)?|st[gh]?|c(?:g|gf|h|gh|l|lg|lgf|lh|lgh)?|pfd|ex)rl"
                r"|(?:mv|cl)cl[eu]?|mvst|clst|srstu?|cksm|cuse", mnemo
            ):
                return True
            if re.fullmatch(
                r"la[ey]?|laey|lcbb|ecag|nop|s[lr][al][gk]?|s[lr]d[al]|rllg?|v(?:es(?:l|ra|rl)|erll|lgv|lvg)[bhfg]?"
                r"|b(?!i).*|cl?g?[ri]b\w*", mnemo
            ):
                return False
            return "(" in operand
        if is_sh4():
            return mnemo not in ("jmp", "jsr", "mova") and (mnemo.startswith("mov.") or "@" in operand)
        if is_m68k():
            # `bsr.w` of capstone is not judged by is_call
            if mnemo.startswith(("pea", "link", "unlk", "rt", "bsr")) or runtime.current_arch.is_call(insn):
                return True
            if mnemo.startswith("lea") or runtime.current_arch.is_jump(insn):
                return False
            # capstone uses the Motorola syntax (e.g., `move.l $4(a7), d0`, `move.l d0, $80002010.l`)
            if Config.get("context_code.use_capstone"):
                return "(" in operand or bool(re.search(r"\$[0-9a-f]+\.[lw]\b", operand))
            return "@" in operand or bool(re.search(r"(?:^|,)\s*0x[0-9a-f]+\s*(?:,|$)", operand))
        if is_alpha():
            return bool(re.fullmatch(r"ld(?:[bw]u|[lq](?:_[lu])?|[fgst])|st(?:[bwlq]|[lq]_[cu]|[fgst])", mnemo))
        if runtime.current_arch.arch == "HPPA":
            return bool(re.fullmatch(r"f?(?:ld|st)(?:[bhwd]|c[wd]|d?by)[asxm]{0,2}", mnemo.split(",")[0]))
        if is_nios2():
            return mnemo.startswith(("ld", "st", "push.n", "pop.n"))
        if is_microblaze():
            return bool(re.fullmatch(r"(?:l(?:bu|hu|w|l)|s[bhwl])(?:i|r|x|ea)?", mnemo)) # codespell:ignore
        if is_xtensa():
            return bool(re.fullmatch(
                r"(?:l(?:8ui|16[su]i|32(?:i|r|ai|e|ex)|d(?:inc|dec))|s(?:8i|16i|32(?:i|ri|c1i|e|ex|nb)))"
                r"(?:\.n)?|[ls]s[ix]u?", mnemo
            ))
        if is_cris():
            return mnemo in ("push", "pop") or "[" in operand
        if runtime.current_arch.arch == "ARC":
            return bool(re.fullmatch(
                r"(?:ld|st)(?:[bhwdl]|dl)?(?:_s)?|(?:push|pop)l?_s|enter_s|leave_s|ex"
                r"|(?:llock|scond)[dl]?|prefetchw?", mnemo.split(".")[0]
            )) # codespell:ignore
        if is_csky():
            if mnemo in ("jmpi", "jsri", "nie", "nir"):
                return True
            return mnemo != "stop" and not mnemo.startswith("fsto") and mnemo.startswith(
                ("ld", "st", "lrw", "lrs", "srs", "push", "pop", "ipush", "ipop", "fld", "fst", "vld", "vst"))
        return "[" in operand

    def is_target_insn(self, insn):
        return self.is_memory_access(insn)

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):
        self.exec_next()
        return


@register_command
class ExecUntilKeywordReCommand(ExecUntilCommand):
    """Execute until an instruction matching the specified regex."""

    _cmdline_ = "exec-until keyword"
    _category_ = "01-d. Debugging Support - Execution"
    _repeat_ = True
    _aliases_ = ["next-keyword"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-I", "--print-insn", action="store_true", help="print each instruction during execution.")
    parser.add_argument("-n", "--use-ni", action="store_true", help="use `ni` instead of `si`.")
    parser.add_argument("-N", "--skip-lib", action="store_true",
                        help="use `ni` instead of `si` for a call to a library (e.g., `call xxx@plt`).")
    parser.add_argument("-e", "--exclude", action="append", type=AddressUtil.parse_address, default=[],
                        help="the address of the target instruction to ignore.")
    parser.add_argument("keyword", metavar="KEYWORD", type=re.compile, nargs="+",
                        help="filter by specified regex keyword.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        '{0:s} "call +r[ab]x"                         # execute until specified keyword',
        '{0:s} "(push|pop) +(r[a-d]x|r[ds]i|r[sb]p)"  # another example',
        '{0:s} "mov +rax, QWORD PTR \\\\["              # another example (needs double escaping)',
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "KEYWORD is searched in `MNEMONIC OPERAND, OPERAND, ...` (e.g., `mov rax, QWORD PTR [rbp-0x8]`).",
        "It does not include the address and the symbol of the instruction.",
    ])

    def __init__(self):
        super().__init__(prefix=False)
        return

    def is_target_insn(self, insn):
        # str(insn) also has the address and the symbol (e.g., `<syscall@plt>`), and pads the mnemonic with spaces
        text = "{:s} {:s}".format(insn.mnemonic, ", ".join(insn.operands)).strip()
        for re_pattern in self.args.keyword:
            if re_pattern.search(text):
                return True
        return False

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):
        self.exec_next()
        return


@register_command
class ExecUntilCondCommand(ExecUntilCommand):
    """Execute until the specified condition is met."""

    _cmdline_ = "exec-until cond"
    _category_ = "01-d. Debugging Support - Execution"
    _repeat_ = True
    _aliases_ = ["next-cond"]

    RE_QUOTED = r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-I", "--print-insn", action="store_true", help="print each instruction during execution.")
    parser.add_argument("-n", "--use-ni", action="store_true", help="use `ni` instead of `si`.")
    parser.add_argument("-N", "--skip-lib", action="store_true",
                        help="use `ni` instead of `si` for a call to a library (e.g., `call xxx@plt`).")
    parser.add_argument("-e", "--exclude", action="append", type=AddressUtil.parse_address, default=[],
                        help="the address of the target instruction to ignore.")
    parser.add_argument("condition", metavar="CONDITION", help="filter by condition.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        '{0:s} "$rax==0xdead && $rbx==0xcafe"  # execute until the specified condition is met',
        '{0:s} "*(int*)$rbx==0x12"             # memory access is supported',
        '{0:s} "$ALL_REG==0x34"                # compare with all regs. e.g., `($rax==0x34||$rbx==0x34||...)`',
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False)
        return

    def is_target_insn(self, insn):
        try:
            v = gdb.parse_and_eval(self.condition)
            # comparing a structure or an array also raises gdb.error
            is_bool = v in [0x0, 0x1]
        except gdb.error as e:
            self.err = "Could not evaluate condition: {}".format(e)
            return True
        if not is_bool:
            self.err = "condition result should be True or False"
            return True
        return bool(v)

    def expand_condition(self, condition):
        quoted = self.RE_QUOTED
        matches = re.compile(quoted + r"|\$ALL_REG\b\s*==\s*")
        tokens = re.compile(quoted + r"|[()\[\]{}]|&&|\|\||==|!=|::|[&^|?:,]")
        if hasattr(runtime.current_arch, "general_registers"):
            regs = list(runtime.current_arch.general_registers)
        else:
            regs = list(runtime.current_arch.all_registers)
        if hasattr(runtime.current_arch, "flag_register") and runtime.current_arch.flag_register in regs:
            regs.remove(runtime.current_arch.flag_register)
        result = ""
        position = 0
        for match in matches.finditer(condition):
            if not match.group().startswith("$ALL_REG") or match.start() < position:
                continue
            end = len(condition)
            depth = 0
            for token in tokens.finditer(condition, match.end()):
                value = token.group()
                if value[0] in "\"'":
                    continue
                # the scope operator (e.g., `ns::v`)
                if value == "::":
                    continue
                if value in "([{":
                    depth += 1
                elif value in ")]}":
                    if depth == 0:
                        end = token.start()
                        break
                    depth -= 1
                elif depth == 0:
                    # `&` is unary at the beginning or after a cast (e.g., `&main`, `(long)&buf`), where 0 can follow
                    if value == "&":
                        try:
                            gdb.parse_and_eval(condition[match.end():token.start()] + " 0")
                            continue
                        except gdb.error:
                            pass
                    end = token.start()
                    break
            value = condition[match.end():end].strip()
            result += condition[position:match.start()]
            result += "(" + "||".join("{:s}==({:s})".format(regname, value) for regname in regs) + ")"
            position = end
        return result + condition[position:]

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):
        condition = args.condition
        if re.search(r"\+\+|--|<<=|>>=|(?<![><!=])=(?!=)", re.sub(self.RE_QUOTED, "", condition)):
            err("Do not use assignment or increment/decrement in a condition; use `==` for comparisons")
            return

        condition = self.expand_condition(condition)

        info("Condition: {:s}".format(condition))
        self.condition = condition
        self.err = None
        self.is_target_insn(None)
        if self.err:
            err(self.err)
            return
        self.exec_next()
        return


@register_command
class ExecUntilUserCodeCommand(ExecUntilCommand):
    """Execute until instruction in user-code."""

    _cmdline_ = "exec-until user-code"
    _category_ = "01-d. Debugging Support - Execution"
    _repeat_ = True
    _aliases_ = ["next-user-code"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-I", "--print-insn", action="store_true", help="print each instruction during execution.")
    parser.add_argument("-n", "--use-ni", action="store_true", help="use `ni` instead of `si`.")
    parser.add_argument("-N", "--skip-lib", action="store_true",
                        help="use `ni` instead of `si` for a call to a library (e.g., `call xxx@plt`).")
    parser.add_argument("-e", "--exclude", action="append", type=AddressUtil.parse_address, default=[],
                        help="the address of the target instruction to ignore.")
    _syntax_ = parser.format_help()
    _example_ = None

    def __init__(self):
        super().__init__(prefix=False)
        return

    def is_target_insn(self, insn):
        for p in self.code_addrs:
            if p.page_start <= insn.address < p.page_end:
                return True
        return False

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @require_arch_set
    def do_invoke(self, args):
        # the local file may be a copy at another path from the remote one (e.g., gdbserver in docker)
        filepath = Path.get_binary_map_path()
        if filepath is None:
            return

        maps = ProcessMap.get_process_maps()
        code_addrs = []
        for p in maps:
            if not p.permission.value & Permission.EXECUTE:
                continue
            if p.path in (filepath, filepath + " (deleted)"):
                code_addrs.append(p)
        self.code_addrs = code_addrs
        if not self.code_addrs:
            err("Could not find code address")
            return
        self.exec_next()
        return


@register_command
class ExecUntilLibcCodeCommand(ExecUntilCommand):
    """Execute until instruction in libc code."""

    _cmdline_ = "exec-until libc-code"
    _category_ = "01-d. Debugging Support - Execution"
    _repeat_ = True
    _aliases_ = ["next-libc-code"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-I", "--print-insn", action="store_true", help="print each instruction during execution.")
    parser.add_argument("-n", "--use-ni", action="store_true", help="use `ni` instead of `si`.")
    parser.add_argument("-N", "--skip-lib", action="store_true",
                        help="use `ni` instead of `si` for a call to a library (e.g., `call xxx@plt`).")
    parser.add_argument("-e", "--exclude", action="append", type=AddressUtil.parse_address, default=[],
                        help="the address of the target instruction to ignore.")
    _syntax_ = parser.format_help()
    _example_ = None

    def __init__(self):
        super().__init__(prefix=False)
        return

    def is_target_insn(self, insn):
        for p in self.libc_addrs:
            if p.page_start <= insn.address < p.page_end:
                return True
        return False

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        maps = ProcessMap.get_process_maps()
        libc_pattern = r"libc-2\.\d+\.so|libc\.so(?:\.6)?|libuClibc-.*\.so|(?:ld-musl|libc\.musl)-[\w-]+\.so\.1"
        libc_pattern = "(?:{})".format(libc_pattern) + r"(?: \(deleted\))?"
        libc_addrs = []
        for p in maps:
            if p.permission.value & Permission.EXECUTE and re.fullmatch(libc_pattern, os.path.basename(p.path)):
                libc_addrs.append(p)
        self.libc_addrs = libc_addrs
        if not self.libc_addrs:
            err("Could not find libc address")
            return
        self.exec_next()
        return


@register_command
class ExecUntilSecureWorldCommand(ExecUntilCommand):
    """Execute until instruction in the secure-world (ARM/ARM64 only)."""

    _cmdline_ = "exec-until secure-world"
    _category_ = "01-d. Debugging Support - Execution"
    _repeat_ = True
    _aliases_ = ["next-secure-world"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-I", "--print-insn", action="store_true", help="print each instruction during execution.")
    parser.add_argument("-n", "--use-ni", action="store_true", help="use `ni` instead of `si`.")
    parser.add_argument("-e", "--exclude", action="append", type=AddressUtil.parse_address, default=[],
                        help="the address of the target instruction to ignore.")
    _syntax_ = parser.format_help()
    _example_ = None

    def __init__(self):
        super().__init__(prefix=False)
        return

    def is_target_insn(self, _insn):
        return is_in_secure()

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system",))
    @only_if_specific_arch(arch=("ARM32", "ARM64"))
    def do_invoke(self, args):
        self.args.skip_lib = False

        if not is_support_secure_world():
            err("Could not find secure-world")
            return

        self.exec_next()
        return


@register_command
class ExecUntilRegionChangeCommand(ExecUntilCommand):
    """Execute until a different region."""

    _cmdline_ = "exec-until region-change"
    _category_ = "01-d. Debugging Support - Execution"
    _repeat_ = True
    _aliases_ = ["next-region-change"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-I", "--print-insn", action="store_true", help="print each instruction during execution.")
    parser.add_argument("-n", "--use-ni", action="store_true", help="use `ni` instead of `si`.")
    parser.add_argument("-e", "--exclude", action="append", type=AddressUtil.parse_address, default=[],
                        help="the address of the target instruction to ignore.")
    _syntax_ = parser.format_help()
    _example_ = None

    def __init__(self):
        super().__init__(prefix=False)
        return

    def is_target_insn(self, insn):
        if self.initial_map_start <= insn.address < self.initial_map_end:
            return False
        return True

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @require_arch_set
    def do_invoke(self, args):
        self.args.skip_lib = False

        start_range = ProcessMap.lookup(runtime.current_arch.pc)
        if not start_range.valid:
            err("Invalid address")
            return
        # readable, but not in the memory map (e.g., context.disable_vmmap, an unexplored region of qemu-user)
        if start_range.section is None:
            err("Could not find the memory region of {:#x}".format(runtime.current_arch.pc))
            return
        self.initial_map_start = start_range.section.page_start
        self.initial_map_end = start_range.section.page_end

        self.exec_next()
        return


@register_command
class CallTraceCommand(ExecUntilCommand):
    """Trace call, ret, and syscall using exec-until."""

    _cmdline_ = "call-trace"
    _category_ = "01-d. Debugging Support - Execution"
    _repeat_ = True

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", "--print-args", action="store_true",
                        help="dump arguments, return value, and syscall args.")
    parser.add_argument("-s", "--syscall-only", action="store_true",
                        help="trace syscall only.")
    parser.add_argument("-N", "--no-file-output", action="store_true",
                        help="disable writing trace output to a file.")
    _syntax_ = parser.format_help()
    _example_ = None

    def __init__(self):
        super().__init__(prefix=False)
        return

    def call_trace(self):

        def write_trace(msg):
            if isinstance(msg, str):
                msg = String.str2bytes(msg)

            write_stdout(msg)

            if self.args.no_file_output:
                return

            msg = String.bytes2str(msg)
            msg = Color.remove_color(msg)
            self.output_fd.write(msg)
            self.output_fd.flush()
            return

        def print_insn(insn, indent):
            colors_table = [
                Color.redify,
                Color.greenify,
                Color.blueify,
                Color.yellowify,
            ]
            color_func = colors_table[(indent // 2) % len(colors_table)]
            insn_b = String.str2bytes(color_func(str(insn)))
            msg = b" " * indent + insn_b + b"\n"
            write_trace(msg)
            return

        def print_registers(regs, indent):
            res = gdb.execute("registers {:s}".format(regs), to_string=True)
            res = "\n".join(" " * indent + x for x in res.splitlines()) + "\n"
            write_trace(res)
            return

        self.err = None

        prev_addr = -1
        next_should_print = False # flag to dump instructions to which calls and rets are jumped
        pending_syscall_ret_indent = None
        pending_syscall_ret_regs = []
        pending_regs = None # (registers, indent) to dump after the delay slot
        delay_slot_addr = None
        call_sps = [] # the sp at the entry of each callee whose stack is not released, for the depth
        called = False
        returned = False
        with ContextManager.redirect_output() as write_stdout, ContextManager.suspend_stop_handler():
            try:
                with EventHooking.temporary("stop", self.remember_stop):
                    while True:
                        # backup
                        prev_prev_addr = prev_addr
                        prev_addr = runtime.current_arch.pc

                        insn = get_insn()

                        # the delay slot runs before the target of a call or ret, so it is not the target
                        in_delay_slot = runtime.current_arch.pc == delay_slot_addr
                        delay_slot_addr = None
                        if in_delay_slot:
                            if self.exec_step("si", insn): # use si wrapper
                                break
                            continue

                        # print syscall ret
                        if pending_syscall_ret_indent is not None:
                            if self.args.print_args:
                                indent = pending_syscall_ret_indent
                                write_trace(" " * indent + "[+] Syscall return\n")
                                if pending_syscall_ret_regs:
                                    print_registers(" ".join(pending_syscall_ret_regs), indent)
                            pending_syscall_ret_indent = None

                        # print the arguments or the return value set in the delay slot
                        if pending_regs is not None:
                            print_registers(*pending_regs)
                            pending_regs = None

                        # the depth is the number of the calls whose stack is not released (e.g., by longjmp)
                        if runtime.current_arch.stack_grow_down:
                            sp = runtime.current_arch.sp
                        else:
                            sp = -runtime.current_arch.sp
                        # r15 of SH4 in an atomic sequence of gUSA has its negative size, and r1 has the sp
                        # (prepare_stack of arch/sh/kernel/cpu/sh3/entry.S)
                        if is_sh4() and sp >= 0xc000_0000:
                            sp = get_register("$r1")
                        # the delay slot of a call may change sp (e.g., `jsr @r0; add #-4,r15` of SH4)
                        if called:
                            call_sps.append(sp)
                        called = False
                        while call_sps and call_sps[-1] < sp:
                            call_sps.pop()
                        # x86 and m68k pop the return address by a ret, so the caller runs above the sp at the entry
                        # (the ret of `_dl_runtime_resolve` of i386 goes to the resolved one with the same sp).
                        # The others return with the same sp.
                        if is_x86() or is_m68k():
                            pass
                        elif returned and call_sps and call_sps[-1] == sp:
                            call_sps.pop()
                        returned = False
                        print_indent = len(call_sps) * 2

                        # a conditional call or ret falls through if it is not taken
                        is_taken = True
                        if runtime.current_arch.is_call(insn) or runtime.current_arch.is_ret(insn):
                            if runtime.current_arch.is_conditional_branch(insn):
                                is_taken, _ = runtime.current_arch.is_branch_taken(insn)

                        # call or ret or syscall
                        if runtime.current_arch.is_call(insn) and is_taken is not False:
                            if not self.args.syscall_only:
                                print_insn(insn, print_indent)
                                if self.args.print_args:
                                    pending_regs = (" ".join(runtime.current_arch.function_parameters), print_indent)
                                next_should_print = True
                                called = True
                        elif runtime.current_arch.is_ret(insn) and is_taken is not False:
                            if not self.args.syscall_only:
                                print_insn(insn, print_indent)
                                # x86_16 has no return register, since it differs for each function
                                if self.args.print_args and runtime.current_arch.return_register:
                                    pending_regs = (runtime.current_arch.return_register, print_indent)
                                next_should_print = True
                                returned = True
                        elif runtime.current_arch.is_syscall(insn):
                            print_insn(insn, print_indent)
                            if self.args.print_args:
                                res = gdb.execute("syscall-args", to_string=True)
                                res = "\n".join(" " * print_indent + x for x in res.splitlines()) + "\n"
                                write_trace(res)
                                pending_syscall_ret_indent = print_indent
                                # the return registers of x86_16 (DOS) differ for each syscall
                                syscall_table = Syscall.get_syscall_table(current_insn=True)
                                _, nr = SyscallArgsCommand.get_nr()
                                if syscall_table and nr in syscall_table.nr_table:
                                    pending_syscall_ret_regs = syscall_table.nr_table[nr].ret_regs
                                elif runtime.current_arch.return_register:
                                    pending_syscall_ret_regs = [runtime.current_arch.return_register]
                                else:
                                    pending_syscall_ret_regs = []
                            next_should_print = False
                        else:
                            if next_should_print:
                                print_insn(insn, print_indent)
                            next_should_print = False

                        # the delay slot may set the arguments or the return value (e.g., `jal g; addiu a0,a0,5` of MIPS)
                        if next_should_print and XUntilCommand.is_delayed_branch(insn):
                            delay_slot_addr = Disasm.gef_instruction_n(insn.address, 1).address
                        elif pending_regs is not None:
                            print_registers(*pending_regs)
                            pending_regs = None

                        if self.exec_step("si", insn): # use si wrapper
                            break
                        insn = get_insn()

                        # $pc is not changed
                        if (
                            prev_prev_addr == prev_addr == runtime.current_arch.pc and runtime.current_arch.is_jump(insn)
                            and not runtime.current_arch.is_conditional_branch(insn)
                        ):
                            self.err = "Detected infinite loop at {:#x}".format(prev_addr)
                            break

                    # also when stopped at the target of a call or ret (e.g., by a breakpoint)
                    if pending_regs is not None and is_alive() and runtime.current_arch.pc != delay_slot_addr:
                        print_registers(*pending_regs)

            except KeyboardInterrupt:
                pass

            except Exception:
                if is_alive():
                    exc_type, exc_value, exc_traceback = sys.exc_info()
                    self.err = exc_value
                else:
                    pass

        Cache.reset_gef_caches()
        if self.err:
            err(self.err)
        elif is_alive():
            gdb.execute("context")
        else:
            info("Inferior exited")
        return

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):
        if not self.args.no_file_output:
            fd, fname = GefUtil.mkstemp(prefix="call-trace", suffix=".log")
            self.output_fd = os.fdopen(fd, "w")

        try:
            self.call_trace()
        finally:
            if not self.args.no_file_output:
                self.output_fd.close()

        if not self.args.no_file_output:
            info("Saved to {!r}".format(fname))
        return
