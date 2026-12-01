"""GEF debugging commands (categories 01-c / 01-f / 01-i) extracted from gef.py.

Basic command extensions (01-c), context extensions (01-f) and other commands
(01-i). Also hosts the `gdb.Breakpoint` helpers SimpleInternalTemporaryBreakpoint,
SecondBreakpoint and FormatStringBreakpoint: they have no `_category_` (so they
never appear in a category scan) but are referenced by the commands here, and by
the 01-d executor family.

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""
import argparse
import contextlib
import functools
import hashlib
import io
import math
import os
import re
import select
import shlex
import signal
import subprocess
import sys
import textwrap
import time
import warnings

import gdb

from gef.commands.base import (
    BufferingOutput,
    ContextManager,
    GenericCommand,
    exclude_specific_gdb_mode,
    only_if_gdb_running,
    only_if_gdb_target_local,
    only_if_specific_arch,
    only_if_specific_gdb_mode,
    parse_args,
    register_command,
    require_arch_set,
)
from gef.arch.ppc import PPC64
from gef.core import runtime
from gef.core.address import AddressUtil, Endian, Permission
from gef.core.cache import Cache
from gef.core.color import Color, err, gef_print, info, ok, titlify, warn
from gef.core.config import Config
from gef.core.elf import Elf
from gef.core.events import EventHandler, EventHooking
from gef.core.highlight import highlight_table, highlight_text
from gef.core.instruction import get_insn, get_insn_next
from gef.core.kernel import Kernel, Ksym
from gef.core.memory import (
    read_memory,
    is_valid_addr,
    p32,
    p64,
    read_cstring_from_memory,
    read_int32_from_memory,
    read_int_from_memory,
)
from gef.core.process import (
    Path,
    Pid,
    ProcessMap,
    get_pagesize_mask_high,
    is_alive,
    is_arm32,
    is_arm32_cortex_m,
    is_arm64,
    is_core_file,
    is_cris,
    is_or1k,
    is_pin,
    is_ppc64,
    is_qemu_user,
    is_qemu_system,
    is_remote_debug,
    is_x86_16,
    is_x86_32,
    is_x86_64,
)
from gef.core.registers import get_register
from gef.core.strings import String
from gef.core.symbols import ModuleLoader, Symbol
from gef.core.utils import GEF_TEMP_DIR, GefUtil


class QemuUserStepBreakpointGroup:
    def __init__(self):
        self.breakpoints = []
        return

    def add(self, bp):
        self.breakpoints.append(bp)
        return

    def delete(self):
        for bp in self.breakpoints:
            try:
                if bp.is_valid():
                    bp.delete()
            except gdb.error as e:
                err("Failed to remove internal breakpoint: {}".format(e))
        self.breakpoints.clear()
        return


class SimpleInternalTemporaryBreakpoint(gdb.Breakpoint):
    """Disable temporary breakpoints on hit in case GDB fails to delete them."""

    @staticmethod
    def get_qemu_user_step_instruction(is_next=False):
        if is_next:
            instruction_name = "next"
        else:
            instruction_name = "current"
        try:
            if is_next:
                insn = get_insn_next()
            else:
                insn = get_insn()
        except gdb.error as e:
            err("Unable to decode the {} instruction: {}".format(instruction_name, e))
            return None
        if insn is None:
            err("Unable to decode the {} instruction.".format(instruction_name))
            return None
        return insn

    def __init__(self, loc, group=None):
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=True, temporary=True)
        if group is not None:
            group.add(self)
        return

    def stop(self):
        EventHandler.__gef_check_disabled_bp__ = True
        self.enabled = False

        Cache.reset_gef_caches()
        return True




class SecondBreakpoint(gdb.Breakpoint):
    """Breakpoint which sets a 2nd breakpoint, when hit."""

    def __init__(self, loc, second_loc, group=None):
        self.second_loc = second_loc
        self.group = group
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=True, temporary=True)
        if group is not None:
            group.add(self)
        return

    def stop(self):
        EventHandler.__gef_check_disabled_bp__ = True
        self.enabled = False

        Cache.reset_gef_caches()
        SimpleInternalTemporaryBreakpoint(loc=self.second_loc, group=self.group)
        return True



@register_command
class NextiForQemuUserCommand(GenericCommand):
    """Step over machine instructions with delay-slot handling for OpenRISC 1000 and CRIS under qemu-user."""

    _cmdline_ = "nexti-for-qemu-user"
    _category_ = "01-c. Debugging Support - Basic Command Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("count", metavar="COUNT", nargs="?",
                        help="Instruction count. Omit in qemu-user on OpenRISC 1000 or CRIS.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "GEF redirects `ni` at the first stop if the target is OpenRISC 1000 or CRIS under qemu-user.",
        "On these targets, GEF uses breakpoints to handle delay slots. Run without COUNT.",
        "On other targets, COUNT is passed to GDB's `nexti` command.",
    ])

    def ni_set_bp_for_branch(self, group):
        from gef.commands.debugging.context import ContextCodeCommand

        target = None
        delay_slot = False

        try:
            frame = gdb.selected_frame()
        except gdb.error:
            # gdb.selected_frame() may error for unknown reasons (often during kernel startup).
            frame = None

        insn = SimpleInternalTemporaryBreakpoint.get_qemu_user_step_instruction()
        if insn is None:
            return False

        # native `nexti` falls through the delay slot even if the pending branch is taken
        if is_or1k() or is_cris():
            pending = runtime.current_arch.get_pending_branch()
            if pending is not None:
                if not runtime.current_arch.is_call(pending):
                    if runtime.current_arch.is_ret(pending):
                        target = runtime.current_arch.get_ra(pending, frame)
                    else:
                        target = ContextCodeCommand.get_branch_addr(pending)
                    if target is not None:
                        SimpleInternalTemporaryBreakpoint(loc=target, group=group)
                return True

        if insn and runtime.current_arch.is_jump(insn):
            target = ContextCodeCommand.get_branch_addr(insn)
            delay_slot = runtime.current_arch.has_delay_slot
        elif insn and runtime.current_arch.is_ret(insn):
            target = runtime.current_arch.get_ra(insn, frame)
            delay_slot = runtime.current_arch.has_ret_delay_slot

        if target is None:
            return True

        # A CRIS branch to itself must stop in its delay slot first.
        if is_cris() and target == insn.address:
            insn_next = SimpleInternalTemporaryBreakpoint.get_qemu_user_step_instruction(is_next=True)
            if insn_next is None:
                return False
            SecondBreakpoint(loc=insn_next.address, second_loc=target, group=group)
            return True

        if delay_slot:
            insn_next = SimpleInternalTemporaryBreakpoint.get_qemu_user_step_instruction(is_next=True)
            if insn_next is None:
                return False

        SimpleInternalTemporaryBreakpoint(loc=target, group=group)
        if delay_slot:
            SimpleInternalTemporaryBreakpoint(loc=insn_next.address, group=group)
        return True

    def ni_set_bp_next(self, group):
        insn_next = SimpleInternalTemporaryBreakpoint.get_qemu_user_step_instruction(is_next=True)
        if insn_next is None:
            return False
        SimpleInternalTemporaryBreakpoint(loc=insn_next.address, group=group)
        return True

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        if not is_qemu_user() or not (is_or1k() or is_cris()):
            command = "nexti"
            if args.count is not None:
                command += " " + args.count
            try:
                gdb.execute(command)
            except gdb.error as e:
                err(e)
            return
        if args.count is not None:
            err("COUNT is not supported by `nexti-for-qemu-user`.")
            return

        group = QemuUserStepBreakpointGroup()
        try:
            if is_cris():
                if not self.ni_set_bp_for_branch(group) or not self.ni_set_bp_next(group):
                    return
                gdb.execute("c") # use c wrapper
                return

            if is_or1k():
                if not self.ni_set_bp_for_branch(group):
                    return

            try:
                gdb.execute("nexti")
            except gdb.error:
                exc_type, exc_value, exc_traceback = sys.exc_info()
                if str(exc_value).startswith("Cannot access memory at address"):
                    if is_valid_addr(runtime.current_arch.pc):
                        gdb.execute("xuntil --from-wrapper")
                    else:
                        err(exc_value)
                else:
                    err(exc_value)
        except gdb.error as e:
            err(e)
        finally:
            group.delete()
        return




@register_command
class StepiForQemuUserCommand(GenericCommand):
    """Step into machine instructions with delay-slot handling for OpenRISC 1000 and CRIS under qemu-user."""

    _cmdline_ = "stepi-for-qemu-user"
    _category_ = "01-c. Debugging Support - Basic Command Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("count", metavar="COUNT", nargs="?",
                        help="Instruction count. Omit in qemu-user on OpenRISC 1000 or CRIS.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "GEF redirects `si` at the first stop if the target is OpenRISC 1000 or CRIS under qemu-user.",
        "On these targets, GEF uses breakpoints to handle delay slots. Run without COUNT.",
        "On other targets, COUNT is passed to GDB's `stepi` command.",
    ])

    def si_set_bp_for_branch(self, group):
        from gef.commands.debugging.context import ContextCodeCommand

        target = None
        delay_slot = False

        try:
            frame = gdb.selected_frame()
        except gdb.error:
            # gdb.selected_frame() may error for unknown reasons (often during kernel startup).
            frame = None

        insn = SimpleInternalTemporaryBreakpoint.get_qemu_user_step_instruction()
        if insn is None:
            return False

        # native `stepi` falls through the delay slot even if the pending branch is taken
        if is_or1k() or is_cris():
            pending = runtime.current_arch.get_pending_branch()
            if pending is not None:
                if runtime.current_arch.is_ret(pending):
                    target = runtime.current_arch.get_ra(pending, frame)
                else:
                    target = ContextCodeCommand.get_branch_addr(pending)
                if target is not None:
                    SimpleInternalTemporaryBreakpoint(loc=target, group=group)
                return True

        if insn and (runtime.current_arch.is_jump(insn) or runtime.current_arch.is_call(insn)): # si also stops at `call` target
            target = ContextCodeCommand.get_branch_addr(insn)
            delay_slot = runtime.current_arch.has_delay_slot
        elif insn and runtime.current_arch.is_ret(insn):
            target = runtime.current_arch.get_ra(insn, frame)
            delay_slot = runtime.current_arch.has_ret_delay_slot

        if target is None:
            return True

        # A CRIS branch to itself must stop in its delay slot first.
        if is_cris() and target == insn.address:
            insn_next = SimpleInternalTemporaryBreakpoint.get_qemu_user_step_instruction(is_next=True)
            if insn_next is None:
                return False
            SecondBreakpoint(loc=insn_next.address, second_loc=target, group=group)
            return True

        if delay_slot:
            insn_next = SimpleInternalTemporaryBreakpoint.get_qemu_user_step_instruction(is_next=True)
            if insn_next is None:
                return False

        SimpleInternalTemporaryBreakpoint(loc=target, group=group)
        if delay_slot:
            SimpleInternalTemporaryBreakpoint(loc=insn_next.address, group=group)
        return True

    def si_set_bp_next(self, group):
        insn_next = SimpleInternalTemporaryBreakpoint.get_qemu_user_step_instruction(is_next=True)
        if insn_next is None:
            return False
        SimpleInternalTemporaryBreakpoint(loc=insn_next.address, group=group)
        return True

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        if not is_qemu_user() or not (is_or1k() or is_cris()):
            command = "stepi"
            if args.count is not None:
                command += " " + args.count
            try:
                gdb.execute(command)
            except gdb.error as e:
                err(e)
            return
        if args.count is not None:
            err("COUNT is not supported by `stepi-for-qemu-user`.")
            return

        group = QemuUserStepBreakpointGroup()
        try:
            if is_cris():
                if not self.si_set_bp_for_branch(group) or not self.si_set_bp_next(group):
                    return
                gdb.execute("c") # use c wrapper
                return

            if is_or1k():
                if not self.si_set_bp_for_branch(group):
                    return

            try:
                gdb.execute("stepi")
            except gdb.error:
                exc_type, exc_value, exc_traceback = sys.exc_info()
                if str(exc_value).startswith("Cannot access memory at address"):
                    if is_valid_addr(runtime.current_arch.pc):
                        gdb.execute("xuntil --from-wrapper")
                    else:
                        err(exc_value)
                else:
                    err(exc_value)
        except gdb.error as e:
            err(e)
        finally:
            group.delete()
        return




@register_command
class ContinueForQemuUserCommand(GenericCommand):
    """`c` wrapper to resolve the Ctrl+C problem for qemu-user or Intel Pin."""

    _cmdline_ = "continue-for-qemu-user"
    _category_ = "01-c. Debugging Support - Basic Command Extension"
    _repeat_ = False # The short form enables repeat when registered.

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", dest="all_threads", action="count", default=0,
                        help="Continue all stopped threads in non-stop mode.")
    parser.add_argument("ignore_count", metavar="IGNORE-COUNT", nargs="?",
                        help="Ignore the current breakpoint N-1 times.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Only when qemu-user or pin, the `c` command is redirected to `continue-for-qemu-user`.",
        "This setting is done only once, when hook_stop_handler is called for the first time.",
        "An independent process monitors SIGINT and sends at most one SIGTRAP.",
        "Pin and SDE are given time to handle Ctrl+C before the monitor sends SIGTRAP.",
        "For qemu-user in a terminal, GEF enables GDB's disconnect confirmation during continue.",
        "GEF uses native continue when it cannot identify the local target or a monitor is already active.",
    ])

    monitor = None

    def __init__(self, command_name=None):
        if command_name is not None:
            self._cmdline_ = command_name
            self._repeat_ = True
        super().__init__()
        return

    @classmethod
    def stop_monitor(cls):
        if cls.monitor is not None:
            monitor = cls.monitor
            cls.monitor = None
            monitor.stdin.close()
            monitor.wait()
        return

    @classmethod
    def continue_with_monitor(cls, command, target_pid, delay):
        import textwrap

        def watch_sigint(target_pid, delay):
            import os
            import select
            import signal

            try:
                signal.signal(signal.SIGINT, signal.default_int_handler)
                signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT})
                os.write(1, b"1")
                os.read(0, 1) # EOF cancels the monitor even if GDB dies.
            except KeyboardInterrupt:
                signal.signal(signal.SIGINT, signal.SIG_IGN)
                readable, _, _ = select.select([0], [], [], delay)
                if readable:
                    return
                try:
                    os.kill(target_pid, signal.SIGTRAP)
                except ProcessLookupError:
                    pass
            return

        # Use a fresh interpreter because GDB is multithreaded.
        try:
            try:
                script = textwrap.dedent(GefUtil.get_source(watch_sigint))
                script += "\nwatch_sigint({:d}, {!r})".format(target_pid, delay)
                cls.monitor = subprocess.Popen(
                    [GefUtil.which("python3"), "-I", "-S", "-c", script],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                )
                with cls.monitor.stdout as ready:
                    if not ready.read(1):
                        warn("SIGINT monitor exited before continue.")
            except OSError as e:
                warn("Could not start SIGINT monitor: {:s}".format(str(e)))
            if delay == 0 and os.isatty(0):
                # A second Ctrl+C can reach GDB before the SIGTRAP if the monitor is delayed.
                with ContextManager.gdb_parameter("confirm", "on"):
                    gdb.execute(command)
            else:
                gdb.execute(command)
        except gdb.error as e:
            err(e)
        finally:
            cls.stop_monitor()
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        if args.all_threads > 1 or (args.all_threads and args.ignore_count is not None):
            err("`-a` cannot be used more than once or with an ignore count.")
            return

        command = "continue"
        if args.all_threads:
            command += " -a"
        elif args.ignore_count is not None:
            command += " " + args.ignore_count

        if self.monitor is None and (is_qemu_user() or is_pin()):
            target_pid = Pid.get_pid()
            if target_pid is not None:
                delay = 0
                if is_pin():
                    delay = 0.5
                self.continue_with_monitor(command, target_pid, delay)
                return

        # fall back to original continue command
        try:
            gdb.execute(command)
        except gdb.error as e:
            err(e)
        return



@register_command
class StepiForKGDBCommand(GenericCommand):
    """`si` wrapper for ARM32/AArch64 KGDB that avoids stepping into pending IRQ handlers."""

    _cmdline_ = "stepi-for-kgdb"
    _category_ = "01-c. Debugging Support - Basic Command Extension"
    irq_mask_bit = 0x80 # DAIF.I on AArch64, CPSR.I on ARM32

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Only for ARM32/AArch64 + kgdb.",
        "Temporarily masks IRQ before `stepi`, then restores the original state",
        "unless the stepped instruction intentionally modified DAIF.I/CPSR.I or entered an exception.",
        "On ARM32, gdb steps by temporary breakpoints, which a pending IRQ handler may hit first.",
        "On ARM32, Thumb code is stepped without the mask.",
    ])

    @staticmethod
    def get_exception_registers():
        """Return readable ELR/SPSR values for detecting exception transitions."""
        registers = {}
        if is_arm32():
            return registers # the KGDB target description of ARM32 has no banked registers
        for name in ["$elr_el1", "$elr_el2", "$elr_el3", "$spsr_el1", "$spsr_el2", "$spsr_el3"]:
            value = get_register(name)
            if value is not None:
                registers[name] = value
        return registers

    @staticmethod
    def get_daif_update(instruction):
        """Return the instruction's DAIF action and intended IRQ bit.
        Read MSR source registers before stepping; a None IRQ bit preserves PSTATE.
        """
        if (instruction & 0xffff_f0df) == 0xd503_40df: # MSR DAIFSet/DAIFClr, #imm
            immediate = (instruction >> 8) & 0xf
            if immediate & 0x2:
                if instruction & 0x20:
                    return "write", 0
                else:
                    return "write", 1
            return "write", 0

        if (instruction & 0xffff_ffe0) == 0xd51b_4220: # MSR DAIF, Xn
            source_register = instruction & 0x1f
            if source_register == 31:
                source = 0
            else:
                source = get_register("$x{:d}".format(source_register))
            if source is None:
                raise gdb.error("Could not read the source register for `msr daif`")
            return "write", (source >> 7) & 1

        if instruction in (0xd69f_03e0, 0xd69f_0bff, 0xd69f_0fff): # ERET/ERETAA/ERETAB
            return "preserve", None

        # Firmware calls (HVC/SMC) can return to PC+4. The post-step PC and mode checks catch exception entry.
        exception_instruction = instruction & 0xffe0_001f
        if exception_instruction in (
            0xd400_0001, # SVC
            0xd420_0000, # BRK
            0xd440_0000, # HLT
            0xd4a0_0001, # DCPS1
            0xd4a0_0002, # DCPS2
            0xd4a0_0003, # DCPS3
        ):
            return "preserve", None

        return None, 0

    @staticmethod
    def get_cpsr_update(instruction):
        """Return the ARM32 instruction's CPSR action and intended IRQ bit, like get_daif_update."""
        if (instruction & 0xfff1_fe20) == 0xf100_0000 and (instruction & 0x8_0080) == 0x8_0080: # CPSID/CPSIE i
            if instruction & 0x4_0000:
                return "write", 1
            else:
                return "write", 0

        if (instruction & 0x0ff0_fff0) == 0x0120_f000 and instruction & 0x1_0000: # MSR CPSR_c, Rn
            source = get_register(runtime.current_arch.all_registers[instruction & 0xf])
            if source is None:
                raise gdb.error("Could not read the source register for `msr cpsr_c`")
            return "write", (source >> 7) & 1

        if (instruction & 0x0ff0_f000) == 0x0320_f000 and instruction & 0x1_0000: # MSR CPSR_c, #imm
            rotation = ((instruction >> 8) & 0xf) * 2
            immediate = instruction & 0xff
            source = ((immediate >> rotation) | (immediate << (32 - rotation))) & 0xffff_ffff
            return "write", (source >> 7) & 1

        # Exception-generating instructions are not listed here; a firmware call like SMC returns to the next
        # instruction and looks like an ordinary step, since gdb steps ARM32 by temporary breakpoints.
        if (instruction & 0x0c10_f000) == 0x0010_f000: # MOVS/SUBS PC, ...
            return "preserve", None
        if (instruction & 0x0e50_8000) == 0x0850_8000: # LDM {..., PC}^
            return "preserve", None
        if (instruction & 0xfe50_ffff) == 0xf810_0a00: # RFE
            return "preserve", None

        return None, 0

    @staticmethod
    def get_mask_reader(instruction):
        """Return the register into which the instruction reads the IRQ mask, or None."""
        if is_arm64():
            if (instruction & 0xffff_ffe0) == 0xd53b_4220 and (instruction & 0x1f) != 31: # MRS Xt, DAIF
                return "$x{:d}".format(instruction & 0x1f)
        elif is_arm32():
            if (instruction & 0x0fff_0fff) == 0x010f_0000: # MRS Rd, CPSR
                return runtime.current_arch.all_registers[(instruction >> 12) & 0xf]
        return None

    @staticmethod
    def is_branch_instruction(instruction):
        """Identify ordinary branches for the post-step PC check.
        Matching the saved opcode avoids disassembly and Instruction creation,
        making it more efficient here than using runtime.current_arch.is_call. It covers
        the calls, jumps and returns needed for this check, while is_call only
        recognizes calls. Exception returns are handled as PSTATE transitions.
        """
        if (instruction & 0x7c00_0000) == 0x1400_0000: # B/BL
            return True
        if (instruction & 0xff00_0010) == 0x5400_0000: # B.cond
            return True
        if (instruction & 0x7e00_0000) in (0x3400_0000, 0x3600_0000): # CBZ/CBNZ/TBZ/TBNZ
            return True
        if (instruction & 0xffff_fc1f) in (0xd61f_0000, 0xd63f_0000, 0xd65f_0000): # BR/BLR/RET
            return True
        if instruction in (0xd65f_0bff, 0xd65f_0fff): # RETAA/RETAB
            return True
        if (instruction & 0x3fc0_0000) == 0x0840_0000: # LDXR and its family, from which gdb steps the whole sequence
            return True
        return False

    @staticmethod
    def exception_state_changed(state, pc, cpsr, did_not_advance):
        """Detect exception transitions from PC, processor mode and ELR/SPSR changes."""
        # ARM32 is stepped by temporary breakpoints, so it never stops at an exception vector.
        # Its new PC is not checked, since gdb also steps over a whole LDREX/STREX sequence at once.
        # The same happens with LDXR/STXR on ARM64, which is_branch_instruction accepts.
        if is_arm64() and not did_not_advance:
            if pc != state["pc"] + 4 and not StepiForKGDBCommand.is_branch_instruction(state["instruction"]):
                return True
        if (state["cpsr"] & 0x1f) != (cpsr & 0x1f):
            return True

        for name, old_value in state["exception_registers"].items():
            new_value = get_register(name)
            if new_value is not None and new_value != old_value:
                return True
        return False

    @staticmethod
    def thread_matches(thread, state):
        """Check whether a valid thread matches the saved KGDB CPU identity."""
        try:
            return thread.is_valid() and thread.num == state["thread_num"] and thread.ptid == state["ptid"]
        except (AttributeError, gdb.error):
            return False

    def prepare_step(self, cpsr, step_mask):
        """Set the temporary CPSR bits, verify the write and attempt rollback on failure."""
        try:
            masked_cpsr = cpsr | step_mask
            gdb.execute("set $cpsr = {:#x}".format(masked_cpsr), to_string=True)
            if get_register("$cpsr") == masked_cpsr:
                return True
            message = "The target did not accept the temporary CPSR value; `stepi` was not run"
        except (gdb.error, KeyboardInterrupt) as e:
            message = "Could not temporarily set CPSR: {}".format(e)
        try:
            if get_register("$cpsr") != cpsr:
                gdb.execute("set $cpsr = {:#x}".format(cpsr), to_string=True)
        except gdb.error:
            pass
        err(message)
        return False

    @staticmethod
    @contextlib.contextmanager
    def capture_stop(events):
        """Capture step stop events and disconnect the temporary hook on exit."""

        def callback(event):
            show_context = not ContextManager.stop_handler_suspended and EventHandler.should_show_stop_context(event)
            events.append((event, show_context))
            return

        connected = False
        try:
            EventHooking.gef_on_stop_hook(callback)
            connected = True
        except (AttributeError, gdb.error):
            pass
        try:
            yield
        finally:
            if connected:
                try:
                    EventHooking.gef_on_stop_unhook(callback)
                except (AttributeError, gdb.error):
                    pass
        return

    def restore_irq(self, state, irq, event, step_succeeded):
        """Apply the IRQ policy to the original CPU, preserving the selected thread."""
        try:
            result_thread = gdb.selected_thread()
        except gdb.error:
            result_thread = None
        result_matches = self.thread_matches(result_thread, state)
        try:
            try:
                thread = state["thread"]
                source_available = thread.is_valid() and not thread.is_running()
                if source_available and not result_matches:
                    thread.switch()
            except (AttributeError, gdb.error):
                source_available = False
            if source_available:
                pc = get_register("$pc")
            else:
                pc = None
            if source_available:
                cpsr = get_register("$cpsr")
            else:
                cpsr = None
            if pc is None or cpsr is None:
                warn("Could not inspect the original KGDB CPU after `stepi`; its {:s} state was left unchanged".format(
                    self.irq_mask_name,
                ))
                return

            rollback = not step_succeeded and event is None and pc == state["start_pc"]
            if state["cpsr"] & self.irq_mask_bit and not rollback:
                return # only PSTATE.SS needed setting; KGDB owns it after resume

            signal = getattr(event, "stop_signal", None)
            event_thread = getattr(event, "inferior_thread", None)
            event_type = type(event).__name__
            stop_reason = getattr(event, "details", {}).get("reason")
            same_cpu = result_matches and (event_thread is None or self.thread_matches(event_thread, state))
            unexpected_signal = signal not in (None, "SIGTRAP")
            normal_stop = event is None or signal == "SIGTRAP" or (
                signal is None and (
                    event_type in ("SignalEvent", "BreakpointEvent")
                    or (event_type == "StopEvent" and stop_reason in (None, "end-stepping-range"))
                )
            )
            step_verified = step_succeeded and same_cpu and normal_stop
            did_not_advance = (pc == state["start_pc"] and pc != state["pc"]) or (
                pc == state["pc"]
                and (signal == "SIGINT" or not step_succeeded or event_type == "BreakpointEvent" or not same_cpu)
            )
            if self.exception_state_changed(state, pc, cpsr, did_not_advance):
                return
            if did_not_advance:
                irq = 0
            elif irq is None or unexpected_signal:
                return
            elif not step_verified and pc != state["pc"] and state["action"] is None:
                if cpsr & self.irq_mask_bit:
                    warn("Could not verify a normal single-step stop; {:s} was left masked".format(self.irq_mask_name))
                return

            # MRS read the temporary mask, so give its register the original unmasked state,
            # or a later restore like `msr cpsr_c, r12` would keep IRQ masked
            reader = state.get("mask_reader")
            if reader and not did_not_advance and pc != state["pc"]:
                value = get_register(reader)
                if value is not None:
                    gdb.execute("set {:s} = {:#x}".format(reader, value & ~self.irq_mask_bit), to_string=True)

            mask = self.irq_mask_bit
            if rollback:
                mask = state["step_mask"]
                restored_cpsr = (cpsr & ~mask) | (state["cpsr"] & mask)
            elif irq:
                restored_cpsr = cpsr | mask
            else:
                restored_cpsr = cpsr & ~mask
            if restored_cpsr == cpsr:
                return
            try:
                gdb.execute("set $cpsr = {:#x}".format(restored_cpsr), to_string=True)
                verified_cpsr = get_register("$cpsr")
                if verified_cpsr is None or (verified_cpsr & mask) != (restored_cpsr & mask):
                    warn("The target did not confirm the restored CPSR value")
            except gdb.error as e:
                warn("Could not restore CPSR on the original KGDB CPU: {}".format(e))
        finally:
            if result_thread is not None and not result_matches:
                try:
                    if result_thread.is_valid():
                        result_thread.switch()
                except gdb.error:
                    pass
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("kgdb",))
    @only_if_specific_arch(arch=("ARM32", "ARM64"))
    def do_invoke(self, args):
        """Step once with a temporary IRQ mask and restore it when appropriate."""
        from gef.commands.debugging.context import ContextCommand, ContextRegistersCommand

        pc = get_register("$pc")
        cpsr = get_register("$cpsr")
        if pc is None or cpsr is None:
            err("Could not read the current PC and CPSR")
            return
        step_mask = self.irq_mask_bit
        if is_arm64():
            # Older ARM64 KGDB stubs only set PSTATE.SS on the first step.
            step_mask |= 1 << 21
        if (cpsr & step_mask) == step_mask:
            gdb.execute("stepi", from_tty=True)
            return
        if is_arm32() and cpsr & 0x20: # Thumb instructions are not decoded
            gdb.execute("stepi", from_tty=True)
            return

        if is_arm64():
            self.irq_mask_name = "DAIF.I"
        elif is_arm32():
            self.irq_mask_name = "CPSR.I"

        thread = gdb.selected_thread()
        state = {
            "thread": thread, "thread_num": thread.num, "ptid": thread.ptid,
            "pc": pc, "start_pc": pc, "cpsr": cpsr, "step_mask": step_mask,
            "exception_registers": self.get_exception_registers(),
        }
        irq = None
        if not (cpsr & self.irq_mask_bit):
            try:
                instruction = int.from_bytes(gdb.selected_inferior().read_memory(pc, 4), "little")
                if is_arm64() and instruction == 0xd420_8020: # BRK #0x401, the compiled break of KGDB
                    # KGDB skips the BRK only if it handled the compiled breakpoint on the preceding stop.
                    pc += 4
                    instruction = int.from_bytes(gdb.selected_inferior().read_memory(pc, 4), "little")
                if is_arm64():
                    action, irq = self.get_daif_update(instruction)
                elif is_arm32():
                    action, irq = self.get_cpsr_update(instruction)
                state.update({
                    "pc": pc, "instruction": instruction, "action": action, "mask_reader": self.get_mask_reader(instruction),
                })
            except gdb.error as e:
                err("Could not prepare the KGDB step: {}".format(e))
                return
        if not self.prepare_step(cpsr, step_mask):
            return

        events = []
        step_succeeded = False
        try:
            with ContextManager.hidden_context(), self.capture_stop(events):
                gdb.execute("stepi", from_tty=True)
                step_succeeded = True
        finally:
            event = None
            show_context = False
            if events:
                event, show_context = events[-1]
                # The continue hook recorded the temporary CPSR value.
                ContextRegistersCommand.old_registers["$cpsr"] = cpsr
            self.restore_irq(state, irq, event, step_succeeded)
            if show_context and not ContextCommand.is_hide():
                gdb.execute("context")
        return




@register_command
class UpCommand(GenericCommand):
    """`up` wrapper."""

    _cmdline_ = "up"
    _category_ = "01-c. Debugging Support - Basic Command Extension"
    _repeat_ = True

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("n", metavar="N", nargs="?", type=AddressUtil.parse_address, default=1,
                        help="Number of frames to move. (default: %(default)s)")
    _syntax_ = parser.format_help()

    def do_up(self, current_frame):
        from gef.commands.debugging.context import ContextCommand

        # check if target frame is available
        n = abs(self.args.n)
        while current_frame and n:
            if not current_frame.is_valid():
                break
            if self.args.n > 0:
                next_frame = current_frame.older()
            else:
                next_frame = current_frame.newer()
            if not next_frame or not next_frame.is_valid():
                break
            current_frame = next_frame
            n -= 1

        # go to target frame
        if current_frame and current_frame.is_valid():
            GefUtil.select_frame(current_frame)

        if ContextCommand.is_hide():
            gdb.execute("frame")
            return

        gdb.execute("frame", to_string=True) # Update the source position for `list`.
        with ContextManager.config("context_trace.nb_lines_before", 0xff), \
                ContextManager.config("context_trace.nb_lines", 0x100):
            gdb.execute("context trace -i")
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        try:
            current_frame = gdb.selected_frame()
        except gdb.error:
            # gdb.selected_frame() may error for unknown reasons (often during kernel startup).
            err("Failed to get frame information")
            return

        self.do_up(current_frame)
        return



@register_command
class DownCommand(GenericCommand):
    """`down` wrapper."""

    _cmdline_ = "down"
    _category_ = "01-c. Debugging Support - Basic Command Extension"
    _repeat_ = True

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("n", metavar="N", nargs="?", type=AddressUtil.parse_address, default=1,
                        help="Number of frames to move. (default: %(default)s)")
    _syntax_ = parser.format_help()

    def do_down(self, current_frame):
        from gef.commands.debugging.context import ContextCommand

        # check if target frame is available
        n = abs(self.args.n)
        while current_frame and n:
            if not current_frame.is_valid():
                break
            if self.args.n > 0:
                next_frame = current_frame.newer()
            else:
                next_frame = current_frame.older()
            if not next_frame or not next_frame.is_valid():
                break
            current_frame = next_frame
            n -= 1

        # go to target frame
        if current_frame and current_frame.is_valid():
            GefUtil.select_frame(current_frame)

        if ContextCommand.is_hide():
            gdb.execute("frame")
            return

        gdb.execute("frame", to_string=True) # Update the source position for `list`.
        with ContextManager.config("context_trace.nb_lines_before", 0xff), \
                ContextManager.config("context_trace.nb_lines", 0x100):
            gdb.execute("context trace -i")
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        try:
            current_frame = gdb.selected_frame()
        except gdb.error:
            # gdb.selected_frame() may error for unknown reasons (often during kernel startup).
            err("Failed to get frame information")
            return

        self.do_down(current_frame)
        return



@register_command
class MultiLineCommand(GenericCommand):
    """Execute multiple GDB commands in sequence."""

    _cmdline_ = "multi-line"
    _category_ = "01-c. Debugging Support - Basic Command Extension"
    _aliases_ = ["ml"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("cmd", metavar="GDB_CMD;", nargs="+", help="semicolon-separated gdb command.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} x/4xg $rax; x/4xg $rbx",
        "{0:s} x/4xg $rax; -; x/4xg $rbx         # `-`:   newline separator",
        "{0:s} x/4xg $rax; --; x/4xg $rbx        # `--`:  bold white line (`-`) separator",
        "{0:s} x/4xg $rax; ---; x/4xg $rbx       # `---`: bold white line (`=`) separator",
        "{0:s} x/4xg $rax; -t TAG; x/4xg $rbx    # `-t TAG`:   newline separator with TAG",
        "{0:s} x/4xg $rax; --t TAG; x/4xg $rbx   # `--t TAG`:  bold white line (`-`) separator with TAG",
        "{0:s} x/4xg $rax; ---t TAG; x/4xg $rbx  # `---t TAG`: bold white line (`=`) separator with TAG",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_COMMAND)
        return

    def do_command(self, commands):
        cmd = commands.strip()

        # blank command, so skip
        if cmd.replace(" ", "") == "":
            return True

        # separator 1
        if cmd == "-":
            gef_print("")
            return True
        if cmd.startswith("-t"):
            gef_print(Color.boldify(cmd[2:].strip()))
            return True

        # separator 2
        if cmd == "--":
            gef_print(titlify("", color="bold"))
            return True
        if cmd.startswith("--t"):
            gef_print(titlify(cmd[3:].strip(), color="bold", msg_color="bold"))
            return True

        # separator 3
        if cmd == "---":
            gef_print(titlify("", color="bold", horizontal_line="="))
            return True
        if cmd.startswith("---t"):
            gef_print(titlify(cmd[4:].strip(), color="bold", msg_color="bold", horizontal_line="="))
            return True

        gef_print(titlify(cmd))
        try:
            gdb.execute(cmd)
        except gdb.error as e:
            gef_print(e)
            return False # fail
        return True

    # Need not @parse_args because argparse can't stop interpreting options for user specified command.
    def do_invoke(self, argv):
        if not argv or argv in (["-h"], ["--help"]):
            self.usage()
            return

        commands = []
        if len(argv) == 1:
            command_args = argv[0]
        else:
            command_args = self.command_args
        start = 0
        quote = None
        escaped = False
        for index, char in enumerate(command_args):
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif quote:
                if char == quote:
                    quote = None
            elif char == "\"":
                quote = char
            # `'` is also an apostrophe (e.g., `echo don't\n`), so only a C character literal (e.g., `';'`) is quoted
            elif char == "'" and re.match(r"'(?:\\.[^'\\]*|[^'\\])'", command_args[index:]):
                quote = char
            elif char == ";":
                commands.append(command_args[start:index])
                start = index + 1
        commands.append(command_args[start:])
        for command in commands:
            if self.do_command(command) is False:
                break
            # timeout interrupts only the running command, so the rest must not be run
            if TimeoutCommand.expired:
                break
        return



@register_command
class TimeCommand(GenericCommand):
    """Measure the time of the GDB command."""

    _cmdline_ = "time"
    _category_ = "01-c. Debugging Support - Basic Command Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("cmd", metavar="GDB_CMD", help="gdb command.")
    parser.add_argument("arg", metavar="ARG", nargs="*", help="arguments of gdb command.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_COMMAND)
        return

    # Need not @parse_args because argparse can't stop interpreting options for user specified command.
    def do_invoke(self, argv):
        if not argv or argv in (["-h"], ["--help"]):
            self.usage()
            return

        start_time_real = time.perf_counter()
        start_time_proc = time.process_time()

        if len(argv) == 1:
            cmd = argv[0].strip()
        else:
            cmd = self.command_args.strip()
        if not cmd:
            self.usage()
            return

        gef_print(titlify(cmd))
        try:
            # the time to read the output in the pager is not of the command
            with ContextManager.config("gef.always_no_pager", True):
                gdb.execute(cmd)
        except gdb.error as e:
            gef_print(e)

        end_time_real = time.perf_counter()
        end_time_proc = time.process_time()
        gef_print(titlify("time elapsed"))
        gef_print("Real: {:.3f} s".format(end_time_real - start_time_real))
        gef_print("CPU:  {:.3f} s".format(end_time_proc - start_time_proc))
        return

@register_command
class TimeoutCommand(GenericCommand):
    """Abort the GDB command if it does not finish within the specified seconds."""

    _cmdline_ = "timeout"
    _category_ = "01-c. Debugging Support - Basic Command Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("seconds", metavar="SECONDS", type=float, help="the seconds to wait before aborting.")
    parser.add_argument("cmd", metavar="GDB_CMD", help="gdb command.")
    parser.add_argument("arg", metavar="ARG", nargs="*", help="arguments of gdb command.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 3 continue           # interrupt the inferior after 3 seconds",
        "{0:s} 0.5 exec-until call  # abort the command after 0.5 seconds",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "If the command finishes earlier, nothing happens.",
        "While the inferior is running, it is stopped by `interrupt`; otherwise, KeyboardInterrupt is raised.",
        "Only when qemu-user or pin, SIGTRAP is sent instead of `interrupt`, as with `continue-for-qemu-user`.",
        "A command that resumes the inferior again (e.g., user-defined `c; c`) is interrupted at each resume.",
    ])

    # `interrupt` stops only the running resume, so exec-until and multi-line check it to abort themselves.
    # SIGTRAP of qemu-user or pin is also taken as the end of stepi of exec-until.
    expired = False

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_COMMAND)
        return

    # GDB runs posted events only while waiting for the inferior (e.g., continue, each stepi of exec-until).
    # GDB API is not thread-safe, so this is run in the main thread.
    def interrupt(self, pid, stopped, handled):
        if stopped.is_set():
            return
        # already interrupted, and not resumed yet
        if handled.is_set():
            return
        if not is_alive():
            return
        if not gdb.selected_thread().is_running():
            return
        handled.set()
        if pid:
            os.kill(pid, signal.SIGTRAP)
            return
        # It does not work without the PID, as warned at the start
        if is_qemu_user() or is_pin():
            return
        # exec-until and strings-continue also stop, since the interrupted stepi is reported as SIGINT
        gdb.execute("interrupt")
        return

    # This is run in the main thread at each resume
    def on_resume(self, resumed, handled, event):
        resumed.set()
        handled.clear()
        return

    def watch(self, seconds, pid, stopped, resumed, handled):
        import threading

        if stopped.wait(seconds):
            return
        TimeoutCommand.expired = True

        # The inferior may have stopped but GDB has not processed it yet. Interrupting it now leaves the signal
        # pending, which stops the next continue. So post it again to let GDB process such stop first.
        # Keep posting it until the command finishes, since the command may resume the inferior again.
        interrupt = functools.partial(self.interrupt, pid, stopped, handled)
        sent_sigint = False
        while True:
            gdb.post_event(functools.partial(gdb.post_event, interrupt))
            if stopped.wait(0.1):
                break
            # After a resume, wait for the command to process the stop (e.g., drawing the context).
            # KeyboardInterrupt would break it, and while waiting, gef's hooks on continue/stop events consume it.
            if resumed.is_set() or sent_sigint:
                continue
            # The main thread is running without waiting for the inferior (e.g., a loop in gef command, connecting
            # to a remote). Unlike _thread.interrupt_main(), the real SIGINT also stops a blocking system call.
            signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)
            sent_sigint = True
        return

    # Need not @parse_args because argparse can't stop interpreting options for user specified command.
    def do_invoke(self, argv):
        if not argv or argv in (["-h"], ["--help"]):
            self.usage()
            return
        if len(argv) < 2:
            self.usage()
            return

        import threading

        try:
            seconds = float(argv[0])
        except ValueError:
            err("Invalid seconds")
            return
        if not math.isfinite(seconds):
            err("Invalid seconds")
            return
        if seconds <= 0:
            err("Invalid seconds")
            return
        # Event.wait() raises OverflowError
        if seconds > threading.TIMEOUT_MAX:
            err("Invalid seconds")
            return

        if len(argv) == 2:
            cmd = argv[1].strip()
        else:
            _, cmd = self.command_args.strip().split(maxsplit=1)
        if not cmd:
            self.usage()
            return

        # `interrupt` (= Ctrl+C) does not work for qemu-user or pin
        pid = None
        if is_qemu_user() or is_pin():
            pid = Pid.get_pid()
            if pid is None:
                warn("Could not get the PID of qemu-user or pin, so the running inferior cannot be interrupted")

        # Not kept in self, since a late posted event may run while the next invocation is waiting
        stopped = threading.Event()
        resumed = threading.Event()
        handled = threading.Event()
        thread = threading.Thread(target=self.watch, args=(seconds, pid, stopped, resumed, handled), daemon=True)
        thread.start()
        try:
            with EventHooking.temporary("cont", functools.partial(self.on_resume, resumed, handled)):
                gdb.execute(cmd)
        except gdb.error as e:
            gef_print(e)
        finally:
            stopped.set()
            thread.join()
            TimeoutCommand.expired = False
        return




@register_command
class HighlightCommand(GenericCommand):
    """The base command to highlight user-defined text matches, which modifies GEF output universally."""

    _cmdline_ = "highlight"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    if (sys.version_info.major, sys.version_info.minor) >= (3, 7):
        subparsers = parser.add_subparsers(title="command", dest="command", required=True)
    else:
        subparsers = parser.add_subparsers(title="command")
    subparsers.add_parser("add")
    subparsers.add_parser("remove")
    subparsers.add_parser("list")
    subparsers.add_parser("clear")
    _syntax_ = parser.format_help()

    RE_CSI = re.compile(r"((?:\033\[|\x9b)[0-?]*[ -/]*[@-~])")
    RE_SGR = re.compile(r"(?:\033\[|\x9b)([0-9;:]*)m")

    highlight_table = {}

    @staticmethod
    def highlight_text(text):
        """Highlight text using highlight_table { match -> color } settings.
        Skip CSI sequences when matching and restore SGR styles after coloring.
        Invalid regex patterns are ignored."""
        if not HighlightCommand.highlight_table:
            return text

        text = str(text)
        regex = Config.get("highlight.regex")
        for match, color in HighlightCommand.highlight_table.items():
            if not match:
                continue
            if regex:
                try:
                    pattern = re.compile(match)
                except (re.error, OverflowError, RecursionError):
                    continue
            else:
                pattern = re.compile(re.escape(match))
            ansiSplit = HighlightCommand.RE_CSI.split(text)
            plain = "".join(ansiSplit[::2])
            matches = [item for item in pattern.finditer(plain) if item.group(0)]
            offset = 0
            match_index = 0
            active = ""
            for index in range(0, len(ansiSplit), 2):
                segment = ansiSplit[index]
                segment_end = offset + len(segment)
                replacements = []
                while match_index < len(matches) and matches[match_index].end() <= offset:
                    match_index += 1
                scan_index = match_index
                while scan_index < len(matches) and matches[scan_index].start() < segment_end:
                    item = matches[scan_index]
                    start = max(item.start(), offset) - offset
                    end = min(item.end(), segment_end) - offset
                    if start < end:
                        replacements.append((start, end))
                    scan_index += 1
                for start, end in reversed(replacements):
                    marked = Color.colorify(segment[start:end], color)
                    if marked != segment[start:end]:
                        marked += active
                    segment = segment[:start] + marked + segment[end:]
                ansiSplit[index] = segment
                offset = segment_end
                if index + 1 < len(ansiSplit):
                    code = ansiSplit[index + 1]
                    sgr = HighlightCommand.RE_SGR.fullmatch(code)
                    if sgr is None:
                        continue
                    if sgr.group(1) in ("", "0"):
                        active = ""
                    else:
                        active += code
            text = "".join(ansiSplit)
        return text

    def __init__(self):
        super().__init__(prefix=True)
        self.add_setting("regex", False, "Enable regex highlighting")
        return

    @parse_args
    def do_invoke(self, args):
        self.usage()
        return



@register_command
class HighlightListCommand(GenericCommand):
    """Display the current highlight table with matches to colors."""

    _cmdline_ = "highlight list"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    def print_highlight_table(self):
        if not HighlightCommand.highlight_table:
            err("No matches found")
            return

        left_pad = max(map(len, HighlightCommand.highlight_table.keys()))
        for match, color in sorted(HighlightCommand.highlight_table.items()):
            # do not use gef_print because the color will be overwrite
            print("{!s} | {!s}".format(
                Color.colorify(match.ljust(left_pad), color),
                Color.colorify(color, color),
            ))
        return

    @parse_args
    def do_invoke(self, args):
        self.print_highlight_table()
        return


@register_command
class HighlightClearCommand(GenericCommand):
    """Clear the highlight table."""

    _cmdline_ = "highlight clear"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    @parse_args
    def do_invoke(self, args):
        HighlightCommand.highlight_table.clear()
        return


@register_command
class HighlightAddCommand(GenericCommand):
    """Add a match to the highlight table."""

    _cmdline_ = "highlight add"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("match", metavar="MATCH", help="text or regex pattern to highlight.")
    parser.add_argument("color", metavar="COLOR", nargs="+", help="colors or styles to apply.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        '{0:s} "call   rcx" bold yellow',
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Use `gef config highlight.regex true` to enable regex matching.",
        r'Enclose regex patterns in double quotes and double each backslash (e.g., "\\d+").',
    ])

    @parse_args
    def do_invoke(self, args):
        if not args.match:
            err("Empty match")
            return
        for a in args.color:
            if a not in Color.colors:
                err("Invalid color")
                return
        if Config.get("highlight.regex"):
            try:
                re.compile(args.match)
            except (re.error, OverflowError, RecursionError) as e:
                err("Invalid regex: {}".format(e))
                return
        HighlightCommand.highlight_table[args.match] = " ".join(args.color)
        return



@register_command
class HighlightRemoveCommand(GenericCommand):
    """Remove a match from the highlight table."""

    _cmdline_ = "highlight remove"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("match", metavar="MATCH", help="the match to remove from the highlight table.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        '{0:s} "call   rcx"',
    ]).format(_cmdline_)

    @parse_args
    def do_invoke(self, args):
        HighlightCommand.highlight_table.pop(args.match, None)
        return



@register_command
class MemoryCommand(GenericCommand):
    """The base command to watch the memory."""

    _cmdline_ = "memory"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    if (sys.version_info.major, sys.version_info.minor) >= (3, 7):
        subparsers = parser.add_subparsers(title="command", dest="command", required=True)
    else:
        subparsers = parser.add_subparsers(title="command")
    subparsers.add_parser("watch")
    subparsers.add_parser("unwatch")
    subparsers.add_parser("reset")
    subparsers.add_parser("list")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=True)
        return

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):
        self.usage()
        return



@register_command
class MemoryWatchCommand(GenericCommand):
    """Add address ranges to the memory view."""

    _cmdline_ = "memory watch"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)

    def parse_count(x):
        # COUNT and UNIT are both optional, so argparse gives the UNIT of `memory watch ADDRESS UNIT` to COUNT
        if x in ["byte", "word", "dword", "qword", "pointers"]:
            return x
        return AddressUtil.parse_address(x)

    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the memory address to register for display in `context mem_watch`.")
    parser.add_argument("count", metavar="COUNT", nargs="?", type=parse_count, default=0x10,
                        help="the number of pointers, or bytes for byte/word/dword/qword. (default: %(default)s)")
    parser.add_argument("unit", nargs="?", default="pointers",
                        choices=["byte", "word", "dword", "qword", "pointers"],
                        help="the size of unit. (default: %(default)s)")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0x603000 0x100 byte",
        "{0:s} $sp",
    ]).format(_cmdline_)

    mem_watches = {}

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):
        address = AddressUtil.normalize_address(args.address)
        count, unit = args.count, args.unit
        # e.g., `memory watch $sp byte`
        if isinstance(count, str):
            if unit != "pointers":
                err("Invalid COUNT: {:s}".format(count))
                return
            count, unit = 0x10, count

        # the pane runs `dereference` or `hexdump` on every stop, so reject what they refuse here
        if unit == "pointers":
            if count == 0:
                err("COUNT must be nonzero")
                return
        elif count < 1 or count > 0x0100_0000:
            err("COUNT must be 1 to 16 MiB in bytes for {:s}".format(unit))
            return

        MemoryWatchCommand.mem_watches[address] = (count, unit)
        ok("Adding memwatch to {:#x}".format(address))
        return




@register_command
class MemoryUnwatchCommand(GenericCommand):
    """Remove address ranges from the memory view."""

    _cmdline_ = "memory unwatch"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the memory address to deregister for display in `context mem_watch`.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0x603000",
        "{0:s} $sp",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    def do_invoke(self, args):
        address = AddressUtil.normalize_address(args.address)
        res = MemoryWatchCommand.mem_watches.pop(address, None)
        if not res:
            warn("You weren't watching {:#x}".format(address))
        else:
            ok("Removed memwatch of {:#x}".format(address))
        return



@register_command
class MemoryResetCommand(GenericCommand):
    """Remove all memory watches."""

    _cmdline_ = "memory reset"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    @parse_args
    def do_invoke(self, args):
        MemoryWatchCommand.mem_watches.clear()
        ok("Memory watches cleared")
        return



@register_command
class MemoryWatchListCommand(GenericCommand):
    """List all memory watches shown in context."""

    _cmdline_ = "memory list"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    @parse_args
    def do_invoke(self, args):
        if not MemoryWatchCommand.mem_watches:
            info("No memory watches")
            return

        info("Memory watches:")
        for address, opt in sorted(MemoryWatchCommand.mem_watches.items()):
            gef_print("- {:#x} ({}, {})".format(address, opt[0], opt[1]))
        return



@register_command
class SmartCppFunctionNameCommand(GenericCommand):
    """Toggle the setting of `context.smart_cpp_function_name`."""

    _cmdline_ = "smart-cpp-function-name"
    _category_ = "01-f. Debugging Support - Context Extension"
    _aliases_ = ["cpp"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    @parse_args
    def do_invoke(self, args):
        setting = Config.get_gef_setting("context.smart_cpp_function_name")
        gdb.execute("gef config context.smart_cpp_function_name {!s}".format(not setting), to_string=True)
        return


@register_command
class ExtraCommand(GenericCommand):
    """The base command to add, remove, list or clear user-specified commands of `context extra`."""

    _cmdline_ = "extra"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    if (sys.version_info.major, sys.version_info.minor) >= (3, 7):
        subparsers = parser.add_subparsers(title="command", dest="command", required=True)
    else:
        subparsers = parser.add_subparsers(title="command")
    subparsers.add_parser("add")
    subparsers.add_parser("remove")
    subparsers.add_parser("list")
    subparsers.add_parser("clear")
    _syntax_ = parser.format_help()

    def __init__(self, *args, **kwargs):
        prefix = kwargs.get("prefix", True)
        super().__init__(prefix=prefix)
        return

    @parse_args
    def do_invoke(self, args):
        self.usage()
        return



@register_command
class ExtraAddCommand(ExtraCommand):
    """Add a user-specified command to execute each time the context is displayed."""

    _cmdline_ = "extra add"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("cmd", metavar="GDB_CMD", help="gdb command.")
    parser.add_argument("arg", metavar="ARG", nargs="*", help="arguments of gdb command.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=False)
        return

    # Need not @parse_args because argparse can't stop interpreting options for user specified command.
    def do_invoke(self, argv):
        from gef.commands.debugging.context import ContextExtraCommand

        if not argv or argv in (["-h"], ["--help"]):
            self.usage()
            return
        if len(argv) == 1:
            command = argv[0].strip()
        else:
            command = self.command_args.strip()
        if not command:
            self.usage()
            return
        ContextExtraCommand.context_extra_commands.append(command)
        return



@register_command
class ExtraListCommand(ExtraCommand):
    """List user-specified commands to execute each time the context is displayed."""

    _cmdline_ = "extra list"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    def do_invoke(self, args):
        from gef.commands.debugging.context import ContextExtraCommand

        if not ContextExtraCommand.context_extra_commands:
            warn("Nothing to display")
            return
        for i, command in enumerate(ContextExtraCommand.context_extra_commands):
            gef_print("[{:3d}] {:s}".format(i, command))
        return



@register_command
class ExtraRemoveCommand(ExtraCommand):
    """Remove a user-specified command to execute each time the context is displayed."""

    _cmdline_ = "extra remove"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("index", metavar="INDEX", type=int,
                        help="the index of the command to remove from the automatic execution.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    def do_invoke(self, args):
        from gef.commands.debugging.context import ContextExtraCommand

        if 0 <= args.index < len(ContextExtraCommand.context_extra_commands):
            ContextExtraCommand.context_extra_commands.pop(args.index)
        else:
            err("Index out of range")
        return



@register_command
class ExtraClearCommand(ExtraCommand):
    """Clear all user-specified commands to execute each time the context is displayed."""

    _cmdline_ = "extra clear"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    def do_invoke(self, args):
        from gef.commands.debugging.context import ContextExtraCommand

        ContextExtraCommand.context_extra_commands = []
        return



@register_command
class CommentCommand(GenericCommand):
    """The base command to add, remove, list or clear the comment."""

    _cmdline_ = "comment"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    if (sys.version_info.major, sys.version_info.minor) >= (3, 7):
        subparsers = parser.add_subparsers(title="command", dest="command", required=True)
    else:
        subparsers = parser.add_subparsers(title="command")
    subparsers.add_parser("add")
    subparsers.add_parser("remove")
    subparsers.add_parser("list")
    subparsers.add_parser("clear")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Comments are temporary only. Note that they will be deleted when GDB exits.",
        "A comment is attached to the absolute address, so it stays there after re-running with ASLR,",
        "and is also shown at the same address of another inferior.",
    ])

    def __init__(self, *args, **kwargs):
        prefix = kwargs.get("prefix", True)
        super().__init__(prefix=prefix)
        return

    @staticmethod
    def parse_location(location):
        """Return the address of LOCATION as context-code looks it up, or None if invalid."""
        # context-code shows the linear address of CS:IP on x86_16, but `$pc` is IP
        if is_x86_16() and location == "$pc":
            return runtime.current_arch.pc
        try:
            address = AddressUtil.parse_address(location)
        except (gdb.error, ValueError):
            return None
        if not 0 <= address < AddressUtil.get_vmem_end():
            return None
        # context-code looks up the address without the Thumb bit (e.g., `$lr` or a function pointer)
        if is_arm32() or is_arm32_cortex_m():
            address &= ~1
        return address

    @parse_args
    @require_arch_set
    def do_invoke(self, args):
        self.usage()
        return



@register_command
class CommentAddCommand(CommentCommand):
    """Add a comment to a specific address."""

    _cmdline_ = "comment add"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION",
                        help="the address for comment.")
    parser.add_argument("comment", metavar="COMMENT",
                        help="the comment to display next to the instruction in the code pane.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    @require_arch_set
    def do_invoke(self, args):
        from gef.commands.debugging.context import ContextCodeCommand

        if not is_alive():
            filepath = Path.get_filepath()
            if filepath:
                elf = Elf.get_elf(filepath)
            else:
                elf = None
            if elf is not None and elf.is_valid() and elf.is_pie():
                try:
                    value = int(args.location, 0)
                except ValueError:
                    warn("PIE symbols require a running process")
                    return
                # the address in the file (e.g., by objdump) is relocated at runtime
                for phdr in elf.phdrs:
                    if phdr.p_type == Elf.Phdr.PT_LOAD and phdr.p_vaddr <= value < phdr.p_vaddr + phdr.p_memsz:
                        warn("PIE addresses require a running process")
                        return
        location = CommentCommand.parse_location(args.location)
        if location is None:
            err("Invalid address")
            return
        if not is_alive():
            # a function of a shared library is resolved to the PLT stub of the executable before running
            symbol = Symbol.lookup_gdb(location)
            if symbol and symbol[0].endswith("@plt"):
                warn("The comment is attached to {:s}, since shared libraries are not loaded yet".format(symbol[0]))
        comms = ContextCodeCommand.context_comments.get(location, [])
        ContextCodeCommand.context_comments[location] = comms + [args.comment]
        return



@register_command
class CommentLsCommand(CommentCommand):
    """List the comments."""

    _cmdline_ = "comment list"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    @require_arch_set
    def do_invoke(self, args):
        from gef.commands.debugging.context import ContextCodeCommand

        if not ContextCodeCommand.context_comments:
            warn("Nothing to display")
            return
        for loc, comms in sorted(ContextCodeCommand.context_comments.items()):
            for i, comm in enumerate(comms):
                gef_print("{:#x}: [{:3d}] {:s}".format(loc, i, comm))
        return


@register_command
class CommentRemoveCommand(CommentCommand):
    """Remove the specified comment."""

    _cmdline_ = "comment remove"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION",
                        help="the address for comment.")
    parser.add_argument("index", metavar="INDEX", nargs="?", type=int,
                        help="the index of comment to remove. If omitted, all comments for that address will be deleted.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    @require_arch_set
    def do_invoke(self, args):
        from gef.commands.debugging.context import ContextCodeCommand

        location = CommentCommand.parse_location(args.location)
        if location not in ContextCodeCommand.context_comments:
            err("Invalid location")
            return
        if args.index is None:
            del ContextCodeCommand.context_comments[location]
        else:
            if not 0 <= args.index < len(ContextCodeCommand.context_comments[location]):
                err("Index out of range")
                return
            ContextCodeCommand.context_comments[location].pop(args.index)
            if len(ContextCodeCommand.context_comments[location]) == 0:
                del ContextCodeCommand.context_comments[location]
        return



@register_command
class CommentClearCommand(CommentCommand):
    """Clear all comments."""

    _cmdline_ = "comment clear"
    _category_ = "01-f. Debugging Support - Context Extension"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    @require_arch_set
    def do_invoke(self, args):
        from gef.commands.debugging.context import ContextCodeCommand

        ContextCodeCommand.context_comments = {}
        return


@register_command
class RopperCommand(GenericCommand):
    """Invoke ropper to search rop gadgets."""

    _cmdline_ = "ropper"
    _category_ = "01-i. Debugging Support - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("args", metavar="ROPPER_OPTIONS", nargs="*",
                        help="An array of arguments to pass as is to the ropper command. (default: --file <debuggee>)")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}",
        "{0:s} -h                  # show detail of options",
        '{0:s} --jmp "rax,rcx"     # filter by jmp registers',
        '{0:s} --search "pop r?x"  # filter by pop registers',
    ]).format(_cmdline_)

    _help_ = None
    _help_examples_ = None

    def run_ropper(self, argv, capture=False, console=False):
        """Run the loaded ropper module in a child process. If capture is True, return the output."""
        import warnings

        if capture:
            rfd, wfd = os.pipe()

        # ropper set up own autocompleter after which gdb/gef autocomplete don't work
        # due to fork/waitpid, child will be broken but parent will not change
        sys.stdout.flush()
        sys.stderr.flush()
        with warnings.catch_warnings():
            # Python 3.12+ warns fork() of the multi-threaded gdb, but the child only runs ropper and exits
            warnings.filterwarnings("ignore", message=r"This process .* is multi-threaded", category=DeprecationWarning)
            pid = os.fork()
        if pid == 0:
            # Reorder GdbRemoveReadlineFinder in child processes so readline can be loaded.
            finder = None
            for x in list(sys.meta_path):
                if type(x).__name__ == "GdbRemoveReadlineFinder":
                    finder = x
                    sys.meta_path.remove(x)
                    break
            if finder is not None:
                sys.meta_path.append(finder)
            # doit
            try:
                # The SIGINT handler of gdb restarts the blocking calls, then Ctrl-C kills only the workers of ropper and
                # ropper waits for them forever. The handler of Python raises KeyboardInterrupt also in the workers.
                signal.signal(signal.SIGINT, signal.default_int_handler)
                if capture:
                    # ropper writes to sys.stdout of the import time, which is gdb's stdout (fd 1), so connect it to the pipe
                    os.close(rfd)
                    os.dup2(wfd, 1)
                sys.argv = ["ropper"] # argparse of ropper shows it as the program name
                ropper = sys.modules["ropper"]
                ropper.start(argv)
            except BaseException: # the child must not return to gdb, even by SystemExit or KeyboardInterrupt
                pass
            sys.stdout.flush()
            sys.stderr.flush()
            os._exit(0)

        output = None
        if capture:
            os.close(wfd)
            with os.fdopen(rfd) as f:
                output = f.read()

        # gdb restarts os.waitpid on SIGINT, so poll it to get KeyboardInterrupt of Ctrl-C by time.sleep
        while True:
            try:
                wpid, _ = os.waitpid(pid, os.WNOHANG)
                if wpid != 0:
                    break
                time.sleep(0.1)
            except KeyboardInterrupt:
                if console:
                    # the console of ropper handles Ctrl-C by itself
                    continue
                # ropper may ignore KeyboardInterrupt and keep running (e.g., while removing double gadgets)
                try:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
                except OSError:
                    pass
                raise
        return output

    def print_help(self):
        self.usage()

        # the ropper command may not be in PATH (e.g., venv-gef), so use the loaded module
        if self._help_ is None:
            self._help_ = self.run_ropper(["--help"], capture=True)
        if self._help_examples_ is None:
            self._help_examples_ = self.run_ropper(["--help-examples"], capture=True)

        help_text = [
            titlify("ropper --help"),
            self._help_.rstrip(),
            titlify("ropper --help-examples"),
            self._help_examples_.rstrip(),
        ]
        gef_print("\n".join(help_text), less=True)
        return

    # Need not @parse_args because argparse can't stop interpreting options for ropper.
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware"))
    @ModuleLoader.load_ropper
    def do_invoke(self, argv):
        if "-h" in argv or "--help" in argv:
            self.print_help()
            return

        # Interpret the options by the parser of ropper, since it accepts abbreviations (`--fil`) and joined options (`-sf`).
        # If it fails, pass them as is, and ropper reports the error.
        Options = sys.modules["ropper"].Options
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                ropper_args = Options._createArgParser(object.__new__(Options)).parse_args(argv)
        except (AttributeError, SystemExit):
            ropper_args = None

        files = []
        need_file = ropper_args is not None
        if ropper_args is not None:
            if ropper_args.file:
                files = ropper_args.file
            # the options that work without a file (Options._analyseArguments of ropper)
            for key in ["file", "version", "asm", "disasm", "clear_cache", "help_examples", "console"]:
                if getattr(ropper_args, key, None):
                    need_file = False

        remote_copy = None
        try:
            if need_file:
                filepath = Path.get_filepath()
                if filepath is None and is_remote_debug():
                    remote_path = Path.get_remote_filepath()
                    if remote_path:
                        fd, remote_copy = GefUtil.mkstemp(prefix="ropper-", suffix="-" + os.path.basename(remote_path))
                        os.close(fd)
                        try:
                            gdb.execute("remote get {:s} {:s}".format(
                                GefUtil.quote_gdb_argument(remote_path), GefUtil.quote_gdb_argument(remote_copy),
                            ), to_string=True)
                        except gdb.error as e:
                            err("Could not retrieve remote binary: {!s}".format(e))
                            return
                        filepath = remote_copy
                if filepath is None:
                    err("Missing info about file. Please set: `file /path/to/target_binary`")
                    return
                argv.extend(["--file", filepath])
                files = [filepath]

            for filepath in files:
                if not os.path.isfile(filepath):
                    err("Invalid filepath: {!r}".format(filepath))
                    return

            if files:
                gef_print(titlify(" ".join(repr(x) for x in files)))
            self.run_ropper(argv, console=getattr(ropper_args, "console", False))
        finally:
            # also on KeyboardInterrupt of Ctrl-C
            if remote_copy:
                os.unlink(remote_copy)
        return



@register_command
class RpCommand(GenericCommand, BufferingOutput):
    """Invoke rp++ (v2) command to search rop gadgets (x64/x86 only)."""

    _cmdline_ = "rp"
    _category_ = "01-i. Debugging Support - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--bin", action="store_true", help="apply rp++ to binary itself.")
    group.add_argument("--libc", action="store_true", help="apply rp++ to libc.so searched from vmmap.")
    group.add_argument("--file", help="apply rp++ to specified file.")
    group.add_argument("--kernel", action="store_true", help="dump kernel, then apply vmlinux-to-elf and rp++.")
    parser.add_argument("-f", "--filter", action="append", type=re.compile, default=[], help="REGEXP filter.")
    parser.add_argument("-r", "--rop", dest="rop_N", type=int, default=3,
                        help="the max length of rop gadget. (default: %(default)s)")
    parser.add_argument("-a", "--allow-branches", action="store_true", help="enable --allow-branches.")
    parser.add_argument("--rescan", action="store_true", help="do not use cache.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("--no-print", action="store_true",
                        help="run rp, create a temporary file, but don't display it.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        '{0:s} --bin -f "pop r[abcd]x"',
        '{0:s} --libc -f "(xchg|mov) [re]sp, \\\\w+" -f "ret"',
        "{0:s} --bin -a                                      # show more gadgets",
        "{0:s} --kernel                                      # only under qemu-system",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_FILENAME)
        return

    def exec_rp(self, rp, ropN, allow_branches, rescan, data, path):
        """Run rp++ to search for ROP gadgets in data (the content of path), saving output to a file and returning its path."""
        if allow_branches:
            astr = "ab"
        else:
            astr = ""
        h = hashlib.sha256(data).hexdigest()[-16:]
        output_file = "rp{:d}{:s}_{:s}-{:s}.txt".format(ropN, astr, os.path.basename(path), h)
        output_path = os.path.join(GEF_TEMP_DIR, output_file)
        if not rescan and os.path.isfile(output_path):
            stat = os.stat(output_path)
            # GEF_TEMP_DIR has no sticky bit, so a file put by another user is not reused
            if stat.st_size > 0 and stat.st_uid == os.geteuid():
                info("A previously used file found, will be reused")
                return output_path

        if allow_branches:
            aops = "--allow-branches "
        else:
            aops = ""
        # path may be in the remote, so rp-lin reads the local copy of data.
        # rp-lin may fail or be interrupted, so its output is moved to output_path only when it succeeds.
        with ContextManager.temporary_file(data, prefix="rp", suffix="-" + os.path.basename(path)) as input_path:
            with ContextManager.temporary_file(b"", prefix="rp", suffix=".txt") as tmp_output_path:
                cmd = "{:s} --file={:s} --rop={:d} {:s}--unique > {:s}".format(
                    shlex.quote(rp), shlex.quote(input_path), ropN, aops, shlex.quote(tmp_output_path),
                )
                gef_print(titlify(cmd))
                if GefUtil.os_system(cmd):
                    err("rp-lin failed")
                    return None
                os.replace(tmp_output_path, output_path)
        return output_path

    def apply_filter(self, rp_output_path, base_address, text_range):
        """Apply regex filters to rp++ output, adjust gadget addresses, and store matching lines."""
        if not os.path.exists(rp_output_path):
            err("Could not find {!r}".format(rp_output_path))
            return
        lines = open(rp_output_path, "r").read()

        for line in lines.splitlines():
            line = Color.remove_color(line)

            match = True
            for re_pattern in self.args.filter:
                if not re_pattern.search(line):
                    match = False
                    break

            if match:
                if line.startswith("0x"):
                    x = line.split(":")
                    addr, gadget = int(x[0], 16), ":".join(x[1:])
                    if text_range is not None:
                        text_start, text_end = text_range
                        # vmlinux-to-elf makes the dumped .rodata executable as well, but it is NX actually
                        if not text_start <= addr < text_end:
                            continue
                    addr -= base_address # fix address
                    x = Color.redify("{:#08x}".format(addr)) + ":" + gadget # repaint color
                else:
                    x = line
                self.out.append(x)
        return

    @parse_args
    @exclude_specific_gdb_mode(mode=("kgdb", "vmware"))
    def do_invoke(self, args):
        from gef.commands.kernel.symbol_type import VmlinuxToElfApplyCommand

        file_path = args.file
        remote_path = None
        if args.bin:
            file_path = Path.get_filepath()
            if file_path is None and is_remote_debug():
                # gdbserver without the local file (`target:/path`), so the remote one is read like ropper
                remote_path = Path.get_remote_filepath()
            if file_path is None and remote_path is None:
                err("Could not find the binary")
                return

        if file_path is not None:
            if not os.path.isfile(file_path):
                err("Could not find {}".format(file_path))
                return
            elf = Elf.get_elf(file_path)
            if elf is None or not elf.is_valid():
                err("Invalid ELF")
                return
            if elf.e_machine not in (Elf.EM_386, Elf.EM_X86_64):
                warn("This command is not supported on this architecture")
                return
        else:
            if not is_alive():
                warn("No debugging session active")
                return
            if not (is_x86_32() or is_x86_64()):
                warn("This command is not supported on this architecture")
                return

        try:
            rp = GefUtil.which("rp-lin")
        except FileNotFoundError as e:
            err("{}".format(e))
            return

        if args.kernel:
            try:
                nm = GefUtil.which(Config.get("gef.nm_command"))
                grep = GefUtil.which("grep")
            except FileNotFoundError as e:
                err("{}".format(e))
                return

        base_address = 0
        text_range = None
        data = None
        if args.libc:
            libc_targets = ("libc-2.", "libc.so.6", "libuClibc-", "/libc.so")
            libc = ProcessMap.process_lookup_path(libc_targets)
            if libc is None:
                err("Could not find the libc")
                return
            # the path in vmmap may be in the remote, the container or the sysroot of qemu-user
            data, _ = GefUtil.read_mapped_file(libc)
            if not data:
                err("Could not read {:s}".format(libc.path))
                return
            path = libc.path
        elif args.bin and remote_path is not None:
            data = Path.read_remote_file(remote_path)
            if not data:
                err("Could not read {:s}".format(remote_path))
                return
            path = remote_path
        elif args.bin:
            path = file_path
        elif args.file:
            path = args.file
        elif args.kernel:
            if not is_qemu_system():
                err("--kernel is supported under qemu-system only")
                return

            info("Wait for memory scan")
            # dump kernel then apply vmlinux-to-elf
            symboled_vmlinux_file = VmlinuxToElfApplyCommand.dump_kernel_elf(args.rescan)
            if symboled_vmlinux_file is None:
                err("Failed to create kernel ELF")
                return
            path = symboled_vmlinux_file

            # The ELF may be made at another KASLR offset (in a previous boot), so the addresses of the running kernel
            # are moved to its `.kernel` section, which starts at the text base of the dump.
            shdr = Elf.get_elf(symboled_vmlinux_file).get_shdr(".kernel")
            if shdr is None:
                err("Could not find .kernel section")
                return
            klayout = Kernel.layout()
            delta = shdr.sh_addr - klayout.text_base

            cmd = "{:s} {:s} | {:s} ' _stext$'".format(
                shlex.quote(nm), shlex.quote(symboled_vmlinux_file), shlex.quote(grep),
            )
            out = GefUtil.gef_execute_external(cmd, as_list=True, shell=True)
            # vmlinux-to-elf may misread kallsyms and leave _stext undefined (`U _stext`, e.g., 4.14 without
            # CONFIG_KALLSYMS_ALL), so use the kallsyms that gef resolved then
            if len(out) == 1 and len(out[0].split()) == 3:
                base_address = int(out[0].split()[0], 16)
            else:
                base_address = Ksym.get_addr("_stext")
                if base_address is not None:
                    base_address += delta
            if base_address is None:
                err("Failed to resolve _stext")
                return
            text_range = (klayout.text_base + delta, klayout.text_end + delta)

        if data is None:
            try:
                data = open(path, "rb").read()
            except OSError as e:
                err("{}".format(e))
                return

        # invoke rp++
        rp_output_path = self.exec_rp(rp, args.rop_N, args.allow_branches, args.rescan, data, path)
        if rp_output_path is None:
            return

        if args.no_print:
            return

        # filtering
        self.out = []
        self.apply_filter(rp_output_path, base_address, text_range)

        # print
        self.print_output(check_terminal_size=True)
        return



@register_command
class FollowCommand(GenericCommand):
    """View / modify the follow-fork-mode setting of GDB."""

    _cmdline_ = "follow"
    _category_ = "01-i. Debugging Support - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    modes = ["child", "parent"]
    parser.add_argument("command", nargs="?", default=None, choices=modes,
                        metavar="{child,parent}", help="set gdb follow settings.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(complete="use_user_complete")
        return

    def complete(self, text, word):
        return GefUtil.complete_candidates(self.modes, text, word)

    @parse_args
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware"))
    def do_invoke(self, args):
        if args.command is None:
            follow = gdb.parameter("follow-fork-mode")
            if follow == "child":
                msg = "follow " + Color.redify("Child")
            else:
                msg = "follow " + Color.redify("Parent")
            gef_print(msg)
        elif args.command == "child":
            info("Follow child")
            gdb.execute("set follow-fork-mode child")
        elif args.command == "parent":
            info("Follow parent")
            gdb.execute("set follow-fork-mode parent")
        return



class FormatStringBreakpoint(gdb.Breakpoint):
    """Inspect stack for format string."""

    def __init__(self, func_address, func_name, num_args, verbose=False):
        # A name would place the breakpoint after the prologue, where the arguments may be overwritten,
        # and also in the functions of the same name in other scopes (e.g., C++ namespaces).
        super().__init__("*{:#x}".format(func_address), type=gdb.BP_BREAKPOINT, internal=not verbose)
        self.func_address = func_address
        self.func_name = func_name
        self.num_args = num_args
        self.enabled = True
        return

    def read_format_string(self, addr):
        max_length = Config.get("context.nb_max_string_length")
        if "wprintf" not in self.func_name and "wscanf" not in self.func_name:
            # escape the raw bytes (e.g., the addresses in an attacking format string) and the newlines
            data = read_cstring_from_memory(addr, raw=True) or b""
            content = data.decode("utf-8", "surrogateescape")
            if len(content) > max_length:
                return String.repr_os_path(content[:max_length]) + "[...]"
            return String.repr_os_path(content)

        width = GefUtil.type_size("wchar_t") or 4
        data = bytearray()
        suffix = ""
        for index in range(max_length + 1):
            char = read_memory(addr + index * width, width, safe=True)
            if char is None:
                break
            if not any(char):
                break
            if index == max_length:
                suffix = "[...]"
                break
            data.extend(char)
        if Endian.is_little_endian():
            encoding_suffix = "le"
        else:
            encoding_suffix = "be"
        encoding = "utf-{:d}{:s}".format(width * 8, encoding_suffix)
        return String.repr_os_path(data.decode(encoding, errors="backslashreplace")) + suffix

    def stop(self):
        from gef.commands.debugging.context import ContextExtraCommand

        Cache.reset_gef_caches()
        msg = []
        ptr, addr = runtime.current_arch.get_ith_parameter(self.num_args)
        addr = ProcessMap.lookup(addr)

        if not addr.valid:
            return False

        # the maps may be unavailable (e.g., context.disable_vmmap)
        if addr.section is None:
            return False

        if addr.section.permission.value & Permission.WRITE:
            msg.append(Color.colorify("Format string helper", "bold yellow"))

            content = self.read_format_string(addr.value)
            msg.append("Possible insecure format string: {:s}('{:s}'  ->  {:#x}: {:s})".format(
                self.func_name, ptr, addr.value, content,
            ))

            if addr.info:
                name = addr.info.name
            else:
                name = addr.section.path
            msg.append("Reason: '{:s}()' with format-string arg #{:d} is in writable page {:s} ({:s})".format(
                self.func_name, self.num_args, str(addr), name,
            ))

            ContextExtraCommand.push_context_message("warn", "\n".join(msg))
            return True
        return False




@register_command
class FormatStringSearchCommand(GenericCommand):
    """Continue until a writable format string or another stop, then remove helper breakpoints."""

    _cmdline_ = "format-string-helper"
    _category_ = "01-i. Debugging Support - Other"
    _aliases_ = ["fmtstr-helper"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-r", "--remove-breakpoint", action="store_true",
                        help="remove the format-string-helper related breakpoints.")
    parser.add_argument("-v", "--verbose", action="store_true", help="display target functions of breakpoint.")
    parser.add_argument("--setup-only", action="store_true",
                        help="set current breakpoints without continuing or automatic cleanup.")
    _syntax_ = parser.format_help()

    dangerous_functions = {
        "printf": 0,          # int printf(const char *fmt, ...);
        "fprintf": 1,         # int fprintf(FILE *stream, const char *fmt, ...);
        "dprintf": 1,         # int dprintf(int fd, const char *fmt, ...);
        "sprintf": 1,         # int sprintf(char *str, const char *fmt, ...);
        "asprintf": 1,        # int asprintf(char **strp, const char *fmt, ...);
        "snprintf": 2,        # int snprintf(char *str, size_t size, const char *fmt, ...);
        "wprintf": 0,         # int wprintf(const wchar_t *fmt, ...);
        "fwprintf": 1,        # int fwprintf(FILE *stream, const wchar_t *fmt, ...);
        "swprintf": 2,        # int swprintf(wchar_t *str, size_t n, const wchar_t *fmt, ...);
        "obstack_printf": 1,  # int obstack_printf(struct obstack *obstack, const char *fmt, ...);
        "__printf_chk": 1,    # int __printf_chk(int flag, const char *fmt);
        "__fprintf_chk": 2,   # int __fprintf_chk(FILE *stream, int flag, const char *fmt, ...);
        "__dprintf_chk": 2,   # int __dprintf_chk(int d, int flags, const char *fmt, ...)
        "__sprintf_chk": 3,   # int __sprintf_chk(char *str, int flag, size_t strlen, const char *fmt, ...);
        "__asprintf_chk": 2,  # int __asprintf_chk(char **strp, int flag, const char *fmt, ...)
        "__snprintf_chk": 4,  # int __snprintf_chk(char *str, size_t maxlen, int flag, size_t strlen, const char *fmt, ...);
        "__wprintf_chk": 1,   # int __wprintf_chk(int flag, const wchar_t *format, ...);
        "__fwprintf_chk": 2,  # int __fwprintf_chk(FILE *stream, int flag, const wchar_t *format, ...);
        "__swprintf_chk": 4,  # int __swprintf_chk(wchar_t *str, size_t n, int flag, size_t len, const wchar_t *fmt, ...);
        "__obstack_printf_chk": 2, # int __obstack_printf_chk(struct obstack *obstack, int flag, const char *fmt, ...);

        "vprintf": 0,         # int vprintf(const char *fmt, va_list ap);
        "vfprintf": 1,        # int vfprintf(FILE *stream, const char *fmt, va_list ap);
        "vdprintf": 1,        # int vdprintf(int fd, const char *fmt, va_list ap);
        "vsprintf": 1,        # int vsprintf(char *str, const char *fmt, va_list ap);
        "vasprintf": 1,       # int vasprintf(char **strp, const char *fmt, va_list ap);
        "vsnprintf": 2,       # int vsnprintf(char *str, size_t size, const char *fmt, va_list ap);
        "vwprintf": 0,        # int vwprintf(const wchar_t *fmt, va_list ap);
        "vfwprintf": 1,       # int vfwprintf(FILE *stream, const wchar_t *fmt, va_list ap);
        "vswprintf": 2,       # int vswprintf(wchar_t *str, size_t maxlen, const wchar_t *fmt, va_list ap);
        "obstack_vprintf": 1, # int obstack_vprintf(struct obstack *obstack, const char *fmt, va_list ap);
        "__vprintf_chk": 1,   # int __vprintf_chk(int flag, const char *fmt, va_list ap);
        "__vfprintf_chk": 2,  # int __vfprintf_chk(FILE *stream, int flag, const char *fmt, va_list ap);
        "__vdprintf_chk": 2,  # int __vdprintf_chk(int d, int flag, const char *fmt, va_list ap);
        "__vsprintf_chk": 3,  # int __vsprintf_chk(char *str, int flag, size_t slen, const char *fmt, va_list ap);
        "__vasprintf_chk": 2, # int __vasprintf_chk(char **strp, int flag, const char *fmt, va_list ap);
        "__vsnprintf_chk": 4, # int __vsnprintf_chk(char *str, size_t n, int flag, size_t len, const char *fmt, va_list ap);
        "__vwprintf_chk": 1,  # int __vwprintf_chk(int flag, const wchar_t *fmt, va_list ap);
        "__vfwprintf_chk": 2, # int __vfwprintf_chk(FILE *stream, int flag, const wchar_t *fmt, va_list ap);
        "__vswprintf_chk": 4, # int __vswprintf_chk(wchar_t *s, size_t n, int flag, size_t l, const wchar_t *fmt, va_list ap);
        "__obstack_vprintf_chk": 2, # int __obstack_vprintf_chk(struct obstack *ob, int flag, const char *fmt, va_list ap);

        "syslog": 1,          # void syslog(int priority, const char *fmt, ...);
        "vsyslog": 1,         # void vsyslog(int priority, const char *fmt, va_list ap);
        "__syslog_chk": 2,    # void __syslog_chk(int priority, int flag, const char *fmt, ...);
        "__vsyslog_chk": 2,   # void __vsyslog_chk(int priority, int flag, const char *fmt, va_list ap);

        "scanf": 0,           # int scanf(const char *fmt, ...);
        "fscanf": 1,          # int fscanf(FILE *stream, const char *fmt, ...);
        "sscanf": 1,          # int sscanf(const char *str, const char *fmt, ...);
        "wscanf": 0,          # int wscanf(const wchar_t *fmt, ...);
        "fwscanf": 1,         # int fwscanf(FILE *stream, const wchar_t *fmt, ...);
        "swscanf": 1,         # int swscanf(const wchar_t *ws, const wchar_t *fmt, ...);

        "vscanf": 0,          # int vscanf(const char *fmt, va_list ap);
        "vfscanf": 1,         # int vfscanf(FILE *stream, const char *fmt, va_list ap);
        "vsscanf": 1,         # int vsscanf(const char *str, const char *fmt, va_list ap);
        "vwscanf": 0,         # int vwscanf(const wchar_t *fmt, va_list ap);
        "vfwscanf": 1,        # int vfwscanf(FILE *stream, const wchar_t *fmt, va_list ap);
        "vswscanf": 1,        # int vswscanf(const wchar_t *s, const wchar_t *fmt, va_list ap);

        "warn": 0,            # void warn(const char *fmt, ...);
        "warnx": 0,           # void warnx(const char *fmt, ...);
        "err": 1,             # void err(int status, const char *fmt, ...);
        "errx": 1,            # void errx(int status, const char *fmt, ...);

        "vwarn": 0,           # void vwarn(const char *fmt, va_list ap);
        "vwarnx": 0,          # void vwarnx(const char *fmt, va_list ap);
        "verr": 1,            # void verr(int status, const char *fmt, va_list ap);
        "verrx": 1,           # void verrx(int status, const char *fmt, va_list ap);

        "error": 2,           # void error(int status, int errnum, const char *fmt, ...);
        "error_at_line": 4,   # void error_at_line(int status, int errnum, const char *file, uint line, const char *fmt, ...);

        "argp_error": 1,      # void argp_error(const struct argp_state *state, const char *fmt, ...);
        "argp_failure": 3,    # void argp_failure(const struct argp_state *s, int status, int errnum, const char *fmt, ...);

        "strfmon": 2,         # ssize_t strfmon(char *s, size_t max, const char *fmt, ...);
        "strfmon_l": 3,       # ssize_t strfmon_l(char *s, size_t max, locale_t loc, const char *fmt, ...);

        "xasprintf": 0,       # char* xasprintf(const char *fmt, ...);
        "xvasprintf": 0,      # char* xvasprintf(const char *fmt, va_list ap);
    }
    dangerous_functions.update({
        prefix + name: num_arg
        for name, num_arg in dangerous_functions.items() if name.endswith("scanf")
        for prefix in ("__isoc99_", "__isoc23_")
    })
    # the IEEE128 long double of PPC64LE (glibc 2.32~) redirects them to __printfieee128, __printf_chkieee128, etc.
    dangerous_functions.update({
        "__" + name.lstrip("_") + "ieee128": num_arg for name, num_arg in dangerous_functions.items()
    })

    breakpoints = []
    verbose = False

    def get_function_addresses(self):
        functions = {name: set() for name in self.dangerous_functions}
        local_functions = {name: set() for name in self.dangerous_functions}
        elfv1 = False
        if is_ppc64():
            elfv1 = PPC64.is_elfv1()
        symbols = gdb.execute("maintenance print msymbols", to_string=True)
        pattern = r"^\[\s*\d+\] ([TtDd]) (0x[0-9a-f]+) (\w+) section (\S+)"
        for symbol_type, address, name, section in re.findall(pattern, symbols, re.MULTILINE):
            if name not in functions:
                continue
            address = int(address, 16)
            if symbol_type in "Dd":
                # PPC64 ELFv1 has `name` as the function descriptor in .opd, and only some functions have `.name`
                if not elfv1:
                    continue
                if section != ".opd":
                    continue
                # .opd of a library loaded later may not be relocated yet
                address = read_int_from_memory(address, safe=True)
                if not is_valid_addr(address):
                    continue
            # the callers in the same module of PPC64 ELFv2 enter the local entry, skipping the TOC setup
            address = Kernel.get_local_entry(address)
            if symbol_type in "TD":
                functions[name].add(address)
            else:
                local_functions[name].add(address)
        # A static function of the program (e.g., `static void warn(char *)`) is not the libc one of the same name,
        # but a static binary has the hidden functions of libc as the local ones (e.g., __sprintf_chk of MIPS).
        for name, addresses in functions.items():
            if not addresses:
                addresses.update(local_functions[name])
        return functions

    def remove_breakpoints(self):
        bp_count = 0
        while FormatStringSearchCommand.breakpoints:
            bp = FormatStringSearchCommand.breakpoints.pop()
            if bp.is_valid():
                bp.delete()
                bp_count += 1
        ok("Removed {:d} FormatStringBreakpoint".format(bp_count))
        return

    def add_breakpoints(self, verbose=False):
        functions = self.get_function_addresses()
        # the breakpoints already set keep their addresses, so add only the new ones (e.g., in a new objfile)
        addresses = {bp.func_address for bp in FormatStringSearchCommand.breakpoints}

        bp_count = 0
        for func_name, func_addresses in functions.items():
            num_arg = self.dangerous_functions[func_name]
            for func_address in sorted(func_addresses):
                if func_address in addresses:
                    continue
                if verbose:
                    # GDB prints breakpoint details when the breakpoint is visible.
                    gef_print(func_name + ": ", end="")
                bp = FormatStringBreakpoint(func_address, func_name, num_arg, verbose=verbose)
                FormatStringSearchCommand.breakpoints.append(bp)
                addresses.add(func_address)
                bp_count += 1
        return bp_count

    def on_new_objfile(self, event):
        added = self.add_breakpoints(FormatStringSearchCommand.verbose)
        if added:
            info("Enabled {:d} more FormatStringBreakpoint".format(added))
        return

    def on_exit(self, event):
        # The breakpoints at the addresses in the libraries cannot be inserted at the start of the next run,
        # so remove them, and on_new_objfile sets them again (at the new addresses if randomized).
        self.remove_breakpoints()
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("core", "qemu-system", "kgdb", "vmware", "wine"))
    @require_arch_set
    def do_invoke(self, args):
        if args.remove_breakpoint:
            self.remove_breakpoints()
            gdb.events.new_objfile.disconnect(self.on_new_objfile)
            EventHooking.gef_on_exit_unhook(self.on_exit)
            return

        FormatStringSearchCommand.breakpoints = [
            bp for bp in FormatStringSearchCommand.breakpoints if bp.is_valid()
        ]
        if FormatStringSearchCommand.breakpoints:
            err("Breakpoints have been set already")
            return

        FormatStringSearchCommand.verbose = args.verbose
        try:
            bp_count = self.add_breakpoints(args.verbose)
            ok("Enabled {:d}/{:d} FormatStringBreakpoint".format(bp_count, len(self.dangerous_functions)))
            if args.setup_only:
                # keep them for the libraries loaded later and the next runs
                gdb.events.new_objfile.connect(self.on_new_objfile)
                EventHooking.gef_on_exit_hook(self.on_exit)
            else:
                with EventHooking.temporary("new_objfile", self.on_new_objfile):
                    gdb.execute("continue")
        finally:
            if not args.setup_only:
                self.remove_breakpoints()
        return




@register_command
class OneGadgetCommand(GenericCommand):
    """Invoke `one_gadget`."""

    _cmdline_ = "onegadget"
    _category_ = "01-i. Debugging Support - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-s", "--apply-smart-filter", action="store_true",
                        help="filter valid gadgets for the current register and memory values (x64 only).")
    parser.add_argument("-o", "--output-format", metavar="FORMAT",
                        help="pass the output format to one_gadget (e.g. raw).")
    _syntax_ = parser.format_help()

    def parse_exp(self, exp, libc_base):
        orig_exp = exp[::] # for debug

        # preparation
        exp = exp.replace("$base", "{:#x}".format(libc_base)) # e.g., `(s64)[$base+0x3c3e88] <= 0x0`
        exp = exp.replace("NULL", "0")
        exp = exp.replace("(u16)", "(unsigned short)")
        exp = exp.replace("(s16)", "(signed short)")
        exp = exp.replace("(u32)", "(unsigned int)")
        exp = exp.replace("(s32)", "(signed int)")
        exp = exp.replace("(u64)", "(unsigned long long)")
        exp = exp.replace("(s64)", "(signed long long)")

        # fix register name
        for regname in runtime.current_arch.general_registers:
            exp = re.sub(r"\b{:s}\b".format(regname[1:]), "((unsigned long)" + regname + ")", exp)
        # the 32-bit registers (e.g., `esi == 0x1` and `r15d == 0x1`)
        exp = re.sub(r"\b(e[a-d]x|e[sd]i|e[sb]p|r(?:[89]|1[0-5])d)\b", "((unsigned int)$\\1)", exp)

        # enclose both sides in parentheses
        if "==" in exp:
            exp = ["(" + e + ")" for e in exp.split("==")]
            exp = "==".join(exp)

        # fix memory accessing
        while True:
            m = re.search(r"(\[[^\[\]]+\])", exp) # find innermost [...]
            if not m:
                break
            prefix = exp[:m.regs[1][0]]
            target = m.group(1)[1:-1] # skip "[", "]"
            suffix = exp[m.regs[1][1]:]
            cast = re.search(r"\((?:unsigned|signed) (?:short|int|long long)\)$", prefix.rstrip())
            if cast:
                target_type = cast.group(0)[1:-1]
            else:
                target_type = "unsigned long"
            target = "(*({:s}*)({:s}))".format(target_type, target)
            exp = prefix + target + suffix

        # fix xmm register after memory accessing, since it is subscripted.
        # The integer of 16 bytes cannot be cast by old gdb (e.g., 11.2), so use the 8-byte element
        exp = re.sub(r"(xmm\d+) >> 64", "$\\1.v2_int64[1]", exp)
        exp = re.sub(r"(?<!\$)(xmm\d+)", "$\\1.v2_int64[0]", exp)

        # evaluate
        try:
            return AddressUtil.parse_address(exp)
        except (gdb.MemoryError, MemoryError):
            pass
        except Exception:
            err("Could not handle")
            err("before: " + orig_exp)
            err("after : " + exp)
        return None

    def get_filtered_result(self, one_gadget_command, libc):
        res = GefUtil.gef_execute_external([one_gadget_command, libc.path, "-l", "1"], as_list=True)
        res_groups = "\n".join(res).split("\n\n")
        gadgets = [line.split("\n") for line in res_groups]

        valid_lines = []
        for g in gadgets:
            valid = True

            for constraints in g[1:]:
                constraints = constraints.strip()

                # the caveats (e.g., `close([rsp+0x60]): prevent it from being 0 ...`) are not the constraints
                if constraints == "caveats:":
                    break
                if constraints == "constraints:":
                    continue

                # pattern 1: address rsp+0x60 is writable
                #            addresses r10+0x10, rbp-0x80 are writable
                #            address (rsp+0xf & 0xfffffffffffffff0) is writable
                m = re.match(r"address(?:es)? (.+) (?:is|are) writable$", constraints)
                if m:
                    for exp in m.group(1).split(", "):
                        ret = self.parse_exp(exp, libc.page_start)
                        if ret is None:
                            valid = False
                            break
                        addr = ProcessMap.lookup(ret)
                        if not addr.valid or addr.section is None or not addr.section.is_writable():
                            valid = False
                            break
                    if valid is False:
                        break
                    continue

                # pattern 2: A || B
                sub_valid = False
                for sub_constraints in constraints.split(" || "):
                    # pattern 2-1: {"sh", rax, rip+0x17302e, r12, ...} is a valid argv
                    if "is a valid" in sub_constraints:
                        # Accurate evaluation is impossible.
                        # This condition is rarely met, so it is always considered invalid.
                        sub_valid |= False
                        continue

                    if sub_constraints.startswith("readable: "):
                        ret = self.parse_exp(sub_constraints.split(": ", 1)[1], libc.page_start)
                        if ret is None:
                            continue
                        addr = ProcessMap.lookup(ret)
                        if not addr.valid or addr.section is None:
                            continue
                        if addr.section.is_readable() and read_memory(ret, 1, safe=True) is not None:
                            sub_valid = True
                            break
                        continue

                    # pattern 2-2: writable: rdi
                    if "writable:" in sub_constraints:
                        exp = sub_constraints.split(": ")[-1]
                        ret = self.parse_exp(exp, libc.page_start)
                        if ret is None:
                            continue
                        addr = ProcessMap.lookup(ret)
                        if addr.valid and addr.section and addr.section.is_writable():
                            sub_valid = True
                            break
                        continue

                    # pattern 2-3: rsp & 0xf == 0
                    #              (u64)xmm0 == NULL
                    #              rdx == NULL
                    #              (s32)[rdx+0x4] <= 0
                    exp = sub_constraints
                    if self.parse_exp(sub_constraints, libc.page_start):
                        sub_valid = True
                        break
                    continue

                if sub_valid is False:
                    valid = False
                    continue

            if valid:
                valid_lines.extend(g)
                valid_lines.append("")
        return "\n".join(valid_lines)

    @parse_args
    @only_if_gdb_running
    @only_if_gdb_target_local
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    def do_invoke(self, args):
        try:
            one_gadget_command = GefUtil.which("one_gadget")
        except FileNotFoundError:
            err("Missing `one_gadget`, install with: `gem install one_gadget`")
            return

        if args.apply_smart_filter and not is_x86_64():
            err("Unsupported (x64 only)")
            return
        if args.apply_smart_filter and args.output_format:
            err("Output format and smart filter cannot be combined")
            return
        # the maps of a core file have no permission (all `r--`) nor anonymous region
        if args.apply_smart_filter and is_core_file():
            err("Smart filter is unsupported for a core file")
            return

        libc = ProcessMap.process_lookup_path(("libc-2.", "libc.so.6"))
        if libc is None:
            err("Could not find the libc")
            return

        command = "{:s} {:s} -l 1".format(shlex.quote(one_gadget_command), shlex.quote(libc.path))
        if args.output_format:
            command += " -o {:s}".format(shlex.quote(args.output_format))
        gef_print(titlify(command))

        if args.apply_smart_filter:
            condition = Color.boldify("`... is a valid ...`")
            false = Color.boldify("false")
            info("The condition {:s} is always assumed to be {:s}".format(condition, false))

            try:
                res = self.get_filtered_result(one_gadget_command, libc)
            except subprocess.CalledProcessError as e:
                # e.g., no gadget is found
                gef_print(e.output.decode("utf-8").rstrip())
                return
            gef_print(res)
        else:
            GefUtil.os_system(command)
        return



@register_command
class SeccompCommand(GenericCommand):
    """Invoke `ceccomp` or `seccomp-tools`."""

    _cmdline_ = "seccomp"
    _category_ = "01-i. Debugging Support - Other"
    _aliases_ = ["ceccomp"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument("-c", "--force-ceccomp", action="store_true", help="force using ceccomp.")
    group.add_argument("-s", "--force-seccomp-tools", action="store_true", help="force using seccomp-tools.")
    parser.add_argument("argv", nargs=argparse.REMAINDER, help="arguments for a new target process (after --).")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Default: Search `ceccomp` -> `seccomp-tools`, and use the one found.",
        "With `-c` or `-s`: Forces GEF to use the specified one.",
        "The tool starts a new process with `show args`; use `-- ARGS` to replace them, or `--` for no arguments.",
        "The process also uses `show environment` and `show cwd`, as `run` does.",
        "`ceccomp probe` emulates the syscalls with the first filter only.",
    ])

    def get_ceccomp_command(self, cmdline):
        try:
            comm = GefUtil.which("ceccomp")
            return [f"{shlex.quote(comm)} trace --quiet {cmdline}", f"{shlex.quote(comm)} probe --quiet {cmdline}"]
        except FileNotFoundError:
            err("Missing `ceccomp`, install from https://github.com/dbgbgtf1/Ceccomp")
            return None

    def get_seccomp_tools_command(self, cmdline):
        try:
            comm = GefUtil.which("seccomp-tools")
            # dump runs the command line via sh, and kills the process at the first filter unless the limit is negative
            return [f"{shlex.quote(comm)} dump --limit=-1 -c {shlex.quote(cmdline)}"]
        except FileNotFoundError:
            err("Missing `seccomp-tools`, install with: `gem install seccomp-tools`")
            return None

    def get_either_command(self, cmdline):
        try:
            comm = GefUtil.which("ceccomp")
            return [f"{shlex.quote(comm)} trace --quiet {cmdline}", f"{shlex.quote(comm)} probe --quiet {cmdline}"]
        except FileNotFoundError:
            try:
                comm = GefUtil.which("seccomp-tools")
                return [f"{shlex.quote(comm)} dump --limit=-1 -c {shlex.quote(cmdline)}"]
            except FileNotFoundError:
                err("Missing both `ceccomp` and `seccomp-tools`")
                err("install with `gem install seccomp-tools` or build `ceccomp`")
                return None

    @parse_args
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    def do_invoke(self, args):
        path = Path.get_filepath()
        if path is None:
            err("Could not find the target binary")
            return

        elf = Elf.get_elf(path)
        if elf is None or not elf.is_valid():
            err("Failed to parse ELF")
            return

        # The tool runs the target on this host, while binfmt_misc runs one for another arch on qemu-user,
        # which does not install the filters.
        COMPAT_MACHINES = {
            Elf.EM_X86_64: [Elf.EM_386],
            Elf.EM_AARCH64: [Elf.EM_ARM],
            Elf.EM_PPC64: [Elf.EM_PPC],
            Elf.EM_SPARCV9: [Elf.EM_SPARC32PLUS, Elf.EM_SPARC],
        }
        host_machine = Elf.get_elf("/proc/self/exe").e_machine
        native_machines = [host_machine] + COMPAT_MACHINES.get(host_machine, [])
        if elf.e_machine not in native_machines:
            err("The target binary does not run natively on this host")
            return

        if args.argv:
            argv = args.argv
            if argv[0] == "--":
                argv = argv[1:]
            cmdline = " ".join(shlex.quote(arg) for arg in [path] + argv)
        else:
            # same as `run`, which passes the arguments to a shell
            cmdline = shlex.quote(path)
            if gdb.parameter("args"):
                cmdline += " " + gdb.parameter("args")
            if is_alive():
                warn("A new process will be inspected with the arguments of `show args`")

        # same as `run`, which starts the process with `show environment` in `show cwd`
        env = {}
        name = None
        for line in gdb.execute("show environment", to_string=True).split("\n")[:-1]:
            # a line without NAME= continues a multi-line value (e.g., an exported bash function)
            if name is not None and not re.match(r"[^=\s]+=", line):
                env[name] += "\n" + line
                continue
            name, _, value = line.partition("=")
            env[name] = value
        cwd = gdb.parameter("cwd")
        if cwd:
            cwd = os.path.expanduser(cwd)
        else:
            cwd = None

        if args.force_seccomp_tools:
            ret = self.get_seccomp_tools_command(cmdline)
        elif args.force_ceccomp:
            ret = self.get_ceccomp_command(cmdline)
        else:
            ret = self.get_either_command(cmdline)
        if ret is None:
            return
        commands = ret

        for comm in commands:
            gef_print(titlify(comm))
            # flush as GefUtil.os_system does, since the tool writes to our stdout directly
            sys.stdout.flush()
            subprocess.run(comm, shell=True, env=env, cwd=cwd)
        return



@register_command
class AddSymbolTemporaryCommand(GenericCommand):
    """Add symbol from command temporarily."""

    _cmdline_ = "add-symbol-temporary"
    _category_ = "01-i. Debugging Support - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("function_name", metavar="FUNCTION_NAME", help="new symbol name to add.")
    parser.add_argument("function_start", metavar="START_ADDR", type=AddressUtil.parse_address,
                        help="start address to add a symbol.")
    parser.add_argument("function_end", metavar="END_ADDR", type=AddressUtil.parse_address, nargs="?",
                        help="end address to add a symbol.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} your_func_name $rip $rip+0x20",
    ]).format(_cmdline_)

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        try:
            GefUtil.which(Config.get("gef.objcopy_command"))
        except FileNotFoundError as e:
            err("{}".format(e))
            return

        # objcopy splits `--add-symbol NAME=VALUE` at the first "="
        if "=" in args.function_name:
            self.quiet_err("The function name must not contain `=`")
            return

        # check address validity
        max_address = AddressUtil.get_vmem_end_mask()
        if not 0 <= args.function_start <= max_address:
            self.quiet_err("The function start address must be {:#x} or less".format(max_address))
            return
        if args.function_end is not None:
            if not 0 <= args.function_end <= max_address:
                self.quiet_err("The function end address must be {:#x} or less".format(max_address))
                return
            if args.function_start >= args.function_end:
                self.quiet_err("The function start address must be less than the function end address")
                return

        # make blank ELF
        text_base = args.function_start & get_pagesize_mask_high()
        sym_elf = GefUtil.create_blank_elf(text_base, args.function_end or args.function_start + 1)
        if sym_elf is None:
            err("Failed to create blank ELF")
            return

        self.quiet_info("1 entries will be added")

        # embedding symbols
        for processed_count in GefUtil.embed_symbols(sym_elf, text_base, [(args.function_start, "T", args.function_name)]):
            self.quiet_info("{:d} entries were processed".format(processed_count))

        # add symbol to gdb
        try:
            gdb.execute("add-symbol-file {:s} {:#x}".format(GefUtil.quote_gdb_argument(sym_elf), text_base), to_string=True)
        except gdb.error as e:
            err(e)
        os.unlink(sym_elf)
        return
