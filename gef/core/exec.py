"""Inline-assembly execution helpers (Layer 1).

`ExecAsm` runs embedded machine code in the debuggee (step/breakpoint based)
and `ExecSyscall` is a convenience wrapper for executing a single syscall.
The arch modules (`gef/arch/*`) use these for e.g. TLS / thread-area lookups.
"""
import contextlib

import gdb

from gef.core import runtime
from gef.core.address import AddressUtil, Endian
from gef.core.color import info
from gef.core.events import EventHooking
from gef.core.instruction import get_insn
from gef.core.memory import p32, read_memory, write_memory
from gef.core.process import (is_alive, is_arm32, is_arm32_cortex_m, is_cris,
                              is_hppa32, is_mips32, is_s390x, is_sh4,
                              is_sparc, is_x86_32, is_x86_64)
from gef.core.registers import get_register
from gef.core.utils import u2i

class ExecAsm:
    """Execute embedded asm. e.g., ExecAsm(asm_op_list).exec_code().
    WARNING: Disable `-enable-kvm` option for qemu-system; If set, this code will crash the guest OS."""

    class ExecutionExitedError(gdb.GdbError):
        pass

    # `info program` only describes the last stop in all-stop mode.
    stop_reasons = {}
    queued_signals = {}

    def __init__(self, target_codes, regs=None, step=None, use_bp=False, debug=False):
        self.regs = regs
        self.step = step or 1
        # Step execution often fails due to an interrupt on ARM64
        self.use_bp = use_bp
        # debug print enable
        self.debug = debug
        self.pc = None
        self.thread = None
        self.stops = []

        codes = []
        if target_codes:
            # to stop another thread
            codes += [runtime.current_arch.infloop_insn]
            if runtime.current_arch.has_delay_slot:
                codes += [runtime.current_arch.nop_insn]
            codes += target_codes
        self.insn_sizes = [len(code) for code in target_codes or []]

        # list to bytes
        if Endian.is_big_endian():
            self.code = b"".join(code[::-1] for code in codes)
        else:
            self.code = b"".join(codes)
        return

    def get_state(self):
        gdb.newest_frame().select()
        d = {}

        # pc
        # This value is used to point to the code location. It is not used to restore registers.
        d["pc"] = runtime.current_arch.pc
        if is_arm32() or is_arm32_cortex_m():
            if runtime.current_arch.is_thumb():
                d["pc"] -= 1

        # code
        d["code"] = read_memory(d["pc"], len(self.code))

        # reg
        d["reg"] = {}
        for reg in runtime.current_arch.all_registers:
            if runtime.current_arch.arch == "MIPS" and reg == "$fp":
                reg = "$s8"
            d["reg"][reg] = get_register(reg)
        if is_x86_64():
            reg = "$orig_rax"
        elif is_x86_32():
            reg = "$orig_eax"
        else:
            reg = None
        if reg is not None:
            value = get_register(reg)
            if value is not None:
                d["reg"][reg] = value
        return d

    def revert_state(self, d):
        # code
        try:
            write_memory(d["pc"], d["code"])
        finally:
            regs = d["reg"]
            if is_x86_64():
                ret_reg, orig_reg = "$rax", "$orig_rax"
            elif is_x86_32():
                ret_reg, orig_reg = "$eax", "$orig_eax"
            else:
                ret_reg, orig_reg = None, None
            if orig_reg in regs:
                bits = runtime.current_arch.ptrsize * 8
                if u2i(regs[orig_reg], bits) >= 0 and u2i(regs[ret_reg], bits) == -38:
                    regs = regs.copy()
                    regs[ret_reg] = -513 & ((1 << bits) - 1)
            if is_arm32() and "$cpsr" in regs:
                regs = {"$cpsr": regs["$cpsr"], **regs}
            for reg, v in regs.items():
                gdb.newest_frame().select()
                if get_register(reg) == v:
                    continue
                if is_hppa32() and reg == "$pc":
                    continue
                if is_sh4() and reg in ["$r0", "$r1", "$r2", "$r3", "$r4", "$r5", "$r6", "$r7"]:
                    reg = reg + "b0"
                try:
                    gdb.execute("set {:s} = {:#x}".format(reg, v), to_string=True)
                except gdb.error as e:
                    if not str(e).startswith("Cannot access memory at address"):
                        info("set {:s} = {:#x} is failed".format(reg, v))
        return

    def modify_regs(self):
        if not self.regs:
            return

        for reg, v in self.regs.items():
            if get_register(reg) == v:
                continue
            try:
                gdb.execute("set {:s} = {:#x}".format(reg, v), to_string=True)
            except gdb.error as e:
                if str(e).startswith("Cannot access memory at address"):
                    pass
                else:
                    info("set {:s} = {:#x} is failed".format(reg, v))
        return

    def exec_code(self, check_complete=False):
        from gef.commands.base import ContextManager
        from gef.commands.debugging.context import ContextRegistersCommand
        from gef.core.utils import GefUtil

        def run_injected_code():
            with contextlib.ExitStack() as output:
                if not self.debug:
                    gdb.flush()
                    output.enter_context(ContextManager.redirect_output(stderr=False))
                    output.callback(gdb.flush)
                output.enter_context(ContextManager.suspend_stop_handler())
                with EventHooking.temporary("stop", self.stops.append):
                    self.modify_regs()
                    self.modify_code(d["pc"])
                    if check_complete and self.regs and any(get_register(reg) != value for reg, value in self.regs.items()):
                        return None
                    if stop_signal:
                        self.queue_signal(stop_signal[0], "0")
                    if self.debug:
                        gdb.execute("context")
                    if self.use_bp:
                        self.execute_with_bp()
                    else:
                        try:
                            gdb.execute("stepi {:d}".format(self.step), to_string=True)
                        except gdb.MemoryError:
                            if check_complete:
                                return None
                    if not self.thread.is_valid():
                        return None
                    if self.debug:
                        gdb.execute("context")
                    if check_complete and not self.is_complete():
                        return None
                    return self.get_state()

        def restore_breakpoint_stop():
            if not self.stops or not original_stop or original_stop["reason"] != "BREAKPOINT":
                return
            if gdb.parameter("non-stop") or not original_stop["selected_thread"] or stop_signal:
                return
            restored_pc = runtime.current_arch.pc
            if (is_arm32() or is_arm32_cortex_m()) and runtime.current_arch.is_thumb():
                restored_pc -= 1
            if restored_pc != d["pc"]:
                return
            breakpoints = gdb.breakpoints() or []
            active_bps = [bp for bp in breakpoints if bp.enabled and d["pc"] in GefUtil.get_breakpoint_addresses(bp)]
            for active_bp in active_bps:
                active_bp.enabled = False
            bp = None
            try:
                bp = gdb.Breakpoint("*{:#x}".format(d["pc"]), gdb.BP_BREAKPOINT, internal=True)
                with contextlib.ExitStack() as output:
                    if not self.debug:
                        gdb.flush()
                        output.enter_context(ContextManager.redirect_output(stderr=False))
                        output.callback(gdb.flush)
                    output.enter_context(ContextManager.suspend_stop_handler())
                    gdb.execute("c", to_string=True)
            finally:
                if bp is not None:
                    bp.delete()
                for active_bp in active_bps:
                    if active_bp.is_valid():
                        active_bp.enabled = True
            restored_pc = runtime.current_arch.pc
            if (is_arm32() or is_arm32_cortex_m()) and runtime.current_arch.is_thumb():
                restored_pc -= 1
            if restored_pc != d["pc"]:
                raise gdb.error("Could not restore breakpoint stop")

        def restore_execution_state():
            if not self.thread.is_valid():
                target = "Thread" if is_alive() else "Inferior"
                raise ExecAsm.ExecutionExitedError(
                    "{:s} exited while executing injected instructions".format(target)) from None
            if check_complete and gdb.selected_thread() != self.thread:
                self.thread.switch()
            if stop_signal:
                self.queue_signal(*stop_signal)
                ExecAsm.queued_signals[stop_signal[0]] = stop_signal[1]
            elif self.stops and isinstance(self.stops[-1], gdb.SignalEvent):
                event = self.stops[-1]
                if getattr(event, "inferior_thread", None) in (None, self.thread):
                    self.queue_signal(self.thread, "0")
            self.revert_state(d)
            restore_breakpoint_stop()
            ExecAsm.stop_reasons[context] = stop_reason
            ContextRegistersCommand.old_registers = old_registers

        with ContextManager.selected_thread():
            if not gdb.selected_thread().is_stopped():
                raise gdb.error("Cannot execute instructions in a running thread")
            d = self.get_state()
            old_registers = ContextRegistersCommand.old_registers.copy()
            self.thread = gdb.selected_thread()
            self.stops.clear()
            context = self.thread if gdb.parameter("non-stop") else gdb.selected_inferior()
            stop_reason = ExecAsm.stop_reasons.get(context)
            if stop_reason is None:
                stop_reason = {"info": gdb.execute("info program", to_string=True), "siginfo": {}}
            original_stop = GefUtil.get_stop_reason()
            if self.thread not in stop_reason["siginfo"]:
                stop_reason["siginfo"][self.thread] = GefUtil.get_siginfo()
            stop_signal = self.get_stop_signal()
            with ContextManager.gdb_parameter("scheduler-locking", "on"):
                try:
                    ret = run_injected_code()
                except gdb.error:
                    if not check_complete:
                        raise
                    ret = None
                finally:
                    restore_execution_state()
        return ret

    @staticmethod
    def clear_queued_signal(event):
        thread = getattr(event, "inferior_thread", None) or gdb.selected_thread()
        if event is None or gdb.parameter("non-stop") or gdb.parameter("scheduler-locking") == "on":
            ExecAsm.queued_signals.pop(thread, None)
        else:
            for stopped in list(ExecAsm.queued_signals):
                if not stopped.is_valid() or stopped.inferior == gdb.selected_inferior():
                    ExecAsm.queued_signals.pop(stopped, None)
        return

    def execute_with_bp(self):
        bp = None
        try:
            bp_addr = self.get_end_pc()
            bp = gdb.Breakpoint("*{:#x}".format(bp_addr), gdb.BP_BREAKPOINT, internal=True)
            gdb.execute("c", to_string=True) # use c wrapper
        except gdb.error:
            pass
        finally:
            if bp:
                bp.delete()
        return

    def get_end_pc(self):
        pc = self.pc
        if len(self.insn_sizes) >= self.step:
            # the disassembler may decode the injected code in a stale mode (e.g., ARM vs Thumb)
            return pc + sum(self.insn_sizes[:self.step])
        for _ in range(self.step):
            pc += get_insn(pc).size
        return pc

    @staticmethod
    def get_stop_signal():
        from gef.core.utils import GefUtil
        stop = GefUtil.get_stop_reason(use_saved=False)
        if stop is None:
            return None
        thread = gdb.selected_thread()
        signal = ExecAsm.queued_signals.get(thread)
        if signal is None and stop["selected_thread"]:
            signal = stop["signal"]
        if signal is None:
            return None

        # signals not passed to the program are never delivered
        line = gdb.execute("info signals {:s}".format(signal), to_string=True).splitlines()[1]
        if line.split()[3] != "Yes":
            return None
        return thread, signal

    def is_complete(self):
        gdb.newest_frame().select()
        if not self.use_bp and self.step == 1 and runtime.current_arch.pc == self.pc and \
                self.stops and gdb.selected_thread() == self.thread:
            event = self.stops[-1]
            if not isinstance(event, (gdb.SignalEvent, gdb.BreakpointEvent)) and \
                    getattr(event, "details", {}).get("reason") in (None, "end-stepping-range"):
                gdb.execute("stepi 1", to_string=True)
                gdb.newest_frame().select()

        # Only linear instructions have a fixed completion PC; syscall stepping may stop past the instruction.
        expected_pc = self.get_end_pc()
        if not self.stops or gdb.selected_thread() != self.thread or runtime.current_arch.pc != expected_pc:
            return False
        event = self.stops[-1]
        stopped_thread = getattr(event, "inferior_thread", None)
        if stopped_thread is not None and stopped_thread != self.thread:
            return False
        signal = getattr(event, "stop_signal", None)
        reason = getattr(event, "details", {}).get("reason")
        reasons = (None, "end-stepping-range", "signal-received")
        if self.use_bp:
            reasons += ("breakpoint-hit",)
        if signal not in (None, "SIGTRAP") or reason not in reasons:
            return False
        if reason == "signal-received" and signal != "SIGTRAP":
            return False
        if isinstance(event, gdb.BreakpointEvent) and not self.use_bp:
            return False
        return True

    def modify_code(self, pc):
        write_memory(pc, self.code)
        if self.debug:
            gdb.execute("context")

        # skip infloop
        if self.code:
            dst = pc + len(runtime.current_arch.infloop_insn)
            if runtime.current_arch.has_delay_slot:
                dst += len(runtime.current_arch.nop_insn)
            if is_hppa32():
                gdb.execute("set $pcoqh = {:#x}".format(dst), to_string=True)
                dst2 = dst + len(runtime.current_arch.syscall_insn)
                gdb.execute("set $pcoqt = {:#x}".format(dst2), to_string=True)
            elif is_sparc():
                gdb.execute("set $pc = {:#x}".format(dst), to_string=True)
                dst2 = dst + len(runtime.current_arch.syscall_insn)
                gdb.execute("set $npc = {:#x}".format(dst2), to_string=True)
            else:
                gdb.execute("set $pc = {:#x}".format(dst), to_string=True)
        if is_x86_64():
            reg = "$orig_rax"
        elif is_x86_32():
            reg = "$orig_eax"
        else:
            reg = None
        if reg is not None and get_register(reg) is not None:
            gdb.execute("set {:s} = -1".format(reg), to_string=True)
        self.pc = runtime.current_arch.pc
        return

    @staticmethod
    def queue_signal(thread, signal):
        current = gdb.selected_thread()
        thread.switch()
        try:
            gdb.execute("queue-signal {:s}".format(signal), to_string=True)
        finally:
            current.switch()
        return


class ExecSyscall(ExecAsm):
    """Execute embedded asm for syscall. e.g., ExecSyscall(nr, args).exec_code().
    WARNING: Disable `-enable-kvm` option for qemu-system; If set, this code will crash the guest OS."""

    @staticmethod
    def get_errno(result):
        regs = result["reg"]
        value = regs[runtime.current_arch.return_register]
        if runtime.current_arch.arch in ("MIPS", "ALPHA"):
            if regs.get("$a3"):
                return value
            return None
        if runtime.current_arch.arch == "NIOS2":
            if regs.get("$r7"):
                return value
            return None
        if runtime.current_arch.arch == "PPC":
            if regs.get("$cr", 0) & (1 << 28):
                return value
            return None
        if runtime.current_arch.arch == "SPARC":
            if runtime.current_arch.mode == "64":
                if regs.get("$ccr", 0) & (1 << 4):
                    return value
            elif regs.get("$psr", 0) & (1 << 20):
                return value
            return None
        if AddressUtil.is_msb_on(value):
            errno = -u2i(value, runtime.current_arch.ptrsize * 8)
            if 0 < errno <= 4095:
                return errno
        return None

    def __init__(self, nr, args, debug=False, use_bp=False):
        self.syscall_nr = nr
        self.syscall_args = args

        if is_hppa32():
            step = 3 # syscall, delay slot, trampoline
        else:
            step = 1

        syscall_insn = runtime.current_arch.syscall_insn
        if is_s390x() and nr <= 127:
            syscall_insn = bytes([nr]) + syscall_insn[1:]

        codes = [syscall_insn]
        # Stepping through a syscall instruction may continue execution to the next instruction.
        # Depending on gdb version, this occurs even on architectures without delay slots, requiring a nop.
        codes += [runtime.current_arch.nop_insn]
        super().__init__(codes, step=step, use_bp=use_bp, debug=debug)
        return

    def get_state(self):
        d = super().get_state()

        # mem
        if is_mips32():
            d["mem"] = {}
            for offset in [0x10, 0x14, 0x18, 0x1c]:
                d["mem"][offset] = read_memory(runtime.current_arch.sp + offset, 4)
        if is_cris():
            d["mem"] = {}
            for offset in [0x1c]:
                d["mem"][offset] = read_memory(runtime.current_arch.sp + offset, 4)
        return d

    def revert_state(self, d):
        super().revert_state(d)

        # mem
        if is_mips32():
            for offset in [0x10, 0x14, 0x18, 0x1c]:
                if read_memory(runtime.current_arch.sp + offset, 4) == d["mem"][offset]:
                    continue
                write_memory(runtime.current_arch.sp + offset, d["mem"][offset])
        if is_cris():
            for offset in [0x1c]:
                if read_memory(runtime.current_arch.sp + offset, 4) == d["mem"][offset]:
                    continue
                write_memory(runtime.current_arch.sp + offset, d["mem"][offset])
        return

    def modify_regs(self):
        # modify syscall args
        for reg, val in zip(runtime.current_arch.syscall_parameters, self.syscall_args):
            if is_mips32() and "+" in reg:
                reg, off = reg.split("+")
                write_memory(get_register(reg) + int(off, 16), p32(val & 0xffff_ffff))
            else:
                if is_sh4() and reg in ["$r0", "$r1", "$r2", "$r3", "$r4", "$r5", "$r6", "$r7"]:
                    reg = reg + "b0" # since r0-r7 cannot be changed directly, use bank 0
                try:
                    gdb.execute("set {:s} = {:#x}".format(reg, val), to_string=True)
                except (gdb.error, gdb.MemoryError):
                    if get_register(reg) != val:
                        raise

        # modify syscall register
        if is_s390x():
            if self.syscall_nr > 127: # embedded in instruction
                reg = runtime.current_arch.syscall_register[1]
                gdb.execute("set {:s} = {:#x}".format(reg, self.syscall_nr), to_string=True)
        else:
            reg = runtime.current_arch.syscall_register
            if is_sh4() and reg in ["$r0", "$r1", "$r2", "$r3", "$r4", "$r5", "$r6", "$r7"]:
                reg = reg + "b0" # since r0-r7 cannot be changed directly, use bank 0
            gdb.execute("set {:s} = {:#x}".format(reg, self.syscall_nr), to_string=True)
        return

    def is_complete(self):
        if not self.stops or not isinstance(self.stops[-1], gdb.SignalEvent):
            return True
        if self.stops[-1].stop_signal == "SIGTRAP":
            return True
        gdb.newest_frame().select()
        return runtime.current_arch.pc != self.pc


