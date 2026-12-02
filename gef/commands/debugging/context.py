"""GEF debugging commands (category 01-a) extracted from the monolithic gef.py.

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""
import argparse
import functools
import os
import re
import struct
import sys

import gdb

from gef.arch.x86 import X86
from gef.commands.base import (
    ContextManager,
    GenericCommand,
    exclude_specific_gdb_mode,
    only_if_gdb_running,
    parse_args,
    register_command,
    require_arch_set,
    switch_to_intel_syntax,
)
from gef.core import runtime
from gef.core.address import AddressUtil, Endian
from gef.core.auxv import Auxv
from gef.core.cache import Cache
from gef.core.color import Color, err, gef_print, info, ok, titlify, warn
from gef.core.config import Config
from gef.core.events import EventHooking
from gef.core.instruction import Disasm, Instruction, get_insn, get_insn_next, get_insn_prev
from gef.core.kernel import Kernel
from gef.core.memory import (
    GDB_VERSION,
    hexdump,
    is_double_link_list,
    is_valid_addr,
    read_int_from_memory,
    read_int16_from_memory,
    read_memory,
    u32,
    u64,
)
from gef.core.process import (
    Pid,
    ProcessMap,
    get_arch,
    is_32bit,
    is_alive,
    is_arc32,
    is_arc64,
    is_arm32,
    is_arm32_cortex_m,
    is_arm64,
    is_arm,
    is_hppa32,
    is_kdb,
    is_kgdb,
    is_loongarch64,
    is_microblaze,
    is_mips,
    is_mips32,
    is_mipsn32,
    is_nios2,
    is_ppc32,
    is_ppc64,
    is_qemu_system,
    is_remote_debug,
    is_riscv,
    is_s390x,
    is_sh4,
    is_m68k,
    is_alpha,
    is_sparc,
    is_sparc64,
    is_ppc,
    is_vmware,
    is_wine,
    is_x86,
    is_x86_16,
    is_x86_32,
    is_x86_64,
    is_xtensa,
    set_arch,
)
from gef.core.qemu import QemuMonitor, read_physmem
from gef.core.registers import get_register, to_unsigned_long
from gef.core.symbols import Symbol
from gef.core.syscall import Syscall
from gef.core.utils import GefUtil, slicer, u2i

@register_command
class RegistersCommand(GenericCommand):
    """Display many or all register values from current architecture."""

    _cmdline_ = "registers"
    _category_ = "01-a. Debugging Support - Context"
    _aliases_ = ["regs"]

    parser = argparse.ArgumentParser(prog=_cmdline_)

    def normalize_register(x):
        if x.startswith("$"):
            return x
        return "$" + x

    parser.add_argument("registers", metavar="REGISTERS", nargs="*",
                        type=normalize_register,
                        help="an array of registers. (default: current_arch.all_registers, "
                             "with $fs_base/$gs_base of x86 and $cs:$ip etc. of x86_16)")
    parser.add_argument("-s", "--simple", action="store_true", help="skip dereference.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}",
        "{0:s} $eax $eip $esp",
    ]).format(_cmdline_)

    def get_all_registers(self):
        if is_x86_16():
            # $cs:$ip etc. are shown by dump_seg_reg_x86_16
            all_registers = runtime.current_arch.all_registers + runtime.current_arch.virtual_registers
            all_registers += list(runtime.current_arch.seg_extended_registers)
        elif is_x86():
            all_registers = runtime.current_arch.all_registers + runtime.current_arch.virtual_registers
        else:
            all_registers = runtime.current_arch.all_registers
        return all_registers

    @Cache.cache_this_session
    def get_unavailable_regs(self):
        """Return registers that may be unavailable when their values are displayed."""
        unavailable_regs = []
        for regname in self.get_all_registers():
            try:
                reg = gdb.parse_and_eval(regname)
            except gdb.error:
                # older qemu cannot resolve `fs_base` etc.
                continue
            if reg.type.code == gdb.TYPE_CODE_VOID:
                continue
            if str(reg) == "<unavailable>":
                unavailable_regs.append(regname)
        return tuple(unavailable_regs)

    def get_regname_color(self, regname, regvalue):
        """Return the appropriate color for a register name based on whether its value has changed."""
        unchanged_color = Config.get_gef_setting("theme.registers_register_name")
        changed_color = Config.get_gef_setting("theme.registers_value_changed")

        old_value = ContextRegistersCommand.old_registers.get(regname, 0)

        if regvalue == old_value:
            color = unchanged_color
        else:
            color = changed_color
        return color

    def dump_seg_reg_x86_16(self, target_regs):
        """Format and return x86 16-bit segment register values with color and dereferencing."""
        lines = []
        for regname, (seg, reg) in runtime.current_arch.seg_extended_registers.items():
            if regname not in target_regs:
                continue
            segval = get_register(seg) & 0xffff
            regval = get_register(reg) & 0xffff
            value = runtime.current_arch.real2phys(seg, reg)

            # coloring
            color = self.get_regname_color(regname, value)

            # reg name
            line = "{}:".format(Color.colorify(regname, color))

            # dereference values
            value_s = AddressUtil.format_address(value, memalign_size=2.5)
            line += " {:04x}:{:04x}: {:s}".format(segval, regval, value_s)
            derefs = AddressUtil.recursive_dereference_to_string(value, skip_idx=1)
            if derefs:
                line += "  ->  {:s}".format(derefs)

            lines.append(line)
        return lines

    def dump_regs(self, target_regs, unavailable_regs):
        """Format and return register values for display, with color, alignment, and optional dereferencing."""
        aliased_registers = runtime.current_arch.get_aliased_registers()
        widest = runtime.current_arch.get_aliased_registers_name_max()
        special_line = ""
        flag_line = ""

        # the registers of n32 and x86_16 are wider than the pointer
        if is_x86_16():
            reg_width = 4
        elif is_mipsn32():
            reg_width = 8
        else:
            reg_width = runtime.current_arch.ptrsize

        lines = []
        for regname in target_regs:
            if is_x86_16() and regname in runtime.current_arch.seg_extended_registers:
                # shown by dump_seg_reg_x86_16
                continue

            try:
                reg = gdb.parse_and_eval(regname)
            except gdb.error:
                # invalid register
                continue

            if reg.type.code == gdb.TYPE_CODE_VOID:
                continue

            # str(reg) is slow, so skip if unneeded
            if regname in unavailable_regs:
                # for qiling framework, fs_base/gs_base (x86), cpsr/fpsr/fpcr (AArch64) are unavailable
                if str(reg) == "<unavailable>":
                    padreg = aliased_registers.get(regname, regname).ljust(widest, " ")
                    line = "{:s}: {:s}".format(
                        Color.colorify(padreg, Config.get_gef_setting("theme.registers_register_name")),
                        Color.colorify("<unavailable>", "yellow underline"),
                    )
                    if self.args.simple:
                        line += " "
                    lines.append(line)
                    continue

            # value
            # use the size of the type, since GDB 14+ raises gdb.error for Value.bytes of <not saved> and <unavailable>,
            # and GDB < 14 has no Value.bytes
            reg_len = reg.type.sizeof
            is_float = reg.type.strip_typedefs().code == gdb.TYPE_CODE_FLT
            if is_float:
                # int() of gdb truncates the float value (e.g., -2.5 to -2)
                value = None
            elif reg_len in (1, 2, 4, 8):
                try:
                    value = int(reg)
                except (gdb.error, TypeError, ValueError):
                    value = None
            else:
                value = None

            if value is None:
                padreg = aliased_registers.get(regname, regname).ljust(widest, " ")
                try:
                    if is_float:
                        raw_value = str(reg)
                    else:
                        raw_value = "bytes: {:s}".format(bytes(reg.bytes).hex())
                except (AttributeError, gdb.error):
                    try:
                        raw_value = str(reg)
                    except gdb.error:
                        # In the qiling framework, it may fail just by reading (e.g., bndstatus)
                        continue
                if raw_value in ("<not saved>", "<unavailable>"):
                    # e.g., the registers of the caller frame not saved by the callee
                    raw_value = Color.colorify(raw_value, "yellow underline")
                if self.args.simple:
                    raw_value += " "
                lines.append("{:s}: {:s}".format(
                    Color.colorify(padreg, Config.get_gef_setting("theme.registers_register_name")), raw_value,
                ))
                continue

            if reg_len == 1:
                value &= 0xff
            else:
                value = AddressUtil.normalize_address(value, memalign_size=reg_len)

            # coloring
            color = self.get_regname_color(regname, value)

            # special (e.g., segment) registers go on their own line
            if runtime.current_arch.special_registers and regname in runtime.current_arch.special_registers:
                special_line += "{:s}: {:#06x} ".format(
                    Color.colorify(regname, color), get_register(regname),
                )
                continue

            # reg name
            padreg = aliased_registers.get(regname, regname).ljust(widest, " ")

            # flag register
            if runtime.current_arch.flag_register and regname == runtime.current_arch.flag_register:
                flag_line += "{:s}: {:s}".format(
                    Color.colorify(padreg, color), runtime.current_arch.flag_register_to_human(),
                )
                continue

            # make one line
            line = "{:s}: ".format(Color.colorify(padreg, color))
            if self.args.simple:
                # not dereference
                if is_x86_16() or is_mipsn32():
                    # Address.long_fmt truncates the value to the pointer size
                    line += "{:s} ".format(AddressUtil.format_address(value, memalign_size=reg_width, long_fmt=True))
                else:
                    line += "{:s} ".format(ProcessMap.lookup(value).long_fmt())
            else:
                # dereference values
                if is_x86_16():
                    line += AddressUtil.format_address(value, memalign_size=4)
                    derefs = AddressUtil.recursive_dereference_to_string(value, skip_idx=1)
                    if derefs:
                        line += "  ->  {:s}".format(derefs)
                elif is_mipsn32():
                    line += AddressUtil.format_address(value, memalign_size=8, long_fmt=True)
                    derefs = AddressUtil.recursive_dereference_to_string(value, skip_idx=1)
                    if derefs:
                        line += "  ->  {:s}".format(derefs)
                else:
                    line += AddressUtil.recursive_dereference_to_string(value)

            lines.append(line)

        if self.args.simple:
            one_width = widest + 5 + reg_width * 2
            nb = max(1, GefUtil.get_terminal_size()[1] // one_width)
            lines = ["".join(r) for r in slicer(lines, nb)]

        if flag_line:
            lines.append(flag_line)

        if special_line:
            lines.append(special_line.rstrip())

        if not self.args.simple:
            if is_x86_16():
                lines += self.dump_seg_reg_x86_16(target_regs)
        return lines

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):
        unavailable_regs = self.get_unavailable_regs()

        if args.registers:
            target_regs = args.registers
        else:
            target_regs = self.get_all_registers()

        out = self.dump_regs(target_regs, unavailable_regs)
        if out:
            gef_print("\n".join(out))
        return



@register_command
class ContextCommand(GenericCommand):
    """Display various information every time GDB hits a breakpoint."""

    _cmdline_ = "context"
    _category_ = "01-a. Debugging Support - Context"
    _aliases_ = ["ctx"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    commands = [
        [],
        "legend",
        "regs",
        "stack",
        "code",
        "mem_access",
        "args",
        "source",
        "mem_watch",
        "trace",
        "threads",
        "extra",
        "on",
        "off",
    ]
    parser.add_argument("commands", nargs="*", choices=commands, default=[],
                        metavar="{legend,regs,stack,code,mem_access,args,source,mem_watch,trace,threads,extra}|{on,off}",
                        help="invoke each pane individually, or temporarily control the output.")
    parser.add_argument("-i", "--ignore-redirect", action="store_true", help="ignore redirect settings.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        'Use "on" or "off" alone; they cannot be combined with pane names.',
        "`context XXX YYY` invokes the `context-XXX` command and then the `context-YYY` command, in that order.",
        "There are various configuration options that modify the behavior of context. You can list them with gef config context.",
    ])

    context_hidden = False

    @staticmethod
    def hide_context():
        ContextCommand.context_hidden = True
        return

    @staticmethod
    def unhide_context():
        ContextCommand.context_hidden = False
        return

    @staticmethod
    def is_hide():
        if ContextCommand.context_hidden:
            return True
        enabled = Config.get_gef_setting("context.enable")
        if not enabled:
            return True
        return False

    def __init__(self):
        super().__init__(complete="use_user_complete")
        self.add_setting("enable", True, "Enable/disable printing the context when breaking")
        self.add_setting("nb_max_string_length", 0x40, "Number of bytes of strings to show")
        self.add_setting("clear_screen", True, "Clear the screen before printing the context")
        default_legend = "legend regs stack code mem_access args source mem_watch threads trace extra"
        self.add_setting("layout", default_legend, "Order of sections (add '-' to skip: trace -> -trace)")
        self.add_setting("smart_cpp_function_name", False, "Print cpp function name without args if demangled")
        self.add_setting("enable_auto_switch_for_i8086", True, "Enable auto architecture switching for i8086 <-> x86-32")
        self.add_setting("disable_vmmap", False, "Disable memory map generation to speed up (e.g., for firmware debugging)")
        self.add_setting("disable_auxv", False, "Disable scanning auxv from memory to speed up (e.g., for firmware debugging)")
        self.add_setting("redirect", "", "Default target tty name to redirect `context` to")
        return

    def complete(self, text, word):
        words = text.split()
        if words:
            prefix = words[-1]
        else:
            prefix = ""
        if prefix in self.commands:
            prefix = ""
        return GefUtil.complete_candidates(self.commands, prefix, word)

    @staticmethod
    @Cache.cache_this_session
    def get_redirect(section, ignore_redirect):
        if ignore_redirect:
            return None
        redirect = Config.get_gef_setting("context_{:s}.redirect".format(section))
        if redirect:
            return redirect
        redirect = Config.get_gef_setting("context.redirect")
        if redirect:
            return redirect
        return None

    @staticmethod
    def context_title(m, redirect=None):
        line_color = Config.get_gef_setting("theme.context_title_line")
        msg_color = Config.get_gef_setting("theme.context_title_message")
        HORIZONTAL_LINE = "-"

        _, tty_columns = GefUtil.get_terminal_size(redirect=redirect)

        if not m:
            title = Color.colorify(HORIZONTAL_LINE * tty_columns, line_color)
        else:
            trail_len = len(m) + 6
            width = max(tty_columns - trail_len, 0)
            title = ""
            title += Color.colorify(HORIZONTAL_LINE * width + " ", line_color)
            title += Color.colorify(m, msg_color)
            title += Color.colorify(" " + HORIZONTAL_LINE * 4, line_color)

        gef_print(title, redirect=redirect)
        return

    @staticmethod
    def execute_command(cmd, redirect=None):
        if redirect:
            res = gdb.execute(cmd, to_string=True)
            gef_print(res.rstrip(), redirect=redirect)
        else:
            gdb.execute(cmd)
        return

    @staticmethod
    def report_error(error, redirect):
        message = str(error)
        if isinstance(error, OSError):
            redirect = None
        err(message, redirect=redirect)
        return

    @staticmethod
    def i386_auto_switch():
        if not Config.get_gef_setting("context.enable_auto_switch_for_i8086"):
            return
        if not is_qemu_system():
            return
        # gdb keeps the name i8086 even after switching runtime.current_arch to x86
        if get_arch() != "i8086":
            return

        cs = QemuMonitor.get_x86_segments().get("CS")
        if cs:
            if cs[2] & (1 << 22):
                set_arch("x86")
            else:
                set_arch("i8086")
        return

    @Cache.cache_this_session
    def get_order_in_each_pane(self, current_layout, ignore_redirect):
        order_info = []
        seen = set()
        for section in current_layout:
            if section[0] == "-":
                order_info.append(None)
                continue

            redirect = ContextCommand.get_redirect(section, ignore_redirect)
            order_info.append([redirect not in seen, False, redirect])
            seen.add(redirect)

        seen.clear()
        for entry in reversed(order_info):
            if entry is None:
                continue
            redirect = entry[2]
            entry[1] = redirect not in seen
            seen.add(redirect)
        return order_info

    def clear_screen(self, redirect):
        if not Config.get_gef_setting("context.clear_screen"):
            return

        if redirect:
            gef_print("\x1b[H\x1b[2J", end="", redirect=redirect)
            return

        if len(self.args.commands) == 0:
            # this is faster than executing "shell clear -x"
            print("\x1b[H\x1b[2J", end="")
        return

    @parse_args
    def do_invoke(self, args):
        # check on/off
        if "off" in args.commands:
            if len(args.commands) > 1:
                self.usage()
                return
            ContextCommand.hide_context()
            return
        if "on" in args.commands:
            if len(args.commands) > 1:
                self.usage()
                return
            ContextCommand.unhide_context()
            return

        # check config
        if ContextCommand.is_hide():
            return

        # check running or not
        if not is_alive():
            warn("No debugging session active")
            return

        try:
            selected_thread = gdb.selected_thread()
        except SystemError:
            # the selected thread has terminated (e.g., `call (void)pthread_exit(0)`)
            selected_thread = None
        if selected_thread is not None and selected_thread.is_running():
            # If the thread is running, do nothing (just to be safe)
            return

        # check layout
        if len(args.commands) > 0:
            current_layout = args.commands
        else:
            current_layout = Config.get_gef_setting("context.layout").strip().split()
        if not current_layout:
            return

        # get info for clear_screen and last line
        order_info = self.get_order_in_each_pane(tuple(current_layout), args.ignore_redirect)

        # options passed to each pane command
        if args.ignore_redirect:
            opts = "-i"
        else:
            opts = ""

        # i386 auto switch (also done at each stop and thread switch, but older GDB (e.g., 17.1) has no selected_context)
        ContextCommand.i386_auto_switch()

        # do each layout
        for section, pane_info in zip(current_layout, order_info):
            # If a process is terminated while the context command is executing,
            # the output will be distorted, so it is a good idea to check by every loop.
            if not is_alive():
                break

            # target layout is disabled
            if section[0] == "-":
                continue

            is_head, is_tail, redirect = pane_info

            try:
                # clear screen
                if is_head:
                    self.clear_screen(redirect)

                # call each context sub command
                gdb.execute("context-{:s} {:s}".format(section, opts))
                # last line
                if is_tail:
                    ContextCommand.context_title("", redirect)
            except OSError as e:
                ContextCommand.report_error(e, redirect)
            except gdb.error:
                exc_type, exc_value, exc_traceback = sys.exc_info()
                ContextCommand.report_error(exc_value, redirect)

            # for time measurement
            #from cProfile import Profile
            #import pstats
            #pr = Profile()
            #pr.runcall(lambda: gdb.execute("context-{:s} {:s}".format(section, opts)))
            #stats = pstats.Stats(pr)
            #stats.sort_stats("tottime")
            #stats.print_stats(10)

        return

@register_command
class ContextLegendCommand(GenericCommand):
    """Context internal command to display the legend."""

    _cmdline_ = "context-legend"
    _category_ = "01-a. Debugging Support - Context"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-i", "--ignore-redirect", action="store_true", help="ignore redirect settings.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__()
        self.add_setting("redirect", "", "The target tty name to redirect `context legend` to")
        return

    @staticmethod
    @Cache.cache_until_next
    def get_context_legend():
        if is_qemu_system() or is_kgdb() or is_vmware():
            return None

        if Color.disable_color():
            return None

        legend = "[ Legend: {:s} ]".format(
            " | ".join([
                Color.colorify("Modified register", Config.get_gef_setting("theme.registers_value_changed")),
                Color.colorify("Code", Config.get_gef_setting("theme.address_code")),
                Color.colorify("Heap", Config.get_gef_setting("theme.address_heap")),
                Color.colorify("Stack", Config.get_gef_setting("theme.address_stack")),
                Color.colorify("Writable", Config.get_gef_setting("theme.address_writable")),
                Color.colorify("ReadOnly", Config.get_gef_setting("theme.address_readonly")),
                Color.colorify("None", Config.get_gef_setting("theme.address_valid_but_none")),
                Color.colorify("RWX", Config.get_gef_setting("theme.address_rwx")),
                Color.colorify("String", Config.get_gef_setting("theme.dereference_string")),
            ]),
        )
        return legend

    def context_legend(self, redirect):
        legend = ContextLegendCommand.get_context_legend()
        if legend:
            gef_print(legend, redirect=redirect)
        return

    @parse_args
    def do_invoke(self, args):
        redirect = ContextCommand.get_redirect("legend", args.ignore_redirect)
        try:
            self.context_legend(redirect)
        except Exception as e:
            ContextCommand.report_error(e, redirect)
        return

@register_command
class ContextRegistersCommand(GenericCommand):
    """Context internal command to display registers."""

    _cmdline_ = "context-regs"
    _category_ = "01-a. Debugging Support - Context"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-i", "--ignore-redirect", action="store_true", help="ignore redirect settings.")
    _syntax_ = parser.format_help()

    old_registers = {}
    previous_extra_regs = {}
    redisplayed_extra_regs = {}
    in_inferior_call = False
    no_syscall_result_thread = None
    resumed_pc = None

    def __init__(self):
        super().__init__()
        self.add_setting("redirect", "", "The target tty name to redirect `context regs` to")
        self.add_setting("show_registers_raw", False, "Show the registers pane with raw values (no dereference)")
        self.add_setting("ignore_registers", "", "Space-separated list of registers not to display (e.g., '$cs $ds $gs')")
        self.add_setting("show_errno", True, "Show errno after a syscall instruction")
        self.add_setting("show_mmx_xmm_ymm_fpu", True, "Show MMX/XMM/YMM/FPU registers when stopped at a related instruction")
        return

    @staticmethod
    def update_registers(_event):
        if runtime.current_arch is None:
            return

        # an inferior call (e.g., `print errno`) resumes the target, but the next stop is compared with this one
        if ContextRegistersCommand.in_inferior_call:
            return

        with ContextManager.selected_thread():
            # `up` may select an outer frame before resuming, but the next stop is compared with frame 0
            try:
                gdb.newest_frame().select()
            except gdb.error:
                pass

            for reg in runtime.current_arch.all_registers:
                try:
                    # registers compares the full width (e.g., 64-bit of n32), so do not truncate it to the pointer size
                    ContextRegistersCommand.old_registers[reg] = get_register(reg, full_width=True)
                except Exception:
                    ContextRegistersCommand.old_registers[reg] = 0

            if is_x86():
                for reg in runtime.current_arch.virtual_registers:
                    try:
                        ContextRegistersCommand.old_registers[reg] = gdb.parse_and_eval(reg)
                    except gdb.error:
                        ContextRegistersCommand.old_registers[reg] = 0

            if is_x86_16():
                for regname, (seg, reg) in runtime.current_arch.seg_extended_registers.items():
                    value = runtime.current_arch.real2phys(seg, reg)
                    ContextRegistersCommand.old_registers[regname] = value

            # to find the syscall instruction that a step of qemu-user went over
            ContextRegistersCommand.resumed_pc = runtime.current_arch.pc
        return

    @staticmethod
    def update_inferior_call(event):
        ContextRegistersCommand.in_inferior_call = isinstance(event, gdb.InferiorCallPreEvent)
        return

    RE_SUB_OPERAND1 = re.compile(r"<.*?>")
    RE_SUB_OPERAND2 = re.compile(r"\[.*?\]")
    RE_FINDALL_SSE = re.compile(r"(xmm\d+)")
    RE_FINDALL_AVX = re.compile(r"(ymm\d+)")
    RE_FINDALL_MMX = re.compile(r"\b(mm\d+)\b")
    RE_FINDALL_FPU = re.compile(r"(st\(\d\))")

    def context_regs_extra(self, redirect):
        if not Config.get_gef_setting("context_regs.show_mmx_xmm_ymm_fpu"):
            return

        if not is_x86():
            return

        try:
            insn = get_insn()
            insn_prev = get_insn_prev()
        except gdb.MemoryError:
            self.previous_extra_regs = {}
            return

        if insn is None:
            return

        operands = ", ".join(insn.operands)
        operands = self.RE_SUB_OPERAND1.sub("", operands)
        operands = self.RE_SUB_OPERAND2.sub("", operands)

        # shown again at the same stop (e.g., `context`), so use the registers of the previous instruction again
        if self.previous_extra_regs.get("pc") == runtime.current_arch.pc:
            self.previous_extra_regs = self.redisplayed_extra_regs
        self.redisplayed_extra_regs = self.previous_extra_regs

        if self.previous_extra_regs:
            # the previous instruction is unknown at the start of a region, but the current one is shown
            if insn_prev is None:
                self.previous_extra_regs = {}
            elif self.previous_extra_regs["pc"] != insn_prev.address:
                self.previous_extra_regs = {}

        printed_extra_regs = {"pc": runtime.current_arch.pc}

        # sse register
        to_save_regs = self.RE_FINDALL_SSE.findall(operands)
        to_print_regs = to_save_regs + self.previous_extra_regs.get("xmm", [])
        if to_print_regs:
            to_print_regs = sorted(set(to_print_regs))
            lines = gdb.execute("xmm", to_string=True).splitlines()
            for reg in to_print_regs:
                for line in lines:
                    if ("$" + reg) in line.split(":")[0]:
                        gef_print(line, redirect=redirect)
                        if reg in to_save_regs:
                            printed_extra_regs.setdefault("xmm", []).append(reg)
                        break

        # avx register
        to_save_regs = self.RE_FINDALL_AVX.findall(operands)
        to_print_regs = to_save_regs + self.previous_extra_regs.get("ymm", [])
        if to_print_regs:
            to_print_regs = sorted(set(to_print_regs))
            lines = gdb.execute("ymm", to_string=True).splitlines()
            for reg in to_print_regs:
                for line in lines:
                    if ("$" + reg) in line.split(":")[0]:
                        gef_print(line, redirect=redirect)
                        if reg in to_save_regs:
                            printed_extra_regs.setdefault("ymm", []).append(reg)
                        break

        # mmx register
        to_save_regs = self.RE_FINDALL_MMX.findall(operands)
        to_print_regs = to_save_regs + self.previous_extra_regs.get("mmx", [])
        if to_print_regs:
            to_print_regs = sorted(set(to_print_regs))
            lines = gdb.execute("mmx", to_string=True).splitlines()
            for reg in to_print_regs:
                for line in lines:
                    if ("$" + reg) in line.split(":")[0]:
                        gef_print(line, redirect=redirect)
                        if reg in to_save_regs:
                            printed_extra_regs.setdefault("mmx", []).append(reg)
                        break

        # fpu register
        if insn.mnemonic[0] == "f":
            to_save_regs = self.RE_FINDALL_FPU.findall(operands)
        else:
            # the registers of the previous fpu instruction are shown even if the current one is not
            to_save_regs = []
        to_print_regs = to_save_regs + self.previous_extra_regs.get("fpu", [])
        if to_print_regs:
            to_print_regs = sorted(set(to_print_regs))
            lines = gdb.execute("fpu", to_string=True).splitlines()
            for reg in to_print_regs:
                for line in lines:
                    if ("$" + re.sub(r"[()]", "", reg)) in line.split(":")[0]:
                        gef_print(line, redirect=redirect)
                        if reg in to_save_regs:
                            printed_extra_regs.setdefault("fpu", []).append(reg)
                        break

        self.previous_extra_regs = printed_extra_regs
        return

    def context_regs_syscall_errno(self, redirect):
        from gef.commands.process.info import ErrnoCommand

        if not Config.get_gef_setting("context_regs.show_errno"):
            return

        if is_qemu_system() or is_kgdb() or is_kdb() or is_vmware() or is_wine():
            return

        if runtime.current_arch is None:
            return
        if runtime.current_arch.return_register is None:
            return
        if runtime.current_arch.ptrsize not in [4, 8]:
            return

        regvalue = get_register(runtime.current_arch.return_register)
        if regvalue is None:
            return

        try:
            insn_prev = get_insn_prev()
        except gdb.MemoryError:
            return
        if insn_prev is None:
            return
        if not runtime.current_arch.is_syscall(insn_prev):
            if is_hppa32():
                # the syscall returns after the delay slot
                insn_prev = get_insn_prev(insn_prev.address)
            elif ContextRegistersCommand.resumed_pc is not None:
                # a step of qemu-user from a syscall instruction executes also the next instruction (e.g., x86, SH4, M68K)
                try:
                    resumed_insn = get_insn(ContextRegistersCommand.resumed_pc)
                except gdb.error:
                    resumed_insn = None
                if resumed_insn and resumed_insn.address + resumed_insn.size == insn_prev.address:
                    insn_prev = resumed_insn
            if insn_prev is None:
                return
            if not runtime.current_arch.is_syscall(insn_prev):
                return

        # the return register of a syscall catchpoint may have no result yet (e.g., -ENOSYS of x86 at the entry)
        if ContextRegistersCommand.no_syscall_result_thread == gdb.selected_thread():
            return

        if is_mips() or is_alpha():
            failed = get_register("$a3")
            val = regvalue
        elif is_nios2():
            failed = get_register("$r7")
            val = regvalue
        elif is_ppc() and insn_prev.mnemonic != "scv":
            flags = get_register("$cr")
            failed = flags is not None and flags & (1 << 28)
            val = regvalue
        elif is_sparc():
            flags = get_register(runtime.current_arch.flag_register)
            if is_sparc64():
                mask = (1 << 32) | (1 << 36)
            else:
                mask = 1 << 20
            failed = flags is not None and flags & mask
            val = regvalue
        else:
            val = -u2i(regvalue, runtime.current_arch.ptrsize * 8)
            failed = 0 < val <= 4095
        if not failed:
            return

        # x86 has -ENOSYS at the entry. GDB 15 and earlier do not tell the entry,
        # and gdbserver may tell the entry and the return the other way around.
        if is_x86() and val == 38:
            if GDB_VERSION < (16, 0) or is_remote_debug():
                try:
                    si_code = int(gdb.parse_and_eval("$_siginfo.si_code"))
                except gdb.error:
                    si_code = None
                if si_code == 0x85: # SIGTRAP | 0x80 means a syscall-stop of ptrace, the entry or the return
                    return

        einfo = ErrnoCommand.get_errno_dict().get(val)
        if not einfo:
            return

        value = u2i(regvalue, runtime.current_arch.ptrsize * 8)
        line = "{:s}: {:d} {:s} ({:s})".format(runtime.current_arch.return_register, value, einfo[0], einfo[1])
        gef_print(line, redirect=redirect)
        return

    @Cache.cache_this_session
    def get_target_registers(self):
        if is_x86_16():
            # $cs:$ip etc. are shown by RegistersCommand.dump_seg_reg_x86_16
            all_registers = runtime.current_arch.all_registers + runtime.current_arch.virtual_registers
            all_registers += list(runtime.current_arch.seg_extended_registers)
        elif is_x86():
            all_registers = runtime.current_arch.all_registers + runtime.current_arch.virtual_registers
        else:
            all_registers = runtime.current_arch.all_registers

        ignored_registers = Config.get_gef_setting("context_regs.ignore_registers").split()

        # fast path
        if not ignored_registers:
            return " ".join(all_registers)

        # slow path
        target_registers = []
        for regs in all_registers:
            if regs in ignored_registers:
                continue
            target_registers.append(regs)
        return " ".join(target_registers)

    def context_registers_default(self, redirect):

        def compact_info_registers():
            res = gdb.execute("info registers", to_string=True)
            lines = []
            special_lines = []
            for line in res.splitlines():
                s = line.split()

                if len(s) > 3:
                    # e.g., eflags 0x206 [ PF IF ]
                    special_lines.append(line)
                    continue

                lines.append(s[:2])

            if len(lines) <= len(special_lines):
                # something is wrong
                ContextCommand.execute_command("info registers", redirect)
                return

            while len(lines) % 3:
                lines.append(["", ""])
            nb_rows = len(lines) // 3
            first_column = lines[:nb_rows]
            second_column = lines[nb_rows:nb_rows * 2]
            third_column = lines[nb_rows * 2:]

            pipe = Color.cyanify("|")

            final_lines = []
            for f, s, t in zip(first_column, second_column, third_column):
                final_lines.append("{:10s} {:20s} {:s}  {:10s} {:20s}  {:s} {:10s} {:20s}".format(
                    *f, pipe, *s, pipe, *t,
                ))

            final_lines = "\n".join(final_lines + special_lines)
            gef_print(final_lines, redirect=redirect)
            return

        try:
            compact_info_registers()
        except Exception:
            ContextCommand.execute_command("info registers", redirect)
        return

    def context_registers(self, redirect):
        ContextCommand.context_title("registers", redirect)

        if runtime.current_arch is None:
            self.context_registers_default(redirect)
            return

        target_registers = self.get_target_registers()

        # exec registers
        if Config.get_gef_setting("context_regs.show_registers_raw"):
            opt = "-s"
        else:
            opt = ""
        # `registers` without arguments shows all registers
        if target_registers:
            ContextCommand.execute_command("registers {:s} {:s}".format(opt, target_registers), redirect)

        # for extra regs
        self.context_regs_extra(redirect) # for x86 only (xmm, ymm, ...)
        self.context_regs_syscall_errno(redirect)
        return

    @parse_args
    def do_invoke(self, args):
        redirect = ContextCommand.get_redirect("regs", args.ignore_redirect)
        try:
            self.context_registers(redirect)
        except Exception as e:
            ContextCommand.report_error(e, redirect)
        return

@register_command
class ContextStackCommand(GenericCommand):
    """Context internal command to display stack."""

    _cmdline_ = "context-stack"
    _category_ = "01-a. Debugging Support - Context"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-i", "--ignore-redirect", action="store_true", help="ignore redirect settings.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__()
        self.add_setting("redirect", "", "The target tty name to redirect `context stack` to")
        self.add_setting("show_stack_raw", False, "Show the stack pane as raw hexdump (no dereference)")
        self.add_setting("nb_lines", 8, "Number of lines in the stack pane (a word, or 16 bytes for raw)")
        return

    def context_stack_default(self, redirect):
        try:
            res = gdb.execute("info register $sp", to_string=True)
        except gdb.error:
            err("Failed to get value of $SP", redirect=redirect)
            return

        try:
            sp = int(res.split()[1], 0)
        except (IndexError, ValueError):
            err("Failed to get value of $SP", redirect=redirect)
            return

        data = read_memory(sp, 0x40, safe=True)
        if data is None:
            err("Failed to read from $sp", redirect)
            return

        unit = AddressUtil.get_memory_alignment()
        hexdata = hexdump(data, base=sp, unit=unit)
        gef_print(hexdata, redirect=redirect)
        return

    def context_stack(self, redirect):
        ContextCommand.context_title("stack", redirect)

        if runtime.current_arch is None:
            self.context_stack_default(redirect)
            return

        sp = runtime.current_arch.sp
        if sp is None:
            err("Failed to get value of $SP", redirect=redirect)
            return
        # $sp of SPARC64 is the stack minus BIAS (an odd value), but some frames give it without BIAS
        if is_sparc64() and sp & 1:
            sp += 0x7ff

        show_raw = Config.get_gef_setting("context_stack.show_stack_raw")
        nb_lines = Config.get_gef_setting("context_stack.nb_lines")
        if nb_lines < 0:
            err("context_stack.nb_lines must be non-negative", redirect=redirect)
            return
        if nb_lines == 0:
            return

        if show_raw is True:
            size = 0x10 * nb_lines
            if runtime.current_arch.stack_grow_down:
                base = sp
            else:
                base = sp - size
            # retry by page and show the readable part next to $sp (e.g., $sp near the end of the mapping)
            reader = functools.partial(read_memory, safe=True)
            chunks = list(GefUtil.iter_readable_chunks(base, base + size, size, reader))
            if not runtime.current_arch.stack_grow_down:
                chunks.reverse()
            readable = []
            for chunk_addr, data in chunks:
                if data is None:
                    break
                readable.append((chunk_addr, data))
            if not readable:
                err("Cannot read memory from $SP (corrupted stack pointer?)", redirect=redirect)
                return
            if not runtime.current_arch.stack_grow_down:
                readable.reverse()
            mem = b"".join(data for _, data in readable)
            mem_base, _ = readable[0]
            gef_print(hexdump(mem, base=mem_base), redirect=redirect)
            if len(readable) < len(chunks):
                unreadable_addr, _ = chunks[len(readable)]
                err("Cannot access memory at address {:#x}".format(unreadable_addr), redirect=redirect)
            return

        if runtime.current_arch.stack_grow_down:
            start = sp
        else:
            # an upward stack (HPPA) has the next free slot at $sp, like the range of the raw display
            start = sp - runtime.current_arch.ptrsize
            nb_lines *= -1

        ContextCommand.execute_command(
            "dereference {:#x} {:d} --no-pager".format(start, nb_lines), redirect,
        )
        return

    @parse_args
    def do_invoke(self, args):
        redirect = ContextCommand.get_redirect("stack", args.ignore_redirect)
        try:
            self.context_stack(redirect)
        except Exception as e:
            ContextCommand.report_error(e, redirect)
        return

@register_command
class ContextCodeCommand(GenericCommand):
    """Context internal command to display code."""

    _cmdline_ = "context-code"
    _category_ = "01-a. Debugging Support - Context"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-i", "--ignore-redirect", action="store_true", help="ignore redirect settings.")
    _syntax_ = parser.format_help()

    context_comments = {}

    def __init__(self):
        super().__init__()
        self.add_setting("redirect", "", "The target tty name to redirect `context code` to")
        self.add_setting("show_opcodes_size", 8, "Number of bytes of opcodes to display next to the disassembly")
        self.add_setting("show_opcodes_size_x64_x86", 10, "Number of bytes of opcodes to display next to the disassembly")
        self.add_setting("peek_call", True, "Peek into call opcode")
        self.add_setting("peek_conditional_branch", True, "Emulates a conditional branch and peeks if it is taken")
        self.add_setting("peek_jump", True, "Peek into jump opcode")
        self.add_setting("peek_ret", True, "Peek into ret opcode")
        self.add_setting("use_native_x_command", False, "Use x/16i instead of Disasm.gef_disassemble")
        self.add_setting("use_capstone", False, "Use capstone as disassembler in the code pane (instead of GDB)")
        self.add_setting("nb_lines", 6, "Number of instructions from $pc (including $pc)")
        self.add_setting("nb_lines_prev", 3, "Number of instructions before $pc")
        return

    RE_SUB_BRANCH_ADDR1 = re.compile(r".*# (0x[a-fA-F0-9]+).*")
    RE_SUB_BRANCH_ADDR2 = re.compile(r".*# (0x[a-fA-F0-9]+).*")
    RE_SUB_BRANCH_ADDR3 = re.compile(r".* (PTR|ptr) \[(.+?)\].*")
    RE_SUB_BRANCH_ADDR4 = re.compile(r".* (PTR|ptr) fs:\[?(0x[a-fA-F0-9]+)\]?.*")
    RE_SUB_BRANCH_ADDR5 = re.compile(r".* (PTR|ptr) gs:\[?(0x[a-fA-F0-9]+)\]?.*")
    RE_SUB_BRANCH_ADDR6 = re.compile(r"^.*\s+([-0-9]+)$")
    RE_SUB_BRANCH_ADDR7 = re.compile(r".*(0x[a-fA-F0-9]+).*")
    RE_SUB_BRANCH_ADDR8 = re.compile(r".* PTR ds:(0x[a-fA-F0-9]+).*")
    RE_SUB_BRANCH_ADDR9 = re.compile(r".* @ \(?(0x[a-fA-F0-9]+).*")

    @staticmethod
    def get_branch_addr(insn, to_str=False, use_regs=True):
        """Return the branch target of `insn`. Set use_regs=False to return None for a target by registers."""
        ops = " ".join(insn.operands)
        ops = re.sub(r"<.*?>", "", ops)

        # is there an evaluated immediate value?
        #   x86/x64 (default): call ... [rip+0x1111] # 0xAABBCCDD
        if " # 0x" in ops and not is_loongarch64():
            addr = ContextCodeCommand.RE_SUB_BRANCH_ADDR1.sub(r"\1", ops)
            ptr = to_unsigned_long(gdb.parse_and_eval(addr))
            value = read_int_from_memory(ptr, safe=True)
            if value is None:
                if to_str:
                    return "*{:#x}".format(ptr)
                return None
            if to_str:
                return "{:#x}".format(value)
            return value

        # is there an evaluated immediate value?
        #   loongarch64: bnez $t1, -8 (0x7ffff8) # 0x120000868
        if " # 0x" in ops and is_loongarch64():
            addr = ContextCodeCommand.RE_SUB_BRANCH_ADDR2.sub(r"\1", ops)
            ptr = to_unsigned_long(gdb.parse_and_eval(addr))
            if to_str:
                return "{:#x}".format(ptr)
            else:
                return ptr

        # is there a memory reference by register?
        #   x86/x64 (default): call ... PTR [rbx]
        #   x86/x64 (capstone): call ... ptr [rbx]
        #   x64 (capstone): call ... ptr [rip + 0x1111]
        if is_x86():
            if " PTR [" in ops or " ptr [" in ops:
                addr = ContextCodeCommand.RE_SUB_BRANCH_ADDR3.sub(r"\2", ops)
                addr = re.sub(r"\b([a-z][a-z0-9]*)\b", r"$\1", addr)
                if not use_regs and "$" in addr: # e.g., [rip + 0x2fe2] by capstone is relative to the current rip
                    return None
                addr = addr.replace("$eiz", "0").replace("$riz", "0")
                if is_x86_64():
                    addr = re.sub(r"\$(rip|eip)\b", r"($\1+{:#x})".format(len(insn.opcodes)), addr)
                try:
                    ptr = to_unsigned_long(gdb.parse_and_eval(addr))
                except gdb.error:
                    return None
                if is_x86_64() and re.search(r"\$e(?:ax|bx|cx|dx|si|di|sp|bp|ip)\b|\$r\d+d\b", addr):
                    ptr &= 0xffffffff
                if is_x86_16():
                    # the real mode reads the near pointer at DS:offset (SS:offset with bp) and jumps to CS:pointer
                    if "$bp" in addr:
                        ptr = runtime.current_arch.real2phys("$ss", ptr & 0xffff)
                    else:
                        ptr = runtime.current_arch.real2phys("$ds", ptr & 0xffff)
                    value = read_int16_from_memory(ptr, safe=True)
                    if value is not None:
                        value = runtime.current_arch.real2phys("$cs", value)
                else:
                    value = read_int_from_memory(ptr, safe=True)
                if value is None:
                    if to_str:
                        return "*{:#x}".format(ptr)
                    return None
                if to_str:
                    return "{:#x}".format(value)
                return value

        # is there a memory reference by an absolute address?
        #   x86 (default): jmp DWORD PTR ds:0x804c00c
        if is_x86():
            if " PTR ds:0x" in ops:
                ptr = int(ContextCodeCommand.RE_SUB_BRANCH_ADDR8.sub(r"\1", ops), 16)
                value = read_int_from_memory(ptr, safe=True)
                if value is None:
                    if to_str:
                        return "*{:#x}".format(ptr)
                    return None
                if to_str:
                    return "{:#x}".format(value)
                return value

        # is there a segment relative?
        #   x64 (default): call ... PTR fs:0x10
        #   x64 (capstone): call ... ptr fs:[0x10]
        if is_x86_64():
            if " PTR fs:" in ops or " ptr fs:" in ops:
                ofs = ContextCodeCommand.RE_SUB_BRANCH_ADDR4.sub(r"\2", ops)
                ofs = to_unsigned_long(gdb.parse_and_eval(ofs))
                fs = runtime.current_arch.get_fs()
                if fs is None:
                    return None
                value = read_int_from_memory(fs + ofs, safe=True)
                if value is None:
                    if to_str:
                        return "*{:#x}".format(fs + ofs)
                    return None
                if to_str:
                    return "{:#x}".format(value)
                return value

        # is there a segment relative?
        #   x86 (default): call ... PTR gs:0x10
        #   x86 (capstone): call ... ptr gs:[0x10]
        if is_x86_32():
            if " PTR gs:" in ops or " ptr gs:" in ops:
                ofs = ContextCodeCommand.RE_SUB_BRANCH_ADDR5.sub(r"\2", ops)
                ofs = to_unsigned_long(gdb.parse_and_eval(ofs))
                gs = runtime.current_arch.get_gs()
                if gs is None:
                    return None
                value = read_int_from_memory(gs + ofs, safe=True)
                if value is None:
                    if to_str:
                        return "*{:#x}".format(gs + ofs)
                    return None
                if to_str:
                    return "{:#x}".format(value)
                return value

        # is there a relative immediate?
        #   microblaze:  brlid  r15, -136
        #   microblaze:  bneid  r4, -8    // 3ffe9848
        if is_microblaze():
            addr = ContextCodeCommand.RE_SUB_BRANCH_ADDR6.sub(r"\1", ops.split("//")[0].strip())
            try:
                addr = int(addr) + insn.address
                if to_str:
                    return "{:#x}".format(addr)
                else:
                    return addr
            except Exception:
                pass

        # is there a relative immediate?
        #   RISCV (capstone): blt a0, a1, 6
        #   RISCV (capstone): bgeu a4, a2, 0xa4
        #   RISCV (capstone): jalr ra, ra, -0x2e8
        # capstone shows the offset from pc (or a register) while gdb shows the target, so decode it from the opcode.
        if is_riscv():
            if runtime.current_arch.is_conditional_branch(insn) or insn.mnemonic in ["j", "jal", "jr", "jalr", "c.j", "c.jal"]:

                def decode(pairs, sign_bit):
                    # pairs are (the bit of the instruction, the bit of the offset)
                    offset = 0
                    for ibit, obit in pairs:
                        offset |= ((code >> ibit) & 1) << obit
                    if offset >> sign_bit:
                        offset -= 1 << (sign_bit + 1)
                    return offset

                code = int.from_bytes(insn.opcodes, "little")
                addr = None
                if len(insn.opcodes) == 4 and (code & 0x7f) == 0x63: # B-type
                    pairs = [(31, 12), (7, 11)] + [(25 + i, 5 + i) for i in range(6)] + [(8 + i, 1 + i) for i in range(4)]
                    addr = insn.address + decode(pairs, 12)
                elif len(insn.opcodes) == 4 and (code & 0x7f) == 0x6f: # J-type
                    pairs = [(31, 20), (20, 11)] + [(21 + i, 1 + i) for i in range(10)] + [(12 + i, 12 + i) for i in range(8)]
                    addr = insn.address + decode(pairs, 20)
                elif len(insn.opcodes) == 4 and (code & 0x7f) == 0x67: # I-type (jalr)
                    if not use_regs:
                        return None
                    base = get_register("$x{:d}".format((code >> 15) & 0x1f))
                    if base is not None:
                        addr = (base + decode([(20 + i, i) for i in range(12)], 11)) & ~1
                elif len(insn.opcodes) == 2 and (code & 0b11) == 0b01 and (code >> 13) in [0b110, 0b111]: # CB (c.beqz, c.bnez)
                    pairs = [(12, 8), (11, 4), (10, 3), (6, 7), (5, 6), (4, 2), (3, 1), (2, 5)]
                    addr = insn.address + decode(pairs, 8)
                elif len(insn.opcodes) == 2 and (code & 0b11) == 0b01 and (code >> 13) in [0b001, 0b101]: # CJ (c.jal, c.j)
                    pairs = [(12, 11), (11, 4), (10, 9), (9, 8), (8, 10), (7, 6), (6, 7), (5, 3), (4, 2), (3, 1), (2, 5)]
                    addr = insn.address + decode(pairs, 11)
                if addr is not None:
                    addr &= (1 << runtime.current_arch.bit_length) - 1
                    if to_str:
                        return "{:#x}".format(addr)
                    else:
                        return addr

        # is there a absolute immediate value (with segment)?
        #   x86_16:  ljmp   0xf000:0xe05b
        if is_x86_16() and ":0x" in ops:
            seg, val = [int(x, 16) for x in ops.split(":")]
            if ops.startswith("0x"):
                addr = runtime.current_arch.real2phys(seg, val)
            else:
                addr = val
            if to_str:
                return "{:#x}".format(addr)
            else:
                return addr

        # is there an absolute immediate value (with segment) split by a comma?
        #   x86_16 (capstone):  lcall  0x1234, 0x5678
        #   x86_16 (AT&T):      lcall  $0x1234,$0x5678
        if is_x86_16() and insn.mnemonic in ["lcall", "ljmp"] and len(insn.operands) == 2:
            seg, val = [int(x.lstrip("$"), 16) for x in insn.operands]
            addr = runtime.current_arch.real2phys(seg, val)
            if to_str:
                return "{:#x}".format(addr)
            else:
                return addr

        # is there a memory reference by an evaluated address?
        #   arm (default): ldr pc, [pc, #-4] @ 0x100a0
        #   thumb (default): ldr.w pc, [pc, #4] @ (0x100c4 <f>)
        if is_arm32() or is_arm32_cortex_m():
            if insn.mnemonic.startswith("ldr") and ContextCodeCommand.RE_SUB_BRANCH_ADDR9.match(ops):
                ptr = int(ContextCodeCommand.RE_SUB_BRANCH_ADDR9.sub(r"\1", ops), 16)
                value = read_int_from_memory(ptr, safe=True)
                if value is None:
                    if to_str:
                        return "*{:#x}".format(ptr)
                    return None
                if to_str:
                    return "{:#x}".format(value)
                return value

        # is there a register in parentheses?
        #   alpha:   jsr    ra,(t12),0x12000016c
        # The last address is the hint for the branch prediction, not the target.
        if is_alpha():
            if insn.mnemonic in ["jsr", "jmp"]:
                m = re.search(r"\((\w+)\)", ops)
                if m:
                    if not use_regs:
                        return None
                    addr = get_register(m.group(1))
                    if addr is None:
                        return None
                    addr &= ~0b11
                    if to_str:
                        return "{:#x}".format(addr)
                    else:
                        return addr

        # is there a register with an offset?
        #   sparc:   jmp    %g1 + 8
        #   sparc:   jmpl   %g1 + 8, %o7
        if is_sparc():
            if insn.mnemonic in ["jmp", "jmpl"]:
                if not use_regs:
                    return None
                try:
                    addr = to_unsigned_long(gdb.parse_and_eval(insn.operands[0].replace("%", "$")))
                except gdb.error:
                    return None
                if to_str:
                    return "{:#x}".format(addr)
                else:
                    return addr

        # is there a absolute immediate value?
        #   s390x:   bra    0x3ffdfc60
        #   s390x:   brasl  %r14, 0x1020b50
        #   RISCV:   jal    ra, 0x13894
        #   RISCV:   bgeu   t1, a2, 0x10350
        if "0x" in ops:
            addr = ContextCodeCommand.RE_SUB_BRANCH_ADDR7.sub(r"\1", ops)
            if to_str:
                return "{:#x}".format(to_unsigned_long(gdb.parse_and_eval(addr)))
            else:
                return to_unsigned_long(gdb.parse_and_eval(addr))

        # is there register(s)?
        #   x86/x64: call   rax
        #   x86/x64: notrack jmp rax
        #   s390x:   basr   %lr, %r1
        #   sh4:     jsr    @r1
        #   alpha:   jmp    (t0)
        #   m68k:    jsr    %a0@
        #   arc:     jl     [r12]
        if is_x86():
            # gdb shows the prefix of `notrack jmp rax` and `bnd call rax` as the mnemonic
            _, last_operand = X86.get_mnemonic_operands(insn)
            last_operand = last_operand.split(",")[-1]
        else:
            last_operand = insn.operands[-1]
        if last_operand.split():
            maybe_reg = last_operand.split()[0]
            if len(maybe_reg) <= 5 and maybe_reg[0] == "(" and maybe_reg[-1] == ")":
                maybe_reg = maybe_reg[1:-1]
            elif is_m68k() and maybe_reg.endswith("@"):
                maybe_reg = maybe_reg[:-1]
            elif (is_arc32() or is_arc64()) and maybe_reg[0] == "[" and maybe_reg[-1] == "]":
                maybe_reg = maybe_reg[1:-1]
            if maybe_reg.lstrip("-").isdigit():
                # e.g., the relative target of capstone, but get_register("6") returns $6 of the value history
                ptr = None
            else:
                ptr = get_register(maybe_reg)
            if ptr is not None:
                if not use_regs:
                    return None
                if is_x86_16():
                    # the real mode jumps to CS:register
                    ptr = runtime.current_arch.real2phys("$cs", ptr & 0xffff)
                elif is_sh4() and insn.mnemonic in ["braf", "bsrf"]:
                    # the target is relative to pc + 4
                    ptr = (insn.address + 4 + ptr) & 0xffff_ffff
                if to_str:
                    return "{:#x}".format(ptr)
                else:
                    return ptr

        # bctr?
        #   ppc: bctr
        #   ppc: bctrl, beqctr, bnectr+
        if is_ppc():
            if insn.mnemonic.rstrip("+-").endswith(("ctr", "ctrl")):
                if not use_regs:
                    return None
                addr = get_register("ctr")
                if addr is None:
                    return None
                if to_str:
                    return "{:#x}".format(addr)
                else:
                    return addr

        # jirl?
        #   loongarch64: jirl $ra, $ra, 0
        if is_loongarch64():
            if insn.mnemonic == "jirl":
                if not use_regs:
                    return None
                if len(insn.operands) >= 3:
                    reg = insn.operands[1]
                    off = int(insn.operands[2], 0)
                    addr = get_register(reg) + off
                    if to_str:
                        return "{:#x}".format(addr)
                    else:
                        return addr

        return None

    def get_breakpoints(self):
        breakpoints = gdb.breakpoints()
        if not breakpoints:
            return []
        bp_locations = []
        for b in breakpoints:
            bp_locations.extend(GefUtil.get_breakpoint_addresses(b))
        return bp_locations

    def context_code_default(self, redirect):
        ContextCommand.execute_command("x/8i $pc", redirect)
        return

    def context_code(self, redirect):
        if runtime.current_arch is None:
            ContextCommand.context_title("code", redirect)
            self.context_code_default(redirect)
            return

        use_native_x_command = Config.get_gef_setting("context_code.use_native_x_command")
        nb_insn = Config.get_gef_setting("context_code.nb_lines")
        nb_insn_prev = Config.get_gef_setting("context_code.nb_lines_prev")
        if is_x86():
            show_opcodes_size = Config.get_gef_setting("context_code.show_opcodes_size_x64_x86")
        else:
            show_opcodes_size = Config.get_gef_setting("context_code.show_opcodes_size")
        past_lines_color = Config.get_gef_setting("theme.context_code_past")
        future_lines_color = Config.get_gef_setting("theme.context_code_future")
        use_capstone = Config.get_gef_setting("context_code.use_capstone")

        pc = runtime.current_arch.pc
        disasm_pc = pc
        it_cond = None
        if is_arm32() or is_arm32_cortex_m():
            pc &= ~1
            if use_capstone:
                # capstone uses the odd address of Thumb as the base, which shifts the previous instructions and the targets
                disasm_pc = pc
                # capstone does not know the IT state at pc, so take the condition from the IT bits of CPSR
                cpsr = get_register(runtime.current_arch.flag_register)
                if cpsr is not None:
                    itstate = ((cpsr >> 8) & 0xfc) | ((cpsr >> 25) & 0b11)
                    conditions = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le"]
                    if itstate & 0xf and (itstate >> 4) < len(conditions):
                        it_cond = conditions[itstate >> 4]
        bp_locations = self.get_breakpoints()

        try:
            frame = gdb.selected_frame()
            arch_name = "{:s}:{:s}".format(runtime.current_arch.arch.lower(), runtime.current_arch.mode)
        except gdb.error:
            # gdb.selected_frame() may error for unknown reasons (often during kernel startup).
            frame = None
            arch_name = "{:s}:{:s}".format(runtime.current_arch.arch.lower(), "???")

        if use_native_x_command:
            arch_name += " (gdb-native)"
        elif use_capstone:
            arch_name += " (capstone)"
        else:
            arch_name += " (gdb-native)"

        ContextCommand.context_title("code: {:s}".format(arch_name), redirect)
        if use_native_x_command:
            # runtime.current_arch.pc has the LSB for Thumb, and gdb does not show `=>` for it
            ContextCommand.execute_command("x/16i $pc", redirect)
            return

        for insn in Disasm.gef_disassemble(disasm_pc, nb_insn, nb_prev=nb_insn_prev):
            if is_arm32() or is_arm32_cortex_m():
                insn.address &= ~1
                if insn.address == pc and it_cond and insn.is_branch:
                    # e.g., `pop {r4, pc}` to `popeq {r4, pc}`, then it is judged as a conditional branch
                    insn.mnemonic = re.sub(r"^[^.]+", r"\g<0>" + it_cond, insn.mnemonic)
            line = ""
            is_taken = False
            target = None
            delay_slot = None

            # bp prefix
            if insn.address in bp_locations:
                bp_prefix = Color.redify("*")
            else:
                bp_prefix = " "

            # insn to string with coloring by address against pc
            if insn.address < pc:
                if past_lines_color:
                    text = insn.colored_text(show_opcodes_size, highlight=False, disable_color=True)
                    text = Color.colorify(text, past_lines_color)
                else:
                    text = insn.colored_text(show_opcodes_size, highlight=False)
            elif insn.address == pc:
                text = insn.colored_text(show_opcodes_size, highlight=True)
            else:
                if future_lines_color:
                    text = insn.colored_text(show_opcodes_size, highlight=False, disable_color=True)
                    text = Color.colorify(text, future_lines_color)
                else:
                    text = insn.colored_text(show_opcodes_size, highlight=False)

            # bp prefix and branch info
            if insn.address != pc:
                line += "{:s}   {:s}".format(bp_prefix, text)

            elif insn.address == pc:
                line += "{:s}-> {:s}".format(bp_prefix, text)

                # branch info
                if runtime.current_arch.is_conditional_branch(insn):
                    if Config.get_gef_setting("context_code.peek_conditional_branch") is True:
                        is_taken, reason = runtime.current_arch.is_branch_taken(insn)
                        if is_taken is None:
                            line += "\t" + Color.colorify("UNKNOWN ({:s})".format(reason), "bold yellow")
                        elif is_taken:
                            if runtime.current_arch.is_ret(insn):
                                target = runtime.current_arch.get_ra(insn, frame)
                            else:
                                target = ContextCodeCommand.get_branch_addr(insn)
                            if reason:
                                reason = "[Reason: {:s}]".format(reason)
                            else:
                                reason = ""
                            line += "\t" + Color.colorify("TAKEN {:s}".format(reason), "bold green")
                            delay_slot = runtime.current_arch.has_delay_slot
                        else:
                            if reason:
                                reason = "[Reason: !({:s})]".format(reason)
                            else:
                                reason = ""
                            line += "\t" + Color.colorify("NOT taken {:s}".format(reason), "bold red")
                elif runtime.current_arch.is_jump(insn):
                    if Config.get_gef_setting("context_code.peek_jump") is True:
                        target = ContextCodeCommand.get_branch_addr(insn)
                        delay_slot = runtime.current_arch.has_delay_slot
                elif runtime.current_arch.is_call(insn):
                    if Config.get_gef_setting("context_code.peek_call") is True:
                        target = ContextCodeCommand.get_branch_addr(insn)
                        delay_slot = runtime.current_arch.has_delay_slot
                elif runtime.current_arch.is_ret(insn):
                    if Config.get_gef_setting("context_code.peek_ret") is True:
                        target = runtime.current_arch.get_ra(insn, frame)
                        delay_slot = runtime.current_arch.has_ret_delay_slot

                if is_arc32() or is_arc64():
                    delay_slot = insn.mnemonic.endswith(".d") or insn.mnemonic.endswith(".d.nt")
                elif is_mips():
                    if insn.mnemonic.endswith("c") or insn.mnemonic in ["jraddiusp", "jrcaddiusp"]:
                        # the compact branches of R6 (e.g., `bc`, `beqzc` and `jrc`) and microMIPS have no delay slot
                        delay_slot = False
                elif is_microblaze():
                    # only the branches with `d` (e.g., `brid`, `bneid` and `rtsd`) have the delay slot
                    delay_slot = insn.mnemonic.endswith("d")

            # comment
            if insn.address in self.context_comments:
                line += "\t\t" + Color.grayify("// " + "; ".join(self.context_comments[insn.address]))

            gef_print(line, redirect=redirect)

            # add extra branch info
            if target:
                # for delay slot
                try:
                    if delay_slot:
                        next_insn = list(Disasm.gef_disassemble(insn.address, 2))[-1]
                        if next_insn.address in bp_locations:
                            next_bp_prefix = Color.redify("*")
                        else:
                            next_bp_prefix = " "
                        text = "{:s}   {:s}\t{:s}".format(
                            next_bp_prefix,
                            next_insn.colored_text(show_opcodes_size, highlight=False),
                            Color.colorify("Maybe delay-slot", "bold yellow"),
                        )
                        gef_print(text, redirect=redirect)
                except Exception:
                    pass

                # branch target address
                target_mode = None
                if is_arm32_cortex_m():
                    target_mode = "THUMB"
                elif is_arm32():
                    # the LSB selects Thumb for bx, blx, pop {pc}, etc., and `blx #imm` always switches the instruction set
                    if target & 1:
                        target_mode = "THUMB"
                    elif insn.mnemonic.startswith("blx") and re.match(r"#?0x", insn.operands[0]):
                        if runtime.current_arch.is_thumb():
                            target_mode = "ARM"
                        else:
                            target_mode = "THUMB"
                    elif insn.mnemonic.startswith(("bx", "blx")) or runtime.current_arch.is_ret(insn):
                        target_mode = "ARM"
                try:
                    if use_capstone and target_mode:
                        target_insns = Disasm.capstone_disassemble(target & ~1, nb_insn, mode=target_mode)
                    else:
                        target_insns = Disasm.gef_disassemble(target, nb_insn)
                    for i, tinsn in enumerate(target_insns):
                        if is_arm32() or is_arm32_cortex_m():
                            tinsn.address &= ~1
                        text = tinsn.colored_text(show_opcodes_size, highlight=False)
                        if i == 0:
                            gef_print("", redirect=redirect) # need blank line
                            text = "   -> {}".format(text)
                        else:
                            text = "      {}".format(text)
                        gef_print(text, redirect=redirect)
                    gef_print("", redirect=redirect) # need blank line
                except Exception:
                    pass
        return

    @parse_args
    def do_invoke(self, args):
        redirect = ContextCommand.get_redirect("code", args.ignore_redirect)
        try:
            self.context_code(redirect)
        except Exception as e:
            # In ARM64, before and after the transition to EL3,
            # there are cases where read_memory fails but the x command works.
            try:
                ContextCommand.execute_command("x/8i $pc", redirect)
            except Exception:
                ContextCommand.report_error(e, redirect) # use first Exception string
        return

@register_command
class ContextMemoryAccessCommand(GenericCommand):
    """Context internal command to display accessing memory."""

    _cmdline_ = "context-mem-access"
    _category_ = "01-a. Debugging Support - Context"
    _aliases_ = ["context-mem_access"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-i", "--ignore-redirect", action="store_true", help="ignore redirect settings.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__()
        self.add_setting("redirect", "", "The target tty name to redirect `context mem_access` to")
        return

    RE_SUB_OPERAND3 = re.compile(r"<.*?>")
    # `[` must start an operand, which skips seg:[reg] and the element index of ARM (e.g., `v0.d[1]`)
    RE_FINDALL_SEG1 = re.compile(r"(?:^|[\s,])(\[.+?\])")
    RE_MATCH_REG1 = re.compile(r"r\d+d?")
    RE_MATCH_REG2 = re.compile(r"r\d+")
    RE_MATCH_REG3 = re.compile(r"[xw]\d+")
    RE_LEA = re.compile(r"lea[qlw]?")

    def get_x86_memory_expression(self, code, codesize):
        code = code.replace("+", " + ")
        code = code.replace("-", " - ")
        code = code.replace("*", " * ")
        code = code.replace("eiz", " 0 ")
        code = code.replace("riz", " 0 ")
        code = code.split()
        code_parts = []
        for part in code:
            if part.isalpha() or self.RE_MATCH_REG1.match(part):
                code_parts.append("$" + part)
            else:
                code_parts.append(part)
        code = code_parts
        code = "".join(code)
        code_orig = code
        # only xlat has an 8-bit index, which is zero-extended, but $al of gdb is signed
        code = code.replace("$al", "($al&0xff)")
        if is_x86_64():
            code = re.sub(r"\$(?:rip|eip)\b", "{:#x}".format(runtime.current_arch.pc + codesize), code)
            if re.search(r"\$e(?:ax|bx|cx|dx|si|di|sp|bp|ip)\b|\$r\d+d\b", code_orig):
                code = "({:s})&0xffffffff".format(code)
        elif is_x86_16():
            # the offset wraps in the segment
            if re.search(r"\$e(?:ax|bx|cx|dx|si|di|sp|bp)\b", code_orig):
                code = "({:s})&0xffffffff".format(code)
            else:
                code = "({:s})&0xffff".format(code)
        return code_orig, code

    def context_memory_access1(self, redirect):
        if not (is_x86() or is_arm()):
            return

        insn_here = next(Disasm.gef_disassemble(runtime.current_arch.pc, 1), None)
        if insn_here is None:
            return

        mnemonic = insn_here.mnemonic
        operands = insn_here.operands
        if is_x86():
            # e.g., `data16 cs nop WORD PTR [rax+rax*1+0x0]`
            mnemonic, _ = X86.get_mnemonic_operands(insn_here)
            # xlat reads [rbx+al], but gdb shows [rbx] or ds:[ebx] and capstone shows no operand
            if mnemonic in ["xlat", "xlatb"]:
                if is_x86_64():
                    operands = ["[rbx+al]"]
                elif is_x86_32():
                    operands = ["[ebx+al]"]
                else:
                    operands = ["[bx+al]"]

        if operands == []:
            return
        if mnemonic == "nop" or (is_x86() and self.RE_LEA.fullmatch(mnemonic)):
            return

        insn = ",".join(operands)
        insn = self.RE_SUB_OPERAND3.sub("", insn)
        r = self.RE_FINDALL_SEG1.findall(str(insn)) # Unsupported: seg:[reg]
        if not r:
            return

        codesize = insn_here.size

        for code in r:
            code = code[1:-1] # skip "[" and "]"

            if is_x86():
                code_orig, code = self.get_x86_memory_expression(code, codesize)

            elif is_arm32() or is_arm32_cortex_m():
                # add "$" to resiter
                code = code.replace(" ", "")
                code = code.replace("#", "")
                code = code.split(",")
                shift = re.fullmatch(r"(lsl|lsr|asr|ror)(\d+)|rrx", code[-1])
                if shift:
                    code = code[:-1]
                code_parts = []
                for part in code:
                    # e.g., [r4, -r2]
                    sign = ""
                    if part.startswith("-"):
                        sign, part = "-", part[1:]
                    # capstone shows r11 as fp, but $fp of gdb is the frame base
                    if part == "fp":
                        part = "r11"
                    if part.isalpha() or self.RE_MATCH_REG2.match(part):
                        code_parts.append(sign + "$" + part)
                    else:
                        code_parts.append(sign + part)
                code = code_parts
                if shift:
                    # the sign of the index applies after the shift
                    sign, index = "", code[-1]
                    if index.startswith("-"):
                        sign, index = "-", index[1:]
                    if shift.group(0) == "rrx":
                        carry = "(({:s}>>29)&1)".format(runtime.current_arch.flag_register)
                        offset = "((({:s}&0xffffffff)>>1)|({:s}<<31))".format(index, carry)
                    else:
                        fmt = {
                            "lsl": "({0:s}<<{1:d})",
                            "lsr": "(({0:s}&0xffffffff)>>{1:d})",
                            "asr": "({0:s}>>{1:d})", # $r0 of gdb is signed
                            "ror": "((({0:s}&0xffffffff)>>{1:d})|(({0:s}<<{2:d})&0xffffffff))",
                        }[shift.group(1)]
                        amount = int(shift.group(2))
                        offset = fmt.format(index, amount, 32 - amount)
                    code = code[:-1] + [sign + offset]
                code = "+".join(code)
                if mnemonic in ["tbb", "tbh"]:
                    # the table of tbb/tbh follows the instruction without the word alignment
                    pc_base = "($pc+4)"
                elif runtime.current_arch.is_thumb():
                    pc_base = "(($pc+4)&~3)"
                else:
                    pc_base = "($pc+8)"
                code_orig, code = code, code.replace("$pc", pc_base)

            elif is_arm64():
                # add "$" to resiter
                code = code.replace(" ", "")
                code = code.replace("#", "")
                code = code.replace("xzr", " 0 ") # $xzr is always 0x0
                code = code.replace("wzr", " 0 ") # $wzr is always 0x0
                code = code.replace("wsp", " ($sp&0xffffffff) ")
                code = code.split(",")
                code_parts = []
                for part in code:
                    if part.isalpha() or self.RE_MATCH_REG3.match(part):
                        code_parts.append("$" + part)
                    else:
                        code_parts.append(part)
                code = code_parts
                extend = re.fullmatch(r"(lsl|sxtw|uxtw|sxtx|uxtx)(\d*)", code[-1].lstrip("$"))
                if extend:
                    cast = {
                        "lsl": "long long", "sxtw": "int", "uxtw": "unsigned int",
                        "sxtx": "long long", "uxtx": "unsigned long long"
                    }[extend.group(1)]
                    shift = int(extend.group(2) or "0")
                    offset = "((long long)({:s}){:s}<<{:d})".format(cast, code[-2], shift)
                    code = code[:-2] + [offset]
                code = "+".join(code)
                code = re.sub(r"\$w(\d+)\b", r"($x\1&0xffffffff)", code)
                code_orig = code

            # print
            code_eval = code
            try:
                code = code.replace("$", "(long)$")
                addr = AddressUtil.parse_address(code)
            except gdb.error:
                # some binary fails to resolve "(long)"
                try:
                    addr = AddressUtil.parse_address(code_eval)
                except gdb.error:
                    return
            if is_x86_16():
                # bp and sp use ss by default
                if re.match(r"\$e?[bs]p\b", code_orig):
                    addr = runtime.current_arch.real2phys("$ss", addr)
                else:
                    addr = runtime.current_arch.real2phys("$ds", addr)
            ContextCommand.context_title("memory access: {:s} = {:#x}".format(code_orig, addr), redirect)
            self.is_context_title_written = True
            ContextCommand.execute_command("dereference {:#x} 4 --no-pager".format(addr), redirect)
        return

    RE_FINDALL_SEG2 = re.compile(r"((fs|gs):\[?([^,\]]+)\]?)")

    def context_memory_access2(self, redirect):
        if not is_x86():
            return

        insn_here = next(Disasm.gef_disassemble(runtime.current_arch.pc, 1), None)
        if insn_here is None:
            return

        if insn_here.operands == []:
            return
        mnemonic, _ = X86.get_mnemonic_operands(insn_here)
        if mnemonic == "nop" or self.RE_LEA.fullmatch(mnemonic):
            return

        insn = ",".join(insn_here.operands)
        insn = re.sub(r"<.+>", "", insn)

        codesize = insn_here.size

        r = self.RE_FINDALL_SEG2.findall(str(insn))
        if r:
            code, fsgs, offset = r[0][0], r[0][1], r[0][2]
            code_orig, offset = self.get_x86_memory_expression(offset, codesize)
            offset = AddressUtil.parse_address(offset)
            if is_x86_16():
                # X86_16 has no get_fs/get_gs, and real2phys adds the base of the segment
                addr = runtime.current_arch.real2phys("$" + fsgs, offset)
            else:
                if fsgs == "fs":
                    fsgs_val = runtime.current_arch.get_fs()
                else:
                    fsgs_val = runtime.current_arch.get_gs()
                if fsgs_val is None:
                    return
                addr = AddressUtil.normalize_address(fsgs_val + offset)
            ContextCommand.context_title("memory access: {:s} = {:#x}".format(code, addr), redirect)
            self.is_context_title_written = True
            ContextCommand.execute_command("dereference {:#x} 4 --no-pager".format(addr), redirect)
        return

    RE_FINDALL_SEG3 = re.compile(r"((es|ds|ss|cs):\[?([^,\]]+)\]?)")

    def context_memory_access3(self, redirect):
        if not is_x86():
            return

        insn_here = next(Disasm.gef_disassemble(runtime.current_arch.pc, 1), None)
        if insn_here is None:
            return

        if insn_here.operands == []:
            return
        mnemonic, _ = X86.get_mnemonic_operands(insn_here)
        # context_memory_access1 shows xlat, which reads [rbx+al]
        if mnemonic in ["nop", "xlat"] or self.RE_LEA.fullmatch(mnemonic):
            return

        insn = ",".join(insn_here.operands)
        insn = re.sub(r"<.+>", "", insn)

        r = self.RE_FINDALL_SEG3.findall(str(insn))
        for rr in r:
            code, addr = rr[0], rr[2]
            code_orig, addr = self.get_x86_memory_expression(addr, insn_here.size)
            addr = AddressUtil.parse_address(addr)
            if is_x86_16():
                addr = runtime.current_arch.real2phys("$" + rr[1], addr)
            ContextCommand.context_title("memory access: {:s} = {:#x}".format(code, addr), redirect)
            self.is_context_title_written = True
            ContextCommand.execute_command("dereference {:#x} 4 --no-pager".format(addr), redirect)
        return

    def context_memory_access(self, redirect):
        # a frame of another language (e.g., Rust) does not accept the C casts and `~` of the expressions
        with ContextManager.gdb_parameter("language", "c"):
            self.context_memory_access1(redirect)
            self.context_memory_access2(redirect) # for x86/x64 - fs/gs
            self.context_memory_access3(redirect) # for x86/x64 - cs/ss/ds/es
        return

    @parse_args
    @switch_to_intel_syntax
    def do_invoke(self, args):
        redirect = ContextCommand.get_redirect("mem_access", args.ignore_redirect)
        self.is_context_title_written = False
        try:
            self.context_memory_access(redirect)
        except Exception as e:
            if not self.is_context_title_written and not isinstance(e, OSError):
                ContextCommand.context_title("memory access", redirect)
            ContextCommand.report_error(e, redirect)
        return



@register_command
class ContextArgumentsCommand(GenericCommand):
    """Context internal command to display arguments."""

    _cmdline_ = "context-args"
    _category_ = "01-a. Debugging Support - Context"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-i", "--ignore-redirect", action="store_true", help="ignore redirect settings.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__()
        self.add_setting("redirect", "", "The target tty name to redirect `context args` to")
        self.add_setting("nb_guessed_arguments", 6, "Number of arguments to display when guessing function arguments")
        return

    @staticmethod
    def get_got_value(addr):
        # GOT cannot be detected in kernel mode
        if is_qemu_system() or is_vmware() or is_kgdb():
            return None

        # GOT cannot be detected if the file does not exist
        addr_obj = ProcessMap.lookup(addr)
        if not addr_obj:
            return None
        if not addr_obj.section:
            return None
        if not addr_obj.section.path:
            return None
        filepath = addr_obj.section.path
        if not os.path.exists(filepath):
            return None

        # the symbol of addr (e.g., puts@plt)
        ret = Symbol.lookup_gdb(addr)
        if not ret:
            return None

        # check if PLT
        func_name = ret[0]
        if not func_name.endswith("@plt"):
            return None

        # `got --exact` compares the mangled name (e.g., _ZN2ns4funcEii), but `info symbol` demangles it
        with ContextManager.gdb_parameter("print demangle", "off"):
            ret = gdb.execute("info symbol {:#x}".format(addr), to_string=True)
        func_name = ret.split()[0][:-4]

        # use `got` command to obtain function address
        try:
            ret = gdb.execute("got -q -f {:s} --exact -- {:s}".format(
                GefUtil.quote_gdb_argument(filepath), GefUtil.quote_gdb_argument(func_name),
            ), to_string=True)
            ret = Color.remove_color(ret).splitlines()
            if len(ret) != 1:
                return None
            ret = ret[0]
            got_value = int(ret.split("|")[-1].split()[0], 16)
        except Exception:
            return None

        return got_value

    @staticmethod
    def get_call_destination_function_block(insn):
        # call insn -> destination addr
        addr = ContextCodeCommand.get_branch_addr(insn)
        if addr is None:
            return None
        # the function pointer of Thumb has the LSB
        if is_arm32() or is_arm32_cortex_m():
            addr &= ~1

        # check if addr is PLT or not
        ret = ContextArgumentsCommand.get_got_value(addr)
        if ret:
            # use got value
            addr = ret
            # Even if the GOT is unresolved in Partial RELRO, there is no problem.
            # This is because the subsequent gdb.block_for_pc(addr) returns None.

        # addr -> block
        block = gdb.block_for_pc(addr)
        # the innermost block may be a lexical block or an inlined function at the entry, so use the outermost one
        while block and block.superblock and not block.superblock.is_static:
            block = block.superblock
        if block is None:
            return None
        if not block.function:
            return None

        # e.g., `call 1f` + `1: pop ebx` of i386 PIC code calls the middle of the caller
        # PPC64 (ELFv2) calls the local entry of a function in the same module
        entry = int(block.function.value().address)
        if addr not in (entry, Kernel.get_local_entry(entry)):
            return None

        # the clones of GCC (e.g., sub.constprop.0 and get.isra.0) have the parameters of the original function
        ret = Symbol.lookup_gdb(addr)
        if ret and re.search(r"\.(?:constprop|isra|part)\b", ret[0]):
            return None

        # Go uses its own ABI (e.g., rax, rbx and rcx of amd64), and has the results (e.g., ~r0) as parameters
        if block.function.symtab.filename.endswith(".go"):
            return None
        return block

    @staticmethod
    def get_delay_slot_note(key, delay_slot_insn):
        # the delay slot runs before the callee, so the register used there may not have the argument yet
        if key is None:
            return ""
        if delay_slot_insn is None:
            return ""
        if key.lstrip("$") not in re.findall(r"\w+", " ".join(delay_slot_insn.operands)):
            return ""
        text = "{:s} {:s}".format(delay_slot_insn.mnemonic, ", ".join(delay_slot_insn.operands))
        return " " + Color.colorify("(before the delay slot: {:s})".format(text), "bold yellow")

    def print_arguments_from_symbol(self, block, redirect, delay_slot_insn):
        """If symbols were found, parse them and print the argument adequately."""
        # block.start is the lowest address, which may be the cold part split by GCC
        function_name = "{:#x} <{:s}>".format(int(block.function.value().address), block.function.name)

        # setup iterator
        args_info = [x for x in block if x.is_argument]
        if len(args_info) == len(block.function.type.fields()):
            # new implementation; get args information from the block.
            # we can get both type names and variable names.
            iterator = args_info
            title = "arguments (from block)"

            # special case
            if len(args_info) == 0:
                # Some functions are implemented in assembly (e.g., the string processing functions for speed).
                # Since there is no type information for these arguments, the number of arguments is always 0.
                # Here, if the function is in an assembly source, type information is not used and
                # print_guessed_arguments is forcibly called to display context_args.nb_guessed_arguments arguments.
                if block.function.symtab.filename.endswith((".S", ".s")):
                    self.print_guessed_arguments(function_name, redirect, delay_slot_insn)
                    return
        else:
            # old implementation.
            # we can get type names, but not variable names
            iterator = block.function.type.fields()
            title = "arguments (from fields)"

        # helper function
        def get_type_name(t):
            try:
                pointer_nest = 0
                while t.code == gdb.TYPE_CODE_PTR:
                    pointer_nest += 1
                    t = t.target()
                if not t.name:
                    return None
                return t.name + "*" * pointer_nest
            except Exception:
                return None

        # get each values
        integer_types = (
            gdb.TYPE_CODE_INT, gdb.TYPE_CODE_BOOL, gdb.TYPE_CODE_ENUM,
            gdb.TYPE_CODE_PTR, gdb.TYPE_CODE_REF
        )
        types = [f.type.strip_typedefs() for f in iterator]
        return_type = block.function.type.target().strip_typedefs()
        can_read = return_type.code in integer_types + (gdb.TYPE_CODE_VOID, gdb.TYPE_CODE_FLT)
        can_read = can_read and all(t.code in integer_types and t.sizeof <= runtime.current_arch.ptrsize for t in types)
        args = []
        for i, f in enumerate(iterator):
            # value
            value = "<unavailable: unsupported argument ABI>"
            if can_read:
                try:
                    key, raw_value = runtime.current_arch.get_ith_parameter(i, in_func=False)
                except gdb.MemoryError:
                    # e.g., the arguments on the stack beyond its end
                    key, raw_value = None, None
                    value = "<unavailable: cannot access memory>"
                if raw_value is not None:
                    value = AddressUtil.recursive_dereference_to_string(raw_value)
                    value += self.get_delay_slot_note(key, delay_slot_insn)

            # name
            name = f.name or "var_{:d}".format(i)

            # type name
            typ = get_type_name(f.type)
            if typ is None:
                typ = str(f.type)

            # ok
            args.append("{:s} {:s} = {:s}".format(typ, name, value))

        # output
        ContextCommand.context_title(title, redirect)
        gef_print("{:s} (".format(function_name), redirect=redirect)
        for a in args:
            gef_print("   {:s},".format(a), redirect=redirect)
        gef_print(")", redirect=redirect)
        return

    def print_guessed_arguments(self, function_name, redirect, delay_slot_insn):
        """When no symbol or no type information, print context_args.nb_guessed_arguments arguments."""
        arg_key_color = Config.get_gef_setting("theme.registers_register_name")
        nb_argument = Config.get_gef_setting("context_args.nb_guessed_arguments")

        # get each values
        args = []
        for i in range(nb_argument):
            try:
                key, value = runtime.current_arch.get_ith_parameter(i, in_func=False)
                value = AddressUtil.recursive_dereference_to_string(value)
            except Exception:
                break
            value += self.get_delay_slot_note(key, delay_slot_insn)
            args.append("{:s} = {:s}".format(Color.colorify(key, arg_key_color), value))

        # output
        ContextCommand.context_title("arguments (guessed)", redirect)
        gef_print("{:s} (".format(function_name), redirect=redirect)
        for a in args:
            gef_print("   {:s},".format(a), redirect=redirect)
        gef_print(")", redirect=redirect)
        return

    def context_args(self, redirect):
        if runtime.current_arch is None:
            return

        # get insn
        try:
            insn = get_insn()
        except gdb.MemoryError:
            return
        if insn is None:
            return

        # syscall case
        if runtime.current_arch.is_syscall(insn):
            ContextCommand.context_title("arguments", redirect)
            ContextCommand.execute_command("syscall-args", redirect)
            return

        # non-call case
        if not runtime.current_arch.is_call(insn):
            return

        # i386 calls __kernel_vsyscall (AT_SYSINFO) for syscalls (e.g., `call DWORD PTR gs:0x10`)
        if SyscallArgsCommand.is_vsyscall_call(insn):
            ContextCommand.context_title("arguments", redirect)
            ContextCommand.execute_command("syscall-args", redirect)
            return

        # the delay slot runs before the callee, and may set the arguments
        delay_slot = runtime.current_arch.has_delay_slot
        if is_arc32() or is_arc64():
            delay_slot = insn.mnemonic.endswith(".d") or insn.mnemonic.endswith(".d.nt")
        elif is_mips():
            if insn.mnemonic.endswith("c"):
                # the compact branches of R6 (e.g., `balc` and `jialc`) have no delay slot
                delay_slot = False
        elif is_microblaze():
            # only the branches with `d` (e.g., `brlid` and `bralid`) have the delay slot
            delay_slot = insn.mnemonic.endswith("d")
        if delay_slot:
            delay_slot_insn = get_insn_next()
        else:
            delay_slot_insn = None

        # call case (from symbol)
        block = self.get_call_destination_function_block(insn)
        if block:
            # okay, it has symbols with the parameters of the callee
            self.print_arguments_from_symbol(block, redirect, delay_slot_insn)
            return

        # call case (guessing)
        # no symbols, try extract target address
        addr = ContextCodeCommand.get_branch_addr(insn)
        if addr is not None:
            function_name = Symbol.format(addr, missing="NO_SYMBOL", show_address=True, nocolor=True)
        else:
            # failed, use raw operands
            function_name = " ".join(insn.operands)
            if not function_name:
                # e.g., `bctrl` of PPC
                function_name = insn.mnemonic
        self.print_guessed_arguments(function_name, redirect, delay_slot_insn)
        return

    @parse_args
    def do_invoke(self, args):
        redirect = ContextCommand.get_redirect("args", args.ignore_redirect)
        try:
            self.context_args(redirect)
        except Exception as e:
            ContextCommand.report_error(e, redirect)
        return

@register_command
class ContextSourceCommand(GenericCommand):
    """Context internal command to display source."""

    _cmdline_ = "context-source"
    _category_ = "01-a. Debugging Support - Context"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("nb_lines", metavar="NB_LINES", nargs="?", type=AddressUtil.parse_address,
                        help="temporarily overrides context_source.nb_lines.")
    parser.add_argument("-i", "--ignore-redirect", action="store_true", help="ignore redirect settings.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__()
        self.add_setting("redirect", "", "The target tty name to redirect `context source` to")
        self.add_setting("show_source_code_variable_values", True, "Show extra PC context info in the source code")
        self.add_setting("nb_lines", 6, "Number of source lines shown before and after the current line")
        return

    # Reading the whole file on every step dominates this pane when the source is large.
    # Only the last file is kept because stepping stays in one file.
    cached_source = None # (file identity, lines)

    def get_source_lines(self, fpath):
        stat = os.stat(fpath)
        identity = (fpath, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
        cached = ContextSourceCommand.cached_source
        if cached is not None and cached[0] == identity:
            return cached[1]
        # do not depend on the locale (e.g., LC_ALL=C), and an undecodable byte must not drop the whole pane
        with open(fpath, "r", encoding="utf-8", errors="backslashreplace") as f:
            lines = [x.rstrip() for x in f.readlines()]
        ContextSourceCommand.cached_source = (identity, lines)
        return lines

    def get_source_breakpoints(self):
        breakpoints = gdb.breakpoints()
        if not breakpoints:
            return []
        bp_locations = set()
        for b in breakpoints:
            # gdb.decode_line returns the line before the prologue, so do not use it even for old gdb
            locations = [gdb.find_pc_line(x) for x in GefUtil.get_breakpoint_addresses(b)]
            for sal in locations:
                if sal.symtab and sal.line:
                    bp_locations.add((os.path.realpath(sal.symtab.fullname()), sal.line))
        return bp_locations

    def line_has_breakpoint(self, file_name, line_number, bp_locations):
        if not bp_locations:
            return False
        return (os.path.realpath(file_name), line_number) in bp_locations

    def get_pc_context_info(self, frame, line):
        # gdb.block_for_pc(pc) gives the inlined block even when gdb shows the caller, which cannot evaluate it
        try:
            current_block = frame.block()
        except RuntimeError:
            return []

        if not current_block or not current_block.is_valid():
            return []

        m = []
        seen_symbol = set()
        while current_block and not current_block.is_static:
            for sym in current_block:
                if sym.is_function:
                    continue
                if re.search(r"\b{}\b".format(re.escape(sym.name)), line):
                    try:
                        val = gdb.parse_and_eval(sym.name)
                    except gdb.error:
                        continue
                    # e.g., size_t, uint32_t
                    type_code = val.type.strip_typedefs().code
                    if type_code in (gdb.TYPE_CODE_PTR, gdb.TYPE_CODE_ARRAY):
                        if val.address is None:
                            continue
                        addr = int(val.address)
                        val = AddressUtil.recursive_dereference_to_string(addr)
                    elif type_code == gdb.TYPE_CODE_INT:
                        try:
                            val = hex(int(val))
                        except gdb.error:
                            continue
                    else:
                        continue

                    if sym.name not in seen_symbol:
                        seen_symbol.add(sym.name)
                        msg = "{} = {}".format(Color.yellowify(sym.name), val)
                        m.append(msg)
            current_block = current_block.superblock
        return m

    def context_source(self, redirect):
        if runtime.current_arch is None:
            return

        try:
            # gdb.find_pc_line(runtime.current_arch.pc) differs from gdb after `up` (no pc-1) and at the call site of inline functions
            frame = gdb.selected_frame()
            symtabline = frame.find_sal()
            symtab = symtabline.symtab
            line_num = symtabline.line - 1 # we subtract one because line number returned by gdb start at 1
            if not symtab.is_valid():
                return
            fpath = symtab.fullname()
            lines = self.get_source_lines(fpath)
        except Exception:
            return

        ContextCommand.context_title(
            "source: {}+{}".format(os.path.normpath(symtab.filename), line_num + 1), redirect,
        )

        if self.args.nb_lines is not None:
            nb_lines = self.args.nb_lines
        else:
            nb_lines = Config.get_gef_setting("context_source.nb_lines")
        if nb_lines < 1:
            err("context_source.nb_lines must be positive", redirect=redirect)
            return
        past_lines_color = Config.get_gef_setting("theme.context_code_past")
        cur_line_color = Config.get_gef_setting("theme.source_current_line")
        future_lines_color = Config.get_gef_setting("theme.context_code_future")
        show_extra_info = Config.get_gef_setting("context_source.show_source_code_variable_values")

        bp_locations = self.get_source_breakpoints()

        # clip the range first, since a huge NB_LINES would spin on the lines outside the file
        for i in range(max(0, line_num - nb_lines + 1), min(len(lines), line_num + nb_lines)):
            if self.line_has_breakpoint(fpath, i + 1, bp_locations):
                bp_prefix = Color.redify("*")
            else:
                bp_prefix = " "

            if i < line_num:
                past_line = "{:4d}   {:s}".format(i + 1, lines[i])
                past_line = Color.colorify(past_line, past_lines_color)
                gef_print("{:1s}{:2s}{:s}".format(bp_prefix, "", past_line), redirect=redirect)

            elif i == line_num:
                prefix = "{:1s}->{:4d}   ".format(bp_prefix, i + 1)
                leading = len(lines[i]) - len(lines[i].lstrip())
                # the prefix may have the color of `*`, and the source may be indented with tabs
                indent = " " * len(Color.remove_color(prefix)) + lines[i][:leading]
                if show_extra_info:
                    extra_info = self.get_pc_context_info(frame, lines[i])
                    for ext in extra_info:
                        gef_print("{}// {}".format(indent, ext), redirect=redirect)
                gef_print(Color.colorify("{}{:s}".format(prefix, lines[i]), cur_line_color), redirect=redirect)

            elif i > line_num:
                future_line = "{:4d}   {:s}".format(i + 1, lines[i])
                future_line = Color.colorify(future_line, future_lines_color)
                gef_print("{:1s}{:2s}{:s}".format(bp_prefix, "", future_line), redirect=redirect)
        return

    @parse_args
    def do_invoke(self, args):
        redirect = ContextCommand.get_redirect("source", args.ignore_redirect)
        try:
            self.context_source(redirect)
        except Exception as e:
            ContextCommand.report_error(e, redirect)
        return



@register_command
class ContextMemoryWatchCommand(GenericCommand):
    """Context internal command to display the watched memory."""

    _cmdline_ = "context-mem-watch"
    _category_ = "01-a. Debugging Support - Context"
    _aliases_ = ["context-mem_watch"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-i", "--ignore-redirect", action="store_true", help="ignore redirect settings.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__()
        self.add_setting("redirect", "", "The target tty name to redirect `context mem_watch` to")
        return

    def context_memory_watch(self, redirect):
        from gef.commands.debugging.other import MemoryWatchCommand

        if runtime.current_arch is None:
            return

        for address, opt in sorted(MemoryWatchCommand.mem_watches.items()):
            count, fmt = opt[0:2]
            ContextCommand.context_title("memory:{:#x}".format(address), redirect)
            if fmt == "pointers":
                cmd = "dereference {:#x} {:d} --no-pager".format(address, count)
            else:
                cmd = "hexdump {:s} {:#x} {:d} --no-pager".format(fmt, address, count)
            ContextCommand.execute_command(cmd, redirect)
        return

    @parse_args
    def do_invoke(self, args):
        redirect = ContextCommand.get_redirect("mem_watch", args.ignore_redirect)
        try:
            self.context_memory_watch(redirect)
        except Exception as e:
            ContextCommand.report_error(e, redirect)
        return

@register_command
class ContextTraceCommand(GenericCommand):
    """Context internal command to display backtrace."""

    _cmdline_ = "context-trace"
    _category_ = "01-a. Debugging Support - Context"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("nb_lines", metavar="NB_LINES", nargs="?", type=AddressUtil.parse_address,
                        help="temporarily overrides context_trace.nb_lines.")
    parser.add_argument("-i", "--ignore-redirect", action="store_true", help="ignore redirect settings.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__()
        self.add_setting("redirect", "", "The target tty name to redirect `context trace` to")
        self.add_setting("nb_lines", 10, "Number of lines in the backtrace pane")
        self.add_setting("nb_lines_before", 2, "Number of lines in the backtrace pane before the selected frame")
        return

    def context_trace(self, redirect):
        ContextCommand.context_title("trace", redirect)

        if self.args.nb_lines is not None:
            nb_lines = self.args.nb_lines
        else:
            nb_lines = Config.get_gef_setting("context_trace.nb_lines")
        if nb_lines <= 0:
            return

        try:
            orig_frame = gdb.selected_frame()
            current_frame = gdb.newest_frame()
        except gdb.error:
            # gdb.selected_frame() may error for unknown reasons (often during kernel startup).
            err("Failed to get frame information", redirect=redirect)
            return

        frames = []
        while current_frame:
            frames.append(current_frame)
            if current_frame == orig_frame:
                break
            current_frame = current_frame.older()

        if current_frame is None:
            current_frame = orig_frame
            level = GefUtil.get_frame_level(orig_frame)
            if level is None:
                level = 0
        else:
            nb_lines_before = min(max(Config.get_gef_setting("context_trace.nb_lines_before"), 0), nb_lines - 1)
            level = max(len(frames) - nb_lines_before - 1, 0)
            current_frame = frames[level]

        try:
            while current_frame and nb_lines:
                if not current_frame.is_valid():
                    break

                # address and symbol
                pc = current_frame.pc()
                if is_x86_16():
                    # real2phys reads $cs of the selected frame. Do not select it otherwise,
                    # since gdb switches `set language auto` to the language of the frame.
                    current_frame.select()
                    pc = runtime.current_arch.real2phys("$cs", pc)
                # A caller frame has the return address, which is out of the function after a call of a noreturn function.
                # So use the address in the call like get_frame_address_in_block of gdb, except under a signal frame.
                lookup_pc = pc
                newer_frame = current_frame.newer()
                while newer_frame and newer_frame.type() == gdb.INLINE_FRAME:
                    newer_frame = newer_frame.newer()
                if newer_frame and newer_frame.type() not in (gdb.SIGTRAMP_FRAME, gdb.DUMMY_FRAME):
                    lookup_pc = pc - 1
                if lookup_pc == pc:
                    symbol = Symbol.format(pc, missing="NO_SYMBOL")
                else:
                    ret = Symbol.lookup(lookup_pc)
                    if ret is None:
                        symbol = "<NO_SYMBOL>"
                    else:
                        name, offset = ret
                        symbol = "<{:s}+{:#x}>".format(Instruction.smartify_text(name), offset + 1)
                if is_x86_16():
                    # the linear address is wider than the 16-bit pointer
                    address = AddressUtil.format_address(pc, memalign_size=2.5)
                else:
                    address = ProcessMap.lookup(pc)
                location = "{!s} {:s}".format(address, symbol)

                # frame name
                """
                Frame names (=current_frame.name()) and symbols (=Symbol.format(current_frame.pc()))
                usually match, but sometimes they don't. This is an example.

                gef> bt
                #0  __futex_abstimed_wait_common64
                #1  __futex_abstimed_wait_common
                #2  __GI___futex_abstimed_wait_cancelable64
                #3  0x00007f0635e93f1b in __pthread_cond_wait_common
                #4  ___pthread_cond_timedwait64

                gef> context trace
                [*#0] 0x7f0635e9119d <__futex_abstimed_wait_cancelable64+0xed>
                [ #1] 0x7f0635e9119d <__futex_abstimed_wait_cancelable64+0xed>
                [ #2] 0x7f0635e9119d <__futex_abstimed_wait_cancelable64+0xed>
                [ #3] 0x7f0635e93f1b <pthread_cond_timedwait+0x23b>
                [ #4] 0x7f0635e93f1b <pthread_cond_timedwait+0x23b>

                This likely occurs when each symbol exists but is inlined into a single function by optimization.
                Therefore, the frame name is also displayed if it differs.
                """
                try:
                    ret = Symbol.lookup_gdb(lookup_pc)
                    current_frame_name = current_frame.name()
                    if ret is None or current_frame_name is None:
                        frame_name = None
                    elif ret[0] == current_frame_name:
                        frame_name = None
                    elif re.match(r"(?:.* )?{:s}\(".format(re.escape(current_frame_name)), ret[0]):
                        # C++ frame names have no parameters (e.g., ns::f of `ns::f(int)`, ns::g<int> of `int ns::g<int>(int)`)
                        frame_name = None
                    else:
                        frame_name = Instruction.smartify_text(current_frame_name)
                except (ValueError, gdb.error):
                    frame_name = None

                # current index coloring
                if current_frame == orig_frame:
                    idx = Color.colorify("#{:d}".format(level), "bold green")
                    current_frame_symbol = "*"
                else:
                    idx = Color.colorify("#{:d}".format(level), "bold magenta")
                    current_frame_symbol = " "

                # print
                if frame_name:
                    frame_name = Color.colorify(frame_name, "bold yellow")
                    gef_print("[{:s}{:s}] {:s} (frame name: {:s})".format(
                        current_frame_symbol, idx, location, frame_name,
                    ), redirect=redirect)
                else:
                    gef_print("[{:s}{:s}] {:s}".format(current_frame_symbol, idx, location), redirect=redirect)

                # go next frame
                try:
                    current_frame = current_frame.older()
                except gdb.error:
                    break
                level += 1
                nb_lines -= 1

            if nb_lines == 0:
                if current_frame:
                    gef_print("[...]", redirect=redirect)

        finally:
            try:
                orig_frame.select()
            except gdb.error:
                pass
        return

    @parse_args
    def do_invoke(self, args):
        redirect = ContextCommand.get_redirect("trace", args.ignore_redirect)
        try:
            self.context_trace(redirect)
        except Exception as e:
            ContextCommand.report_error(e, redirect)
        return

@register_command
class ContextThreadsCommand(GenericCommand):
    """Context internal command to display threads."""

    _cmdline_ = "context-threads"
    _category_ = "01-a. Debugging Support - Context"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("nb_lines", metavar="NB_LINES", nargs="?", type=AddressUtil.parse_address,
                        help="temporarily overrides context_threads.nb_lines.")
    parser.add_argument("-i", "--ignore-redirect", action="store_true", help="ignore redirect settings.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__()
        self.add_setting("redirect", "", "The target tty name to redirect `context threads` to")
        self.add_setting("nb_lines", 4, "Number of lines in the threads pane (-1: infinity)")
        return

    def context_threads(self, redirect):
        if self.args.nb_lines is not None:
            nb_lines = self.args.nb_lines
        else:
            nb_lines = Config.get_gef_setting("context_threads.nb_lines")

        # get all threads
        threads = gdb.selected_inferior().threads()
        # Note that the order of the list returned by gdb.selected_inferior().threads()
        # may differ depending on the version of gdb.
        threads = sorted(threads, key=lambda t: t.num)

        # title
        if nb_lines < 0:
            shown_threads = len(threads)
        else:
            shown_threads = nb_lines
        if shown_threads < len(threads):
            ContextCommand.context_title(
                "threads (shown:{:d} / all:{:d})".format(shown_threads, len(threads)), redirect,
            )
        else:
            ContextCommand.context_title("threads", redirect)

        # check max threads
        if nb_lines == 0:
            return
        if nb_lines > 0:
            # bring selected thread to the top
            try:
                selected_thread = gdb.selected_thread()
            except SystemError:
                # the selected thread has terminated (e.g., `call (void)pthread_exit(0)`)
                selected_thread = None
            for i, t in enumerate(threads):
                if selected_thread is not None and t.num == selected_thread.num:
                    threads = [threads[i]] + threads[:i] + threads[i + 1:]
                    break
            # cut off
            threads = threads[:nb_lines]
            # re-sort
            threads = sorted(threads, key=lambda t: t.num)

        if not threads:
            err("No thread selected", redirect)
            return

        with ContextManager.selected_thread() as selected_thread:
            # walk threads
            lines = []
            for thread in threads:
                # selected, tid
                tid = str(thread.ptid[1] or thread.ptid[2] or "???")
                marker = " "
                color = "bold magenta"
                if thread == selected_thread:
                    marker = "*"
                    color = "bold green"
                line = "[{:s}{:s}] ".format(marker, Color.colorify("Thread Id:{:d}, tid:{:s}".format(thread.num, tid), color))

                # name
                try:
                    thread_name = thread.name
                except UnicodeDecodeError:
                    thread_name = None
                    if not is_remote_debug():
                        try:
                            path = "/proc/{:d}/task/{:d}/comm".format(Pid.get_pid(), thread.ptid[1])
                            thread_name = open(path, errors="backslashreplace").read().rstrip("\n")
                        except OSError:
                            pass
                if thread_name:
                    line += 'Name: "{:s}", '.format(thread_name)

                # status
                if thread.is_running():
                    line += Color.colorify("running", "bold green")
                elif thread.is_exited():
                    line += Color.colorify("exited", "bold yellow")
                elif thread.is_stopped():
                    line += Color.colorify("stopped", "bold red")
                    # the terminated thread cannot be selected again after switching to another
                    if selected_thread is None:
                        lines.append([thread.num, line])
                        continue
                    # switch test
                    try:
                        thread.switch()
                    except Exception:
                        line += " - Failed to switch to this thread"
                        gef_print(line, redirect=redirect)
                        continue
                    # get pc
                    try:
                        # switching to the selected thread keeps the frame selected by `up`
                        frame = gdb.newest_frame()
                        frame.select()
                        pc = frame.pc()
                    except gdb.error:
                        # gdb.newest_frame() may error for unknown reasons (often during kernel startup).
                        # if failed, print thread information without frame (but with $pc).
                        pc = get_register("$pc")
                    if is_x86_16():
                        # the pc of the frame is IP without CS, and the linear address is wider than the 16-bit pointer
                        pc = runtime.current_arch.pc
                        address = AddressUtil.format_address(pc, memalign_size=2.5)
                    else:
                        address = ProcessMap.lookup(pc)
                    # make reason
                    line += " at {!s} {:s}".format(address, Symbol.format(pc, missing="NO_SYMBOL"))
                    stop = GefUtil.get_stop_reason()
                    if stop:
                        reason = stop["reason"]
                    else:
                        reason = "STOPPED"
                    line += ", reason: {:s}".format(Color.colorify(reason, "bold magenta"))

                lines.append([thread.num, line])

            # print
            for _, line in sorted(lines):
                gef_print(line, redirect=redirect)

        return

    @parse_args
    def do_invoke(self, args):
        redirect = ContextCommand.get_redirect("threads", args.ignore_redirect)
        try:
            self.context_threads(redirect)
        except Exception as e:
            ContextCommand.report_error(e, redirect)
        return

@register_command
class ContextExtraCommand(GenericCommand):
    """Context internal command to display extra information or execute user commands."""

    _cmdline_ = "context-extra"
    _category_ = "01-a. Debugging Support - Context"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-i", "--ignore-redirect", action="store_true", help="ignore redirect settings.")
    _syntax_ = parser.format_help()

    context_messages = []
    context_extra_commands = []
    running = False

    def __init__(self):
        super().__init__()
        self.add_setting("redirect", "", "The target tty name to redirect `context extra` to")
        return

    @staticmethod
    def push_context_message(level, message):
        """Push the message to be displayed each time the context is invoked until the inferior resumes or exits."""
        if level not in ("error", "warn", "ok", "info"):
            err("Invalid level '{}', discarding message".format(level))
            return
        ContextExtraCommand.context_messages.append((level, message))
        return

    @staticmethod
    def empty_extra_messages(_event):
        ContextExtraCommand.context_messages = []
        return

    def context_extra(self, redirect):
        if not self.context_messages and not self.context_extra_commands:
            return

        ContextCommand.context_title("extra", redirect)

        for level, text in self.context_messages:
            if level == "error":
                err(text, redirect=redirect)
            elif level == "warn":
                warn(text, redirect=redirect)
            elif level == "ok":
                ok(text, redirect=redirect)
            elif level == "info":
                info(text, redirect=redirect)

        if ContextExtraCommand.running:
            # like the hooks of GDB, a command that shows the context again (e.g., `context`, `stepi`) does not
            # run the commands again
            return

        _, tty_columns = GefUtil.get_terminal_size(redirect=redirect)
        line_color = Config.get_gef_setting("theme.context_title_line")
        msg_color = Config.get_gef_setting("theme.context_title_message")
        ContextExtraCommand.running = True
        try:
            for command in self.context_extra_commands:
                gef_print(titlify(command, color=line_color, msg_color=msg_color, cols=tty_columns), redirect=redirect)
                try:
                    # the pager runs at each stop, and in the terminal of gdb even with redirect
                    with ContextManager.config("gef.always_no_pager", True):
                        ContextCommand.execute_command(command, redirect)
                except Exception as e:
                    ContextCommand.report_error(e, redirect)
        finally:
            ContextExtraCommand.running = False
        return

    @parse_args
    def do_invoke(self, args):
        redirect = ContextCommand.get_redirect("extra", args.ignore_redirect)
        try:
            self.context_extra(redirect)
        except Exception as e:
            ContextCommand.report_error(e, redirect)
        return

@register_command
class DereferenceCommand(GenericCommand):
    """Dereference recursively from an address and display information."""

    _cmdline_ = "dereference"
    _category_ = "01-a. Debugging Support - Context"
    _repeat_ = True
    _aliases_ = ["telescope"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", nargs="?", type=AddressUtil.parse_address,
                        help="the memory address to dump. (default: current_arch.sp)")
    parser.add_argument("nb_lines", metavar="NB_LINES", nargs="?", type=AddressUtil.parse_address,
                        help="the count of lines.")
    parser.add_argument("-a", "--is-addr", action="store_true",
                        help="display only valid addresses.")
    parser.add_argument("-A", "--is-not-addr", action="store_true",
                        help="display only invalid addresses.")
    parser.add_argument("-P", "--perm", type=str,
                        help="display only specified permission.")
    parser.add_argument("-z", "--is-zero", action="store_true",
                        help="display only zero values.")
    parser.add_argument("-Z", "--is-not-zero", action="store_true",
                        help="display only non-zero values.")
    parser.add_argument("-m", "--mask-hits", nargs="+", action="append", type=AddressUtil.parse_address,
                        metavar=("MASK", "VALUE"), help="display only mask hits.")
    parser.add_argument("-M", "--no-mask-hits", nargs="+", action="append", type=AddressUtil.parse_address,
                        metavar=("MASK", "VALUE"), help="display only mask non-hits.")
    parser.add_argument("-t", "--tag", nargs=2, action="append", metavar=("IDX", "TAG"),
                        help="display with tags.")
    parser.add_argument("-T", "--tag-offset", type=AddressUtil.parse_address, default=0,
                        help="the index offset for manual tags.")
    parser.add_argument("-v", "--variables", action="store_true",
                        help="tag the addresses of arguments and local variables in the selected frame.")
    parser.add_argument("-r", "--reverse", action="store_true",
                        help="display in reverse order line by line.")
    parser.add_argument("-f", "--frame-split", action="store_true",
                        help="display with frame split lines (heuristics).")
    parser.add_argument("-u", "--uniq", action="store_true",
                        help="display with uniq.")
    parser.add_argument("-i", "--interval", type=AddressUtil.parse_address, default=1,
                        help="the interval of the lines to display.")
    parser.add_argument("-d", "--depth", type=AddressUtil.parse_address, default=1,
                        help="depth of recursion. (default: %(default)s)")
    parser.add_argument("-D", "--depth-nb-lines", type=AddressUtil.parse_address, default=4,
                        help="NB_LINES of each recursion. (default: %(default)s)")
    parser.add_argument("-p", "--phys", action="store_true",
                        help="treat LOCATION as a physical address (qemu-system, vmware and kgdb only).")
    parser.add_argument("-l", "--list-head", action="store_true",
                        help="tag the elements that look like list_head.")
    parser.add_argument("-s", "--slab-contains", action="store_true",
                        help="display slab_cache name if available.")
    parser.add_argument("-S", "--slab-contains-unaligned", action="store_true",
                        help="display slab_cache name (allow unaligned) if available.")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="do not display other than addresses and values.")
    parser.add_argument("-Q", "--quiet-offset", action="store_true",
                        help="do not display offset and index values.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}                         # dereference $sp 64",
        "{0:s} $sp 20                  # specify location and number of elements to display",
        "{0:s} $sp -20                 # display memory backwards",
        "{0:s} --reverse $sp 20        # display in reverse order",
        "{0:s} --depth 2 $sp 20        # display recursively if valid aligned address",
        "{0:s} --is-addr $sp 20        # display elements which are valid addresses",
        "{0:s} --slab-contains $sp 20  # with slab-contains result (available under qemu-system, vmware and kgdb)",
        "{0:s} --tag 0 next $sp 20     # with tags",
        "{0:s} -v $sp 20               # with variable tags",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Use blacklist feature if reading the address causes process crash.",
        'e.g., `gef config dereference.blacklist "[ [0xffffffffc9000000, 0xffffffffc9001000], ]"`',
        "then `gef save`.",
        "The memory cache reads the whole 4KB block around an address, so specify page aligned ranges,",
        "or use `gef config gef.disable_memory_cache True`.",
    ])

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        self.add_setting("max_recursion", 4, "Maximum level of pointer recursion")
        self.add_setting("blacklist", "[]",
                         'Dereference black list address ranges (e.g., "[[from1, to1], [from2, to2]]")')
        self.add_setting("nb_lines", 64, "Number of lines to display")
        self.add_setting("no_pager", False,
                         "Always enable --no-pager option for this telescope command only")
        return

    @staticmethod
    @Cache.cache_until_next(per_cpu=True) # `thread N` does not reset the caches
    def get_frame_pcs():
        frames = []
        try:
            frame = gdb.newest_frame()
            no_ret_addr = [0, 0xffff_ffff, 0xffff_ffff_ffff_ffff]
            while frame:
                # an inlined frame has the same pc as the frame it is inlined in
                if frame.type() == gdb.INLINE_FRAME:
                    frame = frame.older()
                    continue
                pc = frame.pc()
                if pc in no_ret_addr:
                    break
                # The frames of a recursion have the same pc, so do not stop at it.
                # gdb itself stops a corrupted stack repeating a frame by its frame id, so this is only a limit.
                if len(frames) >= 0x100:
                    break
                frames.append(pc)
                frame = frame.older()
        except gdb.error:
            pass
        return frames

    @staticmethod
    def get_retaddr_index(value):
        """Return the index of the frame whose pc is the return address `value`, or None."""
        # frame.pc() of gdb drops the Thumb bit of ARM and the privilege level of HPPA, and is %i7+8 for SPARC
        if is_arm32() or is_arm32_cortex_m():
            return_address = value & ~1
        elif is_hppa32():
            return_address = value & ~3
        elif is_sparc():
            return_address = value + 8
        else:
            return_address = value
        for i, frame_pc in enumerate(DereferenceCommand.get_frame_pcs()):
            if not is_valid_addr(frame_pc):
                continue
            if return_address == frame_pc:
                return i
        return None

    @staticmethod
    @Cache.cache_this_session
    def get_target_registers():
        regs = []
        for reg in runtime.current_arch.all_registers:
            # skip if not general registers
            if runtime.current_arch.flag_register == reg:
                continue
            if runtime.current_arch.special_registers and reg in runtime.current_arch.special_registers:
                continue
            regs.append(reg)
        return regs

    @staticmethod
    def get_target_registers_value():

        # `thread N`, `frame N` and `up` do not reset the caches, so the selected thread and frame are in the key
        @Cache.cache_until_next(per_cpu=True)
        def get_registers_value(frame_level): # frame_level is only for the cache key
            regs = []
            for regname in DereferenceCommand.get_target_registers():
                regvalue = get_register(regname)
                if regvalue is None:
                    continue
                if regvalue == 0: # too noisy, so skip
                    continue
                # $sp and $fp of SPARC64 are the stack minus BIAS, like the stack pane that adds BIAS
                if is_sparc64() and regname in ("$sp", "$fp"):
                    if regvalue & 1:
                        regvalue += 0x7ff
                regs.append((regname, regvalue))
            # the stack of x86_16 is at the linear address of $ss:$sp, not at the offset in $esp
            if is_x86_16():
                for regname, (seg, reg) in runtime.current_arch.seg_extended_registers.items():
                    try:
                        regvalue = runtime.current_arch.real2phys(seg, reg)
                    except gdb.error:
                        continue
                    if regvalue == 0: # too noisy, so skip
                        continue
                    regs.append((regname, regvalue))
            return regs

        try:
            frame_level = GefUtil.get_frame_level(gdb.selected_frame())
        except gdb.error:
            frame_level = None
        return get_registers_value(frame_level)

    @staticmethod
    def pprint_dereferenced(addr, idx, tag=None, phys=False, quiet=False, quiet_offset=False):
        """Format and display a single dereferenced memory entry, including pointer
        chains and optional annotations such as retaddr, canary, cookie, or registers.
        """
        from gef.commands.process.security import CanaryCommand, PtrDemangleCommand

        base_address_color = Config.get_gef_setting("theme.dereference_base_address")
        registers_color = Config.get_gef_setting("theme.dereference_register_value")
        memalign = runtime.current_arch.ptrsize
        offset = idx * memalign

        # used as first element
        if is_x86_16():
            memalign_size = 2.5
        else:
            memalign_size = None

        current_address = AddressUtil.normalize_address(addr + offset, memalign_size=memalign_size)

        addrs, error = AddressUtil.recursive_dereference(current_address, phys=phys)
        if len(addrs) == 1 and not error: # cannot access this area
            raise gdb.MemoryError("Cannot access memory at address {:#x}".format(current_address))

        # create address link list
        link = AddressUtil.recursive_dereference_to_string(
            current_address, skip_idx=1, phys=phys, quiet=quiet,
        )

        # create line of one entry
        addr_formatted = AddressUtil.format_address(addrs[0], memalign_size=memalign_size)
        addr_colored = Color.colorify(addr_formatted, base_address_color)
        if quiet_offset:
            line = "{:s}: ".format(addr_colored)
        else:
            line = "{:s}|{:+#07x}|{:+04d}: ".format(addr_colored, offset, idx)
        if tag:
            line += "{:s}: ".format(tag)
        line += "{:{:d}s}".format(link, memalign * 2 + 2)

        if len(addrs) == 1:
            return line

        if quiet:
            return line

        # add extra info (retaddr, canary, cookie, register)
        extra = []
        current_address_value = addrs[1]

        # retaddr info
        retaddr_index = DereferenceCommand.get_retaddr_index(current_address_value)
        if retaddr_index is not None:
            extra.append("retaddr[{:d}]".format(retaddr_index))

        # canary info
        if not is_qemu_system() and not is_vmware() and not is_kgdb():
            res = CanaryCommand.gef_read_canary()
            if res:
                canary, _ = res
                if canary != 0: # when Golang binary, canary is 0
                    if current_address_value == canary:
                        extra.append("canary")

        # mangle cookie
        if not is_qemu_system() and not is_vmware() and not is_kgdb():
            res = PtrDemangleCommand.get_cookie()
            if res:
                cookie = res
                if cookie != 0:
                    if current_address_value == cookie:
                        extra.append("PTR_MANGLE cookie")

        # register info
        if not phys:
            # for the physical address, 0x0 may be valid,
            # which tends to clutter the result, so skip
            # (an address in the blacklist must not be read even to check it)
            if not AddressUtil.is_in_dereference_blacklist(current_address_value) and is_valid_addr(current_address_value):
                for regname, regvalue in DereferenceCommand.get_target_registers_value():
                    if current_address_value == regvalue:
                        extra.append(regname)

        # add extra to end of line
        if extra:
            extra_str = "  <-  {:s}".format(", ".join(extra))
            line += Color.colorify(extra_str, registers_color)
        return line

    def check_variables(self, start_address, from_idx, to_idx, step):
        try:
            frame = gdb.selected_frame()
            block = frame.block()
        except (gdb.error, RuntimeError):
            return

        indices = range(from_idx, to_idx, step)
        while block is not None and not block.is_static and not block.is_global:
            for symbol in block:
                if not (symbol.is_argument or symbol.is_variable) or not symbol.name:
                    continue
                try:
                    address = frame.read_var(symbol).address
                    if address is None:
                        continue
                    offset = int(address) - start_address
                except (gdb.error, RuntimeError):
                    continue
                idx, offset_in_row = divmod(offset, runtime.current_arch.ptrsize)
                if idx not in indices:
                    continue
                tag = Color.boldify(symbol.name)
                variable_type = symbol.type
                if variable_type is not None:
                    type_name = re.sub(r"\bunsigned ", "u", str(variable_type))
                    tag = "{:s} {:s}".format(type_name, tag)
                if offset_in_row:
                    tag = "+{:#x} {:s}".format(offset_in_row, tag)
                if idx in self.tags_dict:
                    tag = "{:s}, {:s}".format(self.tags_dict[idx], tag)
                self.tags_dict[idx] = tag
                self.max_tag_width = max(self.max_tag_width, len(Color.remove_color(tag)))
            if block.function is not None:
                break
            block = block.superblock
        return

    def check_list_head(self, start_address, from_idx, to_idx, step):
        for idx in range(from_idx, to_idx, step):
            current_address = start_address + idx * runtime.current_arch.ptrsize
            if is_double_link_list(current_address):
                # next
                tag = self.tags_dict.get(idx + 0, "")
                if tag:
                    tag += ", "
                tag += Color.colorify("list_head.next", "bold magenta")
                self.tags_dict[idx + 0] = tag
                self.max_tag_width = max(self.max_tag_width, len(Color.remove_color(tag)))

                # prev
                tag = self.tags_dict.get(idx + 1, "")
                if tag:
                    tag += ", "
                tag += Color.colorify("list_head.prev", "bold magenta")
                self.tags_dict[idx + 1] = tag
                self.max_tag_width = max(self.max_tag_width, len(Color.remove_color(tag)))
        return

    def check_slab_contains(self, start_address, from_idx, to_idx, step):
        for idx in range(from_idx, to_idx, step):
            current_address = start_address + idx * runtime.current_arch.ptrsize
            if not is_valid_addr(current_address):
                continue
            v = read_int_from_memory(current_address)
            obj = Kernel.get_slab_object(v, allow_unaligned=self.args.slab_contains_unaligned)
            if obj:
                tag = self.tags_dict.get(idx, "")
                if tag:
                    tag += ", "
                tag += obj["name"]
                if obj["offset"]:
                    tag += "(unaligned)"
                self.tags_dict[idx] = tag
                self.max_tag_width = max(self.max_tag_width, len(Color.remove_color(tag)))
        return

    def dereference_line_by_line(self, start_address, from_idx, to_idx, step):
        if self.args.variables:
            self.check_variables(start_address, from_idx, to_idx, step)

        if self.args.list_head:
            self.check_list_head(start_address, from_idx, to_idx, step)

        if self.args.slab_contains or self.args.slab_contains_unaligned:
            self.check_slab_contains(start_address, from_idx, to_idx, step)

        has_tag = bool(self.tags_dict)

        out = []
        last_value = None
        for idx in range(from_idx, to_idx, step):
            current_address = start_address + idx * runtime.current_arch.ptrsize
            # the filters do not read an address in the blacklist (of virtual addresses), and its line shows the error
            blacklisted = not self.args.phys and AddressUtil.is_in_dereference_blacklist(current_address)
            try:
                if not blacklisted:
                    # valid address filtering
                    if self.args.is_addr:
                        v = self.read_int_from_memory(current_address)
                        if not is_valid_addr(v):
                            continue

                    # invalid address filtering
                    if self.args.is_not_addr:
                        v = self.read_int_from_memory(current_address)
                        if is_valid_addr(v):
                            continue

                    # zero filtering
                    if self.args.is_zero:
                        v = self.read_int_from_memory(current_address)
                        if v != 0:
                            continue

                    # non-zero filtering
                    if self.args.is_not_zero:
                        v = self.read_int_from_memory(current_address)
                        if v == 0:
                            continue

                    # mask hits filtering
                    if self.args.mask_hits is not None:
                        v = self.read_int_from_memory(current_address)
                        hit = False
                        for m in self.args.mask_hits:
                            masked = v & m[0]
                            if (len(m) == 1 and masked != 0) or (len(m) != 1 and masked in m[1:]):
                                hit = True
                                break
                        if not hit:
                            continue

                    # mask no-hits filtering
                    if self.args.no_mask_hits is not None:
                        v = self.read_int_from_memory(current_address)
                        hit = False
                        for m in self.args.no_mask_hits:
                            masked = v & m[0]
                            if (len(m) == 1 and masked == 0) or (len(m) != 1 and masked not in m[1:]):
                                hit = True
                                break
                        if not hit:
                            continue

                    # permission filtering
                    if self.args.perm is not None:
                        v = self.read_int_from_memory(current_address)
                        try:
                            pm = ProcessMap.lookup(v)
                            if not pm.section.permission.match(self.args.perm):
                                continue
                        except Exception:
                            continue

                    # uniq filtering after the others, which omits the value of the line just before like `*` of hexdump
                    if self.args.uniq:
                        v = self.read_int_from_memory(current_address)
                        if v == last_value:
                            if out == [] or out[-1] != "*":
                                out.append("*")
                            continue
                        last_value = v

                # tags
                if has_tag:
                    tag = self.tags_dict.get(idx, "")
                    padlen = self.max_tag_width - len(Color.remove_color(tag))
                    tag += " " * padlen
                else:
                    tag = None

                # create line
                line = DereferenceCommand.pprint_dereferenced(
                    start_address, idx,
                    tag=tag, phys=self.args.phys, quiet=self.args.quiet, quiet_offset=self.args.quiet_offset,
                )

                # most left registers info
                # a physical address cannot be compared with the virtual values of the registers
                if not self.args.quiet and not self.args.phys:
                    # register info
                    regs_info = []
                    for regname, regvalue in DereferenceCommand.get_target_registers_value():
                        if current_address == regvalue:
                            regs_info.append(regname)
                    if regs_info:
                        regs_info_str = regs_info[0]
                    else:
                        regs_info_str = ""
                    if len(regs_info) > 1:
                        regs_info_ex = "+"
                    else:
                        regs_info_ex = " "
                    line = "{:>{:d}s}{:s} {:s}".format(
                        regs_info_str, runtime.current_arch.get_registers_name_max(), regs_info_ex, line,
                    )

                # add line
                out.append(line)
                line_index = len(out) - 1

                # horizontal line
                # -q does not show retaddr[N] in the line, so compare the value with the frames
                if self.args.frame_split and not blacklisted:
                    v = self.read_int_from_memory(current_address)
                    if DereferenceCommand.get_retaddr_index(v) is not None:
                        out.append(titlify(""))

            except (RuntimeError, gdb.MemoryError):
                # e.g., nop DWORD PTR [rax+rax*1+0x0]
                msg = "Cannot access memory at address {:#x}".format(current_address)
                out.append("{} {}".format(Color.colorify("[!]", "bold red"), msg))
                break

            # multiple level dump
            if self.args.depth - 1 > 0 and not blacklisted:
                v = self.read_int_from_memory(current_address)
                if v % runtime.current_arch.ptrsize == 0 and not AddressUtil.is_in_dereference_blacklist(v) and is_valid_addr(v):
                    args = self.args # backup
                    tags_dict = self.tags_dict
                    max_tag_width = self.max_tag_width
                    reader = self.read_int_from_memory
                    # the nested command is not from tty, which resets repeat_count
                    repeat_count = self.repeat_count
                    flags = ""
                    if self.args.quiet:
                        flags += " --quiet"
                    if self.args.quiet_offset:
                        flags += " --quiet-offset"
                    cmd = "dereference --depth {:d} --depth-nb-lines {:d} --no-pager{:s} {:#x} {:#x}".format(
                        self.args.depth - 1, self.args.depth_nb_lines, flags, v, self.args.depth_nb_lines,
                    )
                    ret = gdb.execute(cmd, to_string=True)
                    self.args = args # revert
                    self.tags_dict = tags_dict
                    self.max_tag_width = max_tag_width
                    self.read_int_from_memory = reader
                    self.repeat_count = repeat_count
                    # the nested lines belong to the line, so that -r keeps them below it
                    for line in ret.splitlines():
                        out[line_index] += "\n      " + line

        if self.args.reverse:
            out.reverse()
        return out

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):

        def read_int_from_physmem(addr):
            mem = read_physmem(addr, runtime.current_arch.ptrsize)
            # read_physmem returns None instead of raising an error
            if mem is None or len(mem) != runtime.current_arch.ptrsize:
                raise gdb.MemoryError("Cannot access memory at address {:#x}".format(addr))
            return GefUtil.get_unpack()(mem)

        slab_contains = args.slab_contains or args.slab_contains_unaligned
        if slab_contains or args.phys:
            if not (is_qemu_system() or is_kgdb() or is_vmware()):
                err("Unsupported gdb mode")
                return

        # -l reads LIST_HEAD by virtual addresses
        if args.phys and (slab_contains or args.variables or args.list_head):
            err("Unsupported option pairs")
            return

        if args.interval <= 0:
            err("Interval must be > 0")
            return
        if args.nb_lines == 0:
            err("NB_LINES must be nonzero")
            return
        if args.depth <= 0:
            err("DEPTH must be positive")
            return
        if args.depth > 1 and args.depth_nb_lines <= 0:
            err("DEPTH_NB_LINES must be positive")
            return

        # perm
        if args.perm:
            if len(args.perm) != 3:
                err("Invalid permission length")
                return
            if args.perm[0] not in "rR-_?":
                err("Invalid permission")
                return
            if args.perm[1] not in "wW-_?":
                err("Invalid permission")
                return
            if args.perm[2] not in "xX-_?":
                err("Invalid permission")
                return

        # tags
        self.tags_dict = {}
        self.max_tag_width = 0
        if args.tag:
            for tag_idx, tag in args.tag:
                try:
                    tag_idx = int(tag_idx, 0) + args.tag_offset
                except ValueError:
                    err("Invalid tag idx")
                    return
                self.tags_dict[tag_idx] = tag
                self.max_tag_width = max(self.max_tag_width, len(tag))

        # read memory function
        if args.phys:
            self.read_int_from_memory = read_int_from_physmem
        else:
            self.read_int_from_memory = read_int_from_memory

        # start address
        if args.location is None:
            start_address = runtime.current_arch.sp
        else:
            start_address = args.location

        # line numbers
        if args.nb_lines is None:
            nb_lines = Config.get_gef_setting("dereference.nb_lines")
            if nb_lines <= 0:
                err("dereference.nb_lines must be positive")
                return
        else:
            nb_lines = args.nb_lines
        from_idx = nb_lines * self.repeat_count
        to_idx = nb_lines * (self.repeat_count + 1)

        if from_idx <= to_idx:
            step = 1 * args.interval
        else:
            step = -1 * args.interval
            if args.depth > 1:
                err("-NB_LINES cannot be used with -d DEPTH")
                return

        # doit
        out = self.dereference_line_by_line(start_address, from_idx, to_idx, step)

        # Because there is a special configuration, the BufferingOutput class is not inherited
        no_pager = args.no_pager | Config.get_gef_setting("dereference.no_pager")
        gef_print("\n".join(out), less=not no_pager)
        return

@register_command
class SyscallArgsCommand(GenericCommand):
    """Get the syscall name and arguments based on the register values in the current state."""

    _cmdline_ = "syscall-args"
    _category_ = "01-a. Debugging Support - Context"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("nr", metavar="SYSCALL_NUM", nargs="?",
                        help="syscall number or name to use instead of the syscall number register.")
    _syntax_ = parser.format_help()

    @staticmethod
    def is_vsyscall_call(insn):
        """Return True if `insn` calls __kernel_vsyscall (AT_SYSINFO) of i386 (e.g., `call DWORD PTR gs:0x10`)."""
        if not is_x86_32():
            return False
        if not runtime.current_arch.is_call(insn):
            return False
        auxv = Auxv.get_auxiliary_values()
        if not auxv or "AT_SYSINFO" not in auxv:
            return False
        return ContextCodeCommand.get_branch_addr(insn) == auxv["AT_SYSINFO"]

    @staticmethod
    def get_nr():
        # str or list
        syscall_register = runtime.current_arch.syscall_register
        if Syscall.is_x86_int80():
            syscall_register = "$eax"

        # hppa specific. hppa syscall instruction has a delay slot and _NR may be set there.
        if is_hppa32():
            next_insn = Disasm.gef_instruction_n(runtime.current_arch.pc, 1)
            if next_insn and next_insn.mnemonic == "ldi" and next_insn.operands[1] == "r20":
                nr = int(next_insn.operands[0], 16)
            else:
                # already set
                nr = get_register(syscall_register)

        # s390x specific. s390x syscall number may be embedded in the instruction.
        elif is_s390x():
            insn = get_insn()
            r = re.search(syscall_register[0], str(insn))
            if r:
                nr = int(r.group(1), 0)
            else:
                nr = 0
            if nr == 0:
                syscall_register = syscall_register[1] # use $r1
                nr = get_register(syscall_register)
            else:
                syscall_register = "svc {:d}".format(nr)

        # normal pattern
        else:
            nr = get_register(syscall_register)

        return syscall_register, nr

    def get_values(self, registers):
        values = []
        for reg in registers:
            if "+" in reg: # `$sp + 0x10`
                reg_n, off_n = reg.split("+")
                base = get_register(reg_n)
                if base is not None:
                    values.append(read_int_from_memory(base + int(off_n, 0), safe=True))
                else:
                    values.append(None)
            elif is_x86_16() and ":" in reg: # $ds:$dx
                seg, reg = reg.split(":")
                values.append(runtime.current_arch.real2phys(seg, reg))
            else:
                values.append(get_register(reg))
        return values

    def print_syscall(self, syscall_table, syscall_register, nr, insn):
        if syscall_table:
            entry = syscall_table.nr_table[nr]
            syscall_name = entry.name
            ret_regs = entry.ret_regs
            arg_regs = entry.arg_regs
            args_full = entry.args_full
            args = entry.args
            arch = syscall_table.arch
            mode = syscall_table.mode
        else:
            syscall_name = None
            ret_regs = [runtime.current_arch.return_register]
            arg_regs = runtime.current_arch.syscall_parameters
            args_full = None
            args = ["?"] * len(arg_regs)
            arch = runtime.current_arch.arch
            mode = runtime.current_arch.mode

        if arch == "X86" and mode == "64" and nr >= 0x4000_0000:
            mode = "x32"

        # header
        info("Detected syscall (arch:{:s}, mode:{:s})".format(arch, mode))
        if syscall_name and args_full is not None:
            gef_print("    " + Color.colorify("{}({})".format(syscall_name, ", ".join(args_full)), "bold yellow"))
        fmt = "{:<20} {:<20} {}"
        legend = ["Parameter", "Register", "Value"]
        gef_print("    " + GefUtil.make_legend(fmt.format(*legend)))

        # ret
        for ret in ret_regs:
            gef_print("    {:<20} {:<20} {:<20}".format("RET", ret, "-"))

        # syscall number
        gef_print("    {:<20} {:<20} {:#x}".format("NR", syscall_register, nr))

        # The 32-bit ABIs (also int 0x80 of x86_64) pass a 64-bit argument in two registers (the upper one first on
        # big-endian), and ARM32 EABI, MIPS o32, PPC32 and Xtensa align them to an even/odd pair, as call-syscall does.
        # n32 passes it in one 64-bit register, and x86_16 (DOS) has no 64-bit argument.
        registers = arg_regs
        split_64bit = False
        if is_mipsn32() or is_x86_16():
            pass
        elif args_full is not None and (runtime.current_arch.ptrsize == 4 or mode == "Emulated-32"):
            registers = syscall_table.args_register
            split_64bit = True

        # i386 enters __kernel_vsyscall by `movl %esp, %ebp; sysenter` or `movl %ecx, %ebp; syscall` (AMD),
        # then the kernel reads the 6th argument from the user stack, and the 2nd one of syscall from ebp
        # (arch/x86/entry/entry_64_compat.S)
        if is_x86_32() and insn is not None and len(registers) == 6:
            mnemo, _ = X86.get_mnemonic_operands(insn)
            if mnemo == "sysenter":
                registers = registers[:5] + ["$ebp+0x0"] # ebp has the user stack
            elif mnemo == "syscall":
                registers = registers[:1] + ["$ebp"] + registers[2:5] + ["$esp+0x0"]

        # syscall args
        index = 0
        for i, name in enumerate(args):
            width = 1
            if split_64bit and Syscall.is_64bit_arg(args_full[i]):
                if is_arm32() or is_mips32() or is_ppc32() or is_xtensa():
                    index += index % 2
                width = 2
            regs = registers[index:index + width]
            index += width
            values = self.get_values(regs)
            if len(regs) == 2:
                if Endian.is_big_endian():
                    high_reg, low_reg = regs
                    high, low = values
                else:
                    low_reg, high_reg = regs
                    low, high = values
                register = "{:s}:{:s}".format(high_reg, low_reg)
                if high is not None and low is not None:
                    value = ((high & 0xffff_ffff) << 32) | (low & 0xffff_ffff)
                else:
                    value = None
            elif len(regs) == width:
                register, value = regs[0], values[0]
            else:
                register, value = "-", None
            line = "    {:<20} {:<20} ".format(name, register)
            if value is None:
                line += "<unavailable>"
            elif width == 2:
                line += "{:#018x}".format(value) # not an address, which recursive_dereference_to_string truncates
            else:
                line += AddressUtil.recursive_dereference_to_string(value)
            gef_print(line)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("wine",))
    @require_arch_set
    def do_invoke(self, args):
        syscall_table = Syscall.get_syscall_table(current_insn=True)
        syscall_register, nr = SyscallArgsCommand.get_nr()

        try:
            insn = get_insn()
        except gdb.MemoryError:
            insn = None
        if insn is None or runtime.current_arch.is_syscall(insn):
            pass
        elif SyscallArgsCommand.is_vsyscall_call(insn):
            pass
        else:
            prev_insn = get_insn_prev()
            if prev_insn is None or not runtime.current_arch.is_syscall(prev_insn):
                warn("The current instruction is not a syscall instruction")
            elif is_x86_64() or is_x86_32():
                # After the syscall instruction (e.g., stopped by `catch syscall`), rax has -ENOSYS or the return value.
                # int 0x80 of x86_64 uses the table of i386.
                if is_x86_64():
                    syscall_register = "$orig_rax"
                else:
                    syscall_register = "$orig_eax"
                nr = get_register(syscall_register)
                if is_x86_64() and X86.get_mnemonic_operands(prev_insn)[0] == "int":
                    syscall_table = Syscall.get_syscall_table("X86", "Emulated-32")
            else:
                warn("Stopped after the syscall instruction, so the registers may be overwritten (e.g., by the return value)")

        if args.nr is not None:
            syscall_register = "-"
            # a name is also accepted, as syscall-search does
            if syscall_table and args.nr in syscall_table.name_table:
                nr = syscall_table.name_table[args.nr].nr
            else:
                try:
                    nr = AddressUtil.parse_address(args.nr)
                except gdb.error:
                    err("Invalid SYSCALL_NUM: {:s}".format(args.nr))
                    return

        if nr is None:
            err("Could not read the syscall number; specify SYSCALL_NUM")
            return

        if syscall_table and nr not in syscall_table.nr_table:
            warn("There is no system call for {:#x}".format(nr))
            return

        self.print_syscall(syscall_table, syscall_register, nr, insn)
        return
