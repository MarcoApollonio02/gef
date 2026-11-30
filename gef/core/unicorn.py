"""Unicorn / Keystone / Capstone architecture-translation helpers (Layer 1).

`UnicornKeystoneCapstone` is a `@staticmethod` collection that maps GEF's
current architecture onto the arch/mode constants of the
capstone/keystone/unicorn trinity, plus the unicorn register map helper and
the keystone assembly wrapper.

`UnicornEmulator` is the in-process Unicorn wrapper used by the `unicorn-emulate`
family of commands (Phase 2.2): it maps memory on demand and emulates a linear
run of instructions from the current inferior context.

Reads of the mutable global `current_arch` go through `runtime.current_arch`.
References to `gef.core.process` (arch predicates) and the not-yet-extracted
`timeout` helper are late-imported inside the referencing method.
`UnicornEmulator` additionally late-imports `KernelAddressHeuristicFinder`
(`gef.core.pagewalk`), `X86` (`gef.arch.x86`), `ContextCodeCommand`
(`gef.commands.debugging.context`) and `KernelCurrentCommand`
(`gef.commands.kernel.basic`), because importing them at module level would
either create an import cycle (`gef.core.utils` imports this module) or reach
the not-yet-extracted command layer.
"""
import binascii
import collections
import re
import sys

import gdb

from gef.core import runtime
from gef.core.address import AddressUtil, Endian, Permission
from gef.core.color import Color, err, gef_print
from gef.core.exec import ExecSyscall
from gef.core.memory import is_valid_addr, read_memory
from gef.core.process import (
    ProcessMap,
    get_arch,
    get_pagesize,
    is_64bit,
    is_arm,
    is_arm32,
    is_arm32_cortex_m,
    is_arm64,
    is_core_file,
    is_in_kernel,
    is_kgdb,
    is_mips,
    is_qemu_system,
    is_vmware,
    is_x86,
    is_x86_16,
    is_x86_32,
    is_x86_64,
)
from gef.core.registers import get_register
from gef.core.strings import String
from gef.core.symbols import ModuleLoader, Symbol
from gef.core.syscall import Syscall


class UnicornKeystoneCapstone:
    """A collection of utility functions that are related to unicorn, keystone, and capstone."""

    @staticmethod
    def get_generic_arch(module, prefix, arch, mode, big_endian, to_string):
        """Retrieve architecture and mode from the arguments for use for the holy
        capstone/keystone/unicorn trinity."""
        if isinstance(mode, tuple):
            modes = list(mode)
        else:
            modes = [mode]

        if big_endian:
            modes.append("BIG_ENDIAN")
        else:
            modes.append("LITTLE_ENDIAN")

        if to_string:
            # arch
            arch = "{:s}.{:s}_ARCH_{:s}".format(module.__name__, prefix, arch)
            # mode
            tmp = []
            for m in modes:
                if not m:
                    tmp.append("0")
                else:
                    tmp.append("{:s}.{:s}_MODE_{:s}".format(module.__name__, prefix, m))
            mode = " + ".join(tmp)
        else:
            # arch
            arch = getattr(module, "{:s}_ARCH_{:s}".format(prefix, arch))
            # mode
            mode = 0
            for m in modes:
                if m:
                    mode |= getattr(module, "{:s}_MODE_{:s}".format(prefix, m))
        return arch, mode

    @staticmethod
    @ModuleLoader.load_unicorn
    def get_unicorn_arch(arch=None, mode=None, endian=None, to_string=False):
        if (arch, mode, endian) == (None, None, None):
            arch = runtime.current_arch.arch
            mode = runtime.current_arch.mode
            endian = Endian.is_big_endian()
        if arch is None:
            arch = runtime.current_arch.arch
        if (arch, mode) == ("RISCV", "32"):
            mode = "RISCV32"
        elif (arch, mode) == ("RISCV", "64"):
            mode = "RISCV64"
        elif (arch, mode) == ("PPC", "32"):
            mode = "PPC32"
        elif (arch, mode) == ("PPC", "64"):
            mode = "PPC64"
        elif (arch, mode) == ("SPARC", "32"):
            mode = "SPARC32"
        elif (arch, mode) == ("SPARC", "32PLUS"):
            mode = "SPARC32"
        elif (arch, mode) == ("SPARC", "64"):
            mode = "SPARC64"
        elif (arch, mode) == ("MIPS", "32"):
            mode = "MIPS32"
        elif (arch, mode) == ("MIPS", "64"):
            mode = "MIPS64"
        elif arch == "S390X":
            mode = None
        elif arch == "M68K":
            mode = None
        return UnicornKeystoneCapstone.get_generic_arch(
            sys.modules["unicorn"], "UC", arch, mode, endian, to_string,
        )

    @staticmethod
    @ModuleLoader.load_capstone
    def get_capstone_arch(arch=None, mode=None, endian=None, to_string=False):
        if (arch, mode, endian) == (None, None, None):
            arch = runtime.current_arch.arch
            mode = runtime.current_arch.mode
            endian = Endian.is_big_endian()
        if arch is None:
            arch = runtime.current_arch.arch
        # hacky patch for applying to capstone's mode
        if arch == "ARM64":
            if sys.modules["capstone"].cs_version()[0] == 6:
                arch = "AARCH64"
        elif arch == "ARM":
            if "+" in mode:
                # the modes added by the user (e.g., `dasm -a ARM -m ARM+V8`)
                mode = tuple(mode.split("+"))
            elif mode == "THUMB" and is_arm32_cortex_m():
                # the special registers of mrs/msr (e.g., primask) are decoded only for M-profile
                mode = ("THUMB", "MCLASS")
            elif get_arch().startswith(("armv8", "armv9")):
                # gdb names the arch from the ELF attributes. It is needed for crc32b, `dmb ishld`, etc.
                # It is not used for older arches, since swp etc. are not decoded with it.
                mode = (mode, "V8")
        elif (arch, mode) == ("RISCV", "32"):
            mode = ("RISCV32", "RISCVC")
            # capstone v6.x decodes the A/F/D extensions of RV32GC/RV64GC only with them (e.g., amoadd.w, fld, fadd.d)
            for ext in ["RISCV_A", "RISCV_FD"]:
                if hasattr(sys.modules["capstone"], "CS_MODE_" + ext):
                    mode += (ext,)
        elif (arch, mode) == ("RISCV", "64"):
            mode = ("RISCV64", "RISCVC")
            for ext in ["RISCV_A", "RISCV_FD"]:
                if hasattr(sys.modules["capstone"], "CS_MODE_" + ext):
                    mode += (ext,)
        elif (arch, mode) == ("SPARC", "32"):
            mode = ""
        elif (arch, mode) == ("SPARC", "32PLUS"):
            # v8plus uses the v9 instructions (e.g., ldx and membar), which capstone v6.x decodes only with V9
            mode = "V9"
        elif (arch, mode) == ("SPARC", "64"):
            mode = "V9"
        elif (arch, mode) == ("MIPS", "32"):
            mode = "MIPS32"
            # capstone v6.x decodes only the instructions of the specified revision (e.g., seb and wsbh of R2).
            # gdb names the arch from EF_MIPS_ARCH of the ELF. v5.x has no R2 mode, and decodes R6 wrongly with its R6 mode.
            if hasattr(sys.modules["capstone"], "CS_MODE_MIPS32R2"):
                if get_arch().endswith("r6"):
                    mode = "MIPS32R6"
                else:
                    mode = "MIPS32R2"
        elif (arch, mode) in [("MIPS", "64"), ("MIPS", "n32")]:
            # n32 uses the 64-bit instructions
            mode = "MIPS64"
            if hasattr(sys.modules["capstone"], "CS_MODE_MIPS64R2"):
                if get_arch().endswith("r6"):
                    mode = "MIPS64R6"
                else:
                    mode = "MIPS64R2"
        elif arch == "S390X":
            if sys.modules["capstone"].cs_version()[0] == 6:
                arch, mode = "SYSTEMZ", None
            else:
                arch, mode = "SYSZ", None
        elif arch == "M68K":
            mode = "M68K_060"
        elif (arch, mode) == ("LOONGARCH", "64"): # capstone v6.x~
            mode = "LOONGARCH64"
        elif (arch, mode) == ("LOONGARCH", "32"): # capstone v6.x~
            mode = "LOONGARCH32"
        elif arch == "ALPHA": # capstone v6.x~
            mode = None
        elif (arch, mode) == ("HPPA", "64"): # capstone v6.x~
            mode = "HPPA_20"
        elif (arch, mode) == ("HPPA", "32"): # capstone v6.x~
            mode = "HPPA_11"
        return UnicornKeystoneCapstone.get_generic_arch(
            sys.modules["capstone"], "CS", arch, mode, endian, to_string,
        )

    @staticmethod
    @ModuleLoader.load_keystone
    def get_keystone_arch(arch=None, mode=None, endian=None, to_string=False):
        if (arch, mode, endian) == (None, None, None):
            arch = runtime.current_arch.arch
            mode = runtime.current_arch.mode
            endian = Endian.is_big_endian()
        if arch is None:
            arch = runtime.current_arch.arch
        # hacky patch for applying to capstone's mode
        if arch == "ARM64":
            mode = None
        elif arch == "ARM":
            if "+" in mode:
                # the modes added by the user (e.g., `asm -a ARM -m ARM+V8`)
                mode = tuple(mode.split("+"))
            elif get_arch().startswith(("armv8", "armv9")):
                # gdb names the arch from the ELF attributes. It is needed for sdiv, ldaex, `dmb ishld`, etc.
                # It is not used for older arches, since swp is not assembled with it.
                mode = (mode, "V8")
        elif (arch, mode) == ("PPC", "32"):
            mode = "PPC32"
        elif (arch, mode) == ("PPC", "64"):
            mode = "PPC64"
        elif (arch, mode) == ("SPARC", "32"):
            mode = "SPARC32"
        elif (arch, mode) == ("SPARC", "32PLUS"):
            # v8plus uses the v9 instructions (e.g., membar and movcc), which SPARC32 does not assemble
            mode = "SPARC64"
        elif (arch, mode) == ("SPARC", "64"):
            mode = "SPARC64"
        elif (arch, mode) == ("MIPS", "32"):
            mode = "MIPS32"
        elif (arch, mode) == ("MIPS", "64"):
            mode = "MIPS64"
        elif (arch, mode) == ("MIPS", "n32"):
            # n32 uses the 64-bit instructions
            mode = "MIPS64"
        elif arch == "S390X":
            arch, mode = "SYSTEMZ", None
        return UnicornKeystoneCapstone.get_generic_arch(
            sys.modules["keystone"], "KS", arch, mode, endian, to_string,
        )

    @staticmethod
    @ModuleLoader.load_unicorn
    def get_unicorn_registers(to_string=False, add_sse=False):
        "Return a dict matching the Unicorn identifier for a specific register."
        unicorn = sys.modules["unicorn"]
        regs = {}

        if runtime.current_arch is not None:
            arch = runtime.current_arch.arch.lower()
        else:
            raise OSError("Oops")

        const = getattr(unicorn, "{}_const".format(arch))

        extra_regs = []
        if add_sse:
            if is_x86_64():
                extra_regs = ["$xmm{:d}".format(i) for i in range(16)]
            elif is_x86_32() or is_x86_16():
                # xmm8-15 exist only in 64-bit mode
                extra_regs = ["$xmm{:d}".format(i) for i in range(8)]
        if is_arm64():
            extra_regs = ["$tpidr_el0"] # for tls
            if add_sse:
                extra_regs += ["$q{:d}".format(i) for i in range(32)]
        if is_arm32():
            extra_regs = ["$c13_c0_3"] # for tls
            if add_sse:
                extra_regs += ["$d{:d}".format(i) for i in range(32)]

        for reg in runtime.current_arch.all_registers + extra_regs:
            if arch == "ppc" and reg.startswith("$r"):
                regname = "UC_{:s}_REG_{:s}".format(arch.upper(), reg.lstrip("$r").upper())
            elif arch == "arm64" and reg == "$cpsr":
                regname = "UC_ARM64_REG_PSTATE"
            elif arch == "m68k" and reg in ("$fp", "$sp", "$ps"):
                # unicorn names them a6, a7 and sr
                regname = "UC_M68K_REG_{:s}".format(runtime.current_arch.alias_registers[reg].lstrip("$").upper())
            elif arch == "sparc" and reg == "$y":
                # unicorn does not implement it (UC_ERR_ARG in 64-bit mode, a no-op with a warning in 32-bit mode)
                continue
            else:
                regname = "UC_{:s}_REG_{:s}".format(arch.upper(), reg.lstrip("$").upper())
            try:
                getattr(const, regname)
            except AttributeError:
                continue
            if to_string:
                regs[reg] = "{:s}.{:s}".format(const.__name__, regname)
            else:
                regs[reg] = getattr(const, regname)
        return regs

    @staticmethod
    @ModuleLoader.load_keystone
    def keystone_assemble(code, arch, mode, *args, **kwargs):
        """Assembly encoding function based on keystone."""
        import multiprocessing
        from gef.core.utils import timeout
        keystone = sys.modules["keystone"]
        code = String.str2bytes(code)
        addr = kwargs.get("addr", 0x1000)

        # `asm "[]"` returns no response
        @timeout(duration=1)
        def ks_asm(code, addr):
            return ks.asm(code, addr)

        try:
            ks = keystone.Ks(arch, mode)
            enc, cnt = ks_asm(code, addr)
        except keystone.KsError as e:
            err("Keystone assembler error: {!s}".format(e))
            return None
        except multiprocessing.TimeoutError:
            err("Keystone assembler timeout error")
            return None

        if cnt == 0:
            return ""

        enc = bytearray(enc)
        if "raw" not in kwargs:
            s = binascii.hexlify(enc)
            enc = b"\\x" + b"\\x".join([s[i : i + 2] for i in range(0, len(s), 2)])
            enc = enc.decode("utf-8")

        return enc
class UnicornEmulator:
    """Namespace holding the shared Unicorn `Emulator`."""

    class Node:
        """A node in the future-calls tree."""

        def __init__(self, address, insn_address=None, kind="call", label=None, args=None, retval=None):
            """Create a tree node for a call, return, or root entry."""
            self.address = address
            self.insn_address = insn_address
            self.kind = kind
            self.label = label
            self.args = args
            self.retval = retval
            self.children = []
            self.truncated = False
            self.error = None
            return

        @staticmethod
        def reason_color(reason):
            """Return the display color for a stop or truncation reason."""
            warnings = (
                "depth limit reached",
                "instruction limit reached",
                "loop detected",
                "node limit reached",
                "recursion limit reached",
            )
            if reason in warnings:
                return "yellow"
            return "red"

        @staticmethod
        def color_reason(reason):
            """Colorize a reason string for terminal output."""
            return Color.colorify(reason, "bold {:s}".format(
                UnicornEmulator.Node.reason_color(reason),
            ))

        def lines(self):
            """Render this node and its children as pairs of the instruction address and the tree text."""
            if self.kind == "root":
                address = self.address
                text = "(start)"
                symbol = Symbol.format(self.address)
                if symbol:
                    text += " " + symbol
            elif self.kind == "ret":
                address = self.insn_address
                text = "ret"
                if self.retval is not None:
                    text += " = {:#x}".format(self.retval)
            else:
                address = self.insn_address
                if self.label is not None:
                    target = self.label
                else:
                    target = Symbol.format(self.address, bracket="")
                    if not target:
                        target = AddressUtil.format_address(self.address)
                text = "call " + target
                if self.args is not None:
                    values = []
                    for value in self.args:
                        if value is None:
                            values.append("?")
                        else:
                            values.append("{:#x}".format(value))
                    text += "({:s})".format(", ".join(values))

            # a call that is not run or fails is skipped with the registers before the call
            if self.error:
                if self.error in ("depth limit reached", "recursion limit reached"):
                    tag = "not run"
                elif self.reason_color(self.error) == "yellow":
                    tag = "stopped"
                else:
                    tag = "failed"
                color = "bold {:s}".format(self.reason_color(self.error))
                text += "  " + Color.colorify("[{:s}: {:s}]".format(tag, self.error), color)
            elif self.truncated:
                text += "  " + Color.colorify("[not run: invalid target]", "bold red")

            lines = [(address, text)]
            for i, child in enumerate(self.children):
                if i == len(self.children) - 1:
                    mark = "└─ "
                    prefix = "   "
                else:
                    mark = "├─ "
                    prefix = "│  "
                child_lines = child.lines()
                child_address, child_text = child_lines[0]
                lines.append((child_address, mark + child_text))
                for child_address, child_text in child_lines[1:]:
                    lines.append((child_address, prefix + child_text))
            return lines

    class Emulator:
        """In-process Unicorn wrapper that maps memory on demand and emulates a linear run."""

        # safety cap for `-t`/`-n` runs that would otherwise loop forever
        MAX_INSNS = 100000
        # Inferior-controlled mmap/munmap/brk intervals must not make GDB walk
        # an effectively unbounded number of pages.
        MAX_SYSCALL_MAPPING_SIZE = 0x1000_0000

        def __init__(self, kwargs):
            """Initialize Unicorn state from the current inferior context."""
            from gef.arch.x86 import X86
            from gef.commands.registers.view import FpuCommand
            from gef.core.pagewalk import KernelAddressHeuristicFinder
            self.kwargs = kwargs
            self.unicorn = sys.modules["unicorn"]
            capstone = sys.modules["capstone"]
            self.page_size = get_pagesize()
            self.page_mask = ~(self.page_size - 1)
            self.ptrsize = AddressUtil.ptr_width()
            if Endian.is_big_endian():
                raise OSError("Big endian is not supported")
            self.endian = "little"
            self.regs = UnicornKeystoneCapstone.get_unicorn_registers(add_sse=kwargs["add_sse"])
            # ordered register set used for the register dump (matches unicorn-emulate)
            self.registers = collections.OrderedDict(
                UnicornKeystoneCapstone.get_unicorn_registers(add_sse=kwargs["add_sse"]),
            )
            if is_x86_32():
                # the segment registers are not written (see skip_register), so do not show them as 0
                for reg in X86.special_registers:
                    self.registers.pop(reg, None)
            if is_arm64():
                try:
                    const = self.unicorn.arm64_const
                    for reg, name in (
                        ("$sp_el0", "UC_ARM64_REG_SP_EL0"),
                        ("$tpidr_el0", "UC_ARM64_REG_TPIDR_EL0"),
                        ("$tpidrro_el0", "UC_ARM64_REG_TPIDRRO_EL0"),
                        ("$tpidr_el1", "UC_ARM64_REG_TPIDR_EL1"),
                    ):
                        uc_reg = getattr(const, name, None)
                        if uc_reg is not None:
                            self.regs.setdefault(reg, uc_reg)
                except AttributeError:
                    pass
            self.pc_reg = next((self.regs[r] for r in ("$pc", "$rip", "$eip", "$ip") if r in self.regs), None)
            if self.pc_reg is None:
                raise OSError("Unsupported program counter register")
            self.sp_reg = next((self.regs[r] for r in ("$sp", "$rsp", "$esp") if r in self.regs), None)
            arch, mode = UnicornKeystoneCapstone.get_unicorn_arch()
            self.emu = self.unicorn.Uc(arch, mode)

            # capstone for the displayed instruction trace (disassembled from emulator memory)
            cs_arch, cs_mode = UnicornKeystoneCapstone.get_capstone_arch()
            if is_arm32():
                # unicorn can handle thumb automatically, capstone can't; handle it manually
                self.cs_arm = capstone.Cs(cs_arch, (cs_mode & ~capstone.CS_MODE_THUMB) | capstone.CS_MODE_ARM)
                self.cs_thumb = capstone.Cs(cs_arch, (cs_mode & ~capstone.CS_MODE_ARM) | capstone.CS_MODE_THUMB)
                self.cs = None
            else:
                self.cs_arm = None
                self.cs_thumb = None
                self.cs = capstone.Cs(cs_arch, cs_mode)

            self.mapped = set()
            self.aliases = {}
            if is_64bit():
                self.alias_base = 0x10_0000_0000
            else:
                self.alias_base = 0x1000_0000
            if is_64bit():
                self.alias_window = 0x1_0000_0000
            else:
                self.alias_window = 0x1000_0000
            if is_64bit():
                self.alias_stride = 0x4_0000_0000
            else:
                self.alias_stride = 0x2000_0000
            self.use_alias = is_64bit() and (is_in_kernel() or is_qemu_system() or is_kgdb() or is_vmware())
            # the linear address of x86_16 is wider than its pointer
            if is_x86_16():
                self.memalign_size = 2.5
            else:
                self.memalign_size = None
            self.start_address = kwargs["start_insn"]
            self.fs_base = None
            self.gs_base = None
            self.current_segment = None
            self.last_fault = None
            self.last_map_error = None
            self.last_map_source = None
            # instruction trace counter and tracked memory changes (for the diff dump)
            self.count = 0
            self.changed_mem = {}
            self.synthetic_pages = set()
            self.mem_write_callback = kwargs.get("mem_write_callback")
            self.failed = None        # set by run(): the reason string when emulation stops abnormally (else None)
            self.last_syscall = None  # set by handle_syscall(): the first syscall number encountered (else None)
            self.failed_syscall = None  # set by handle_syscall(): the syscall number that stopped the run (else None)
            hook = getattr(self.unicorn, "UC_HOOK_MEM_INVALID", None)
            if hook is None:
                hook = self.unicorn.UC_HOOK_MEM_READ_INVALID | self.unicorn.UC_HOOK_MEM_WRITE_INVALID
                hook |= getattr(self.unicorn, "UC_HOOK_MEM_FETCH_INVALID", 0)
            self.emu.hook_add(hook, self.mem_hook)
            self.emu.hook_add(self.unicorn.UC_HOOK_MEM_WRITE, self.mem_write_hook)
            self.map_page(self.start_address, translate=False)
            sp = self.read_gdb_register("$sp") or self.read_gdb_register("$rsp") or self.read_gdb_register("$esp")
            if sp:
                self.map_page(sp, zero_fill=True)
            if is_x86_32() or is_x86_64():
                for segment in ("fs", "gs"):
                    base = None
                    name = "${:s}_base".format(segment)
                    base = self.read_gdb_register(name)
                    if base is None:
                        getter = getattr(runtime.current_arch, "get_{:s}".format(segment), None)
                        if callable(getter):
                            try:
                                base = getter()
                            except Exception:
                                base = None
                    if segment == "fs":
                        self.fs_base = base
                    else:
                        self.gs_base = base
                if self.fs_base is None and is_x86_64():
                    self.fs_base = runtime.current_arch.get_tls()
                if self.gs_base is None and is_x86_32():
                    self.gs_base = runtime.current_arch.get_tls()
                fs_base = self.fs_base
                gs_base = self.gs_base
                if is_x86_64():
                    # the userland of qemu-system etc. keeps the TLS in fs
                    if self.use_alias and is_in_kernel():
                        if fs_base is not None:
                            fs_base = 0
                        else:
                            fs_base = None
                        gs_base = 0
                    elif fs_base is None:
                        fs_base = runtime.current_arch.get_tls() or 0x2000
                if is_x86_32() and gs_base is None:
                    gs_base = runtime.current_arch.get_tls() or 0x2000
                try:
                    const = self.unicorn.x86_const
                    scratch_pages = (0xf000, 0x10000, 0x20000, 0x30000)
                    for msr, value in ((0xc0000100, fs_base), (0xc0000101, gs_base)):
                        if value is None:
                            continue
                        value = AddressUtil.normalize_address(value)
                        opcodes = b"\x0f\x30" # wrmsr
                        for scratch in scratch_pages:
                            scratch &= self.page_mask
                            mapped_here = False
                            if scratch in self.mapped:
                                continue
                            try:
                                self.emu.mem_map(scratch, self.page_size, Permission.ALL)
                                mapped_here = True
                                self.emu.mem_write(scratch, opcodes)
                                if is_x86_64():
                                    self.emu.reg_write(const.UC_X86_REG_RAX, value & 0xffff_ffff)
                                    self.emu.reg_write(const.UC_X86_REG_RDX, (value >> 32) & 0xffff_ffff)
                                    self.emu.reg_write(const.UC_X86_REG_RCX, msr & 0xffff_ffff)
                                else:
                                    self.emu.reg_write(const.UC_X86_REG_EAX, value & 0xffff_ffff)
                                    self.emu.reg_write(const.UC_X86_REG_EDX, (value >> 32) & 0xffff_ffff)
                                    self.emu.reg_write(const.UC_X86_REG_ECX, msr & 0xffff_ffff)
                                self.emu.emu_start(scratch, scratch + len(opcodes), count=1)
                                self.last_map_error = None
                                break
                            except self.unicorn.UcError as e:
                                self.last_map_error = "set_msr {:#x}: {!s}".format(msr, e)
                            finally:
                                if mapped_here:
                                    try:
                                        self.emu.mem_unmap(scratch, self.page_size)
                                    except self.unicorn.UcError:
                                        pass
                except AttributeError:
                    pass
            if is_arm():
                self.write_reg("$cpsr", self.read_gdb_register("$cpsr"))
            if is_arm32():
                fpexc = self.read_gdb_register("$fpexc")
                if fpexc is not None:
                    self.emu.reg_write(self.unicorn.arm_const.UC_ARM_REG_FPEXC, fpexc)
                current = None
                if is_in_kernel() or is_qemu_system() or is_kgdb() or is_vmware():
                    try:
                        current = KernelAddressHeuristicFinder.get_current_task_for_current_thread()
                    except Exception:
                        current = None
                tls = self.read_gdb_register("$TPIDRURO") or self.read_gdb_register("$TPIDRURO_S")
                if tls is None:
                    try:
                        tls = runtime.current_arch.get_tls()
                    except Exception:
                        tls = None
                if tls is None:
                    tls = current
                self.arm32_c13_c0 = {
                    2: self.read_gdb_register("$TPIDRURW") or self.read_gdb_register("$c13_c0_2"),
                    3: tls or self.read_gdb_register("$c13_c0_3"),
                    4: (
                        self.read_gdb_register("$TPIDRPRW")
                        or self.read_gdb_register("$c13_c0_4")
                        or current
                    ),
                }
                # also preset the CP15 register, so it is shown by the register dump
                if "$c13_c0_3" in self.regs and self.arm32_c13_c0[3] is not None:
                    try:
                        self.emu.reg_write(self.regs["$c13_c0_3"], AddressUtil.normalize_address(self.arm32_c13_c0[3]))
                    except self.unicorn.UcError:
                        pass
            if is_arm64():
                for reg, names in (
                    ("$sp_el0", ("$sp_el0", "$SP_EL0")),
                    ("$tpidr_el0", ("$tpidr_el0", "$TPIDR_EL0", "$tpidr")),
                    ("$tpidrro_el0", ("$tpidrro_el0", "$TPIDRRO_EL0")),
                    ("$tpidr_el1", ("$tpidr_el1", "$TPIDR_EL1")),
                ):
                    value = None
                    for name in names:
                        value = self.read_gdb_register(name)
                        if value is not None:
                            break
                    if value is None and reg == "$tpidr_el0" and not is_in_kernel():
                        try:
                            value = runtime.current_arch.get_tls()
                        except Exception:
                            value = None
                    self.write_reg(reg, value)

            for reg in runtime.current_arch.all_registers:
                if self.skip_register(reg):
                    continue
                self.write_reg(reg, self.read_gdb_register(reg))

            # XMM registers (x86 only); written directly to avoid pointer normalization
            if kwargs["add_sse"] and is_x86():
                lines = Color.remove_color(gdb.execute("xmm", to_string=True))
                for reg in ["$xmm{:d}".format(i) for i in range(16)]:
                    if reg not in self.regs:
                        continue
                    found = re.findall("\\" + reg + r" +: (0x\S+)", lines)
                    if found:
                        try:
                            self.emu.reg_write(self.regs[reg], int(found[0], 16))
                        except self.unicorn.UcError:
                            pass

            # SIMD/FP registers (ARM: $d0-31, ARM64: $q0-31); written directly to avoid pointer normalization
            if kwargs["add_sse"] and (is_arm32() or is_arm64()):
                for reg in self.regs:
                    if not reg.startswith(("$d", "$q")):
                        continue
                    value = FpuCommand.get_arm_value(reg)
                    if value is None:
                        continue
                    try:
                        self.emu.reg_write(self.regs[reg], value)
                    except self.unicorn.UcError:
                        pass

            # syscall table entries used by the optional mmap/munmap/brk emulation (-E)
            self.mmap_entry = None
            self.munmap_entry = None
            self.brk_entry = None
            self.current_brk = kwargs.get("initial_brk")
            if kwargs["emulate_mmap"]:
                name_table = Syscall.get_syscall_table().name_table
                if is_x86_32() or is_arm32():
                    self.mmap_entry = name_table["mmap2"]
                else:
                    self.mmap_entry = name_table["mmap"]
                self.munmap_entry = name_table["munmap"]
                self.brk_entry = name_table["brk"]
                if self.current_brk is None:
                    self.current_brk = ExecSyscall(
                        self.brk_entry.nr, [0x0],
                    ).exec_code()["reg"][self.brk_entry.ret_regs[0]]
            return

        def read_gdb_register(self, name):
            """Read a register from GDB, using monitor access when needed."""
            try:
                extra = is_in_kernel() or is_qemu_system() or is_kgdb() or is_vmware()
                return get_register(name, use_mbed_exec=extra, use_monitor=extra)
            except Exception:
                return None

        def anchor(self, address):
            """Return the address anchor used for kernel aliasing."""
            if not self.use_alias:
                return None
            address = AddressUtil.normalize_address(address)
            if is_64bit():
                if address >> 56 == 0xff:
                    return address & 0xffff_ffff_0000_0000
                return None
            if address >= 0x8000_0000:
                return address & 0xf000_0000
            return None

        def arm64_kernel_address_candidates(self, address, allow_low=False):
            """Build possible AArch64 kernel addresses from a truncated pointer."""
            if not (is_arm64() and self.use_alias and is_in_kernel()):
                return []
            address = AddressUtil.normalize_address(address)
            if (not allow_low and address < 0x1_0000_0000) or self.anchor(address) is not None:
                return []

            anchors = []
            for anchor in self.aliases:
                if anchor not in anchors:
                    anchors.append(anchor)
            start_anchor = self.anchor(self.start_address)
            if start_anchor is not None and start_anchor not in anchors:
                anchors.append(start_anchor)

            candidates = []
            offset = address & 0xffff_ffff
            for anchor in anchors:
                candidate = AddressUtil.normalize_address(anchor + offset)
                if candidate != address and candidate not in candidates:
                    candidates.append(candidate)
            return candidates

        def to_emu(self, address, create=True):
            """Translate a GDB address into the Unicorn address space."""
            address = AddressUtil.normalize_address(address, memalign_size=self.memalign_size)
            anchor = self.anchor(address)
            if anchor is None:
                return address
            if anchor not in self.aliases:
                if not create:
                    return address
                self.aliases[anchor] = self.alias_base + len(self.aliases) * self.alias_stride
            return self.aliases[anchor] + address - anchor

        def from_emu(self, address):
            """Translate a Unicorn address back into the GDB address space."""
            address = AddressUtil.normalize_address(address, memalign_size=self.memalign_size)
            for anchor, base in self.aliases.items():
                if base <= address < base + self.alias_window:
                    return anchor + address - base
                if self.use_alias and is_x86_64():
                    overflow = base + self.alias_window
                    if overflow <= address < overflow + self.alias_window:
                        return address - overflow
            if self.use_alias and is_x86_64() and address & (1 << 47):
                address |= 0xffff_0000_0000_0000
            return AddressUtil.normalize_address(address, memalign_size=self.memalign_size)

        def translate_pointers(self, data):
            """Rewrite pointer-sized values in mapped data for Unicorn."""
            if not self.use_alias:
                return data
            data = bytearray(data)
            for i in range(0, len(data) - self.ptrsize + 1, self.ptrsize):
                value = int.from_bytes(data[i:i + self.ptrsize], self.endian)
                if self.anchor(value) is not None:
                    value = self.to_emu(value)
                    data[i:i + self.ptrsize] = int(value).to_bytes(self.ptrsize, self.endian)
                    continue
                for candidate in self.arm64_kernel_address_candidates(value):
                    try:
                        if is_valid_addr(candidate):
                            value = self.to_emu(candidate)
                            data[i:i + self.ptrsize] = int(value).to_bytes(self.ptrsize, self.endian)
                            break
                    except Exception:
                        pass
            return bytes(data)

        def mem_hook(self, emu, access, address, size, value, _user_data):
            """Map memory on demand when Unicorn reports an invalid access."""
            from gef.core.kernel import Kernel
            try:
                pc = self.from_emu(emu.reg_read(self.pc_reg))
            except Exception:
                pc = None
            access_text = str(access)
            for name in (
                "UC_MEM_READ_UNMAPPED", "UC_MEM_WRITE_UNMAPPED", "UC_MEM_FETCH_UNMAPPED",
                "UC_MEM_READ_PROT", "UC_MEM_WRITE_PROT", "UC_MEM_FETCH_PROT",
                "UC_MEM_READ", "UC_MEM_WRITE", "UC_MEM_FETCH",
            ):
                if getattr(self.unicorn, name, None) == access:
                    access_text = name
                    break
            is_write = access in (
                getattr(self.unicorn, "UC_MEM_WRITE_UNMAPPED", -1),
                getattr(self.unicorn, "UC_MEM_WRITE_PROT", -1),
            )
            is_fetch = access in (
                getattr(self.unicorn, "UC_MEM_FETCH_UNMAPPED", -1),
                getattr(self.unicorn, "UC_MEM_FETCH_PROT", -1),
            )
            fault_address = self.from_emu(address)
            if value:
                fault_value = self.from_emu(value)
            else:
                fault_value = value
            self.last_fault = {
                "pc": pc, "access": access_text, "address": fault_address,
                "size": size, "value": fault_value,
            }
            if address == 0:
                return False
            if access in (
                getattr(self.unicorn, "UC_MEM_READ_PROT", -1),
                getattr(self.unicorn, "UC_MEM_WRITE_PROT", -1),
                getattr(self.unicorn, "UC_MEM_FETCH_PROT", -1),
            ):
                return False

            mapped = None
            offset = self.from_emu(address)
            # gs-segment per-cpu access: the classic `gs:[off]` form carries a small per-cpu
            # offset, while the RIP-relative `gs:[rip + disp]` form (emitted by recent kernels)
            # resolves to a full anchored kernel address, so route anchored offsets through
            # gs_base/per-cpu base as well instead of treating them as a raw mapping.
            if (
                is_x86_64()
                and self.use_alias
                and self.current_segment == "gs"
                and (offset < self.alias_window or self.anchor(offset) is not None)
            ):
                self.last_map_error = None
                self.last_map_source = None
                emu_page = AddressUtil.normalize_address(address) & self.page_mask
                offset_page = self.from_emu(emu_page) & self.page_mask
                if emu_page in self.mapped:
                    mapped = True
                else:
                    bases = []
                    if self.gs_base is not None:
                        bases.append(("gs_base", self.gs_base))
                    try:
                        # `Kernel.per_cpu()` is cached per stop, so no local copy is kept
                        per_cpu_offsets = Kernel.per_cpu().offsets
                    except Exception:
                        per_cpu_offsets = []
                    if per_cpu_offsets:
                        try:
                            cpu = max(0, gdb.selected_thread().num - 1)
                        except Exception:
                            cpu = 0
                        if cpu >= len(per_cpu_offsets):
                            ordered = per_cpu_offsets
                        else:
                            ordered = per_cpu_offsets[cpu:cpu + 1]
                            ordered += per_cpu_offsets[:cpu] + per_cpu_offsets[cpu + 1:]
                        bases.extend(("per_cpu", base) for base in ordered)
                    errors = []
                    for name, base in bases:
                        source_page = AddressUtil.normalize_address(base + offset_page) & self.page_mask
                        data, error = self.read_page(source_page)
                        if data is None:
                            errors.append(error)
                            continue
                        try:
                            self.emu.mem_map(emu_page, self.page_size, Permission.ALL)
                        except self.unicorn.UcError as e:
                            self.last_map_error = "mem_map {:#x}: {!s}".format(emu_page, e)
                            mapped = False
                            break
                        self.mapped.add(emu_page)
                        try:
                            if not is_fetch:
                                data = self.translate_pointers(data)
                            self.emu.mem_write(emu_page, data)
                        except self.unicorn.UcError as e:
                            self.last_map_error = "mem_write {:#x}: {!s}".format(emu_page, e)
                            self.emu.mem_unmap(emu_page, self.page_size)
                            self.mapped.discard(emu_page)
                            mapped = False
                            break
                        self.last_map_source = "{:s}+{:#x}->{:#x}".format(name, offset_page, source_page)
                        mapped = True
                        break
                    if mapped is None and bases:
                        self.last_map_error = "; ".join(x for x in errors if x) or "per-cpu page not found"
                        mapped = False
            if mapped is None:
                mapped = self.map_page(address, zero_fill=is_write, translate=not is_fetch, emu_address=True)
            self.last_fault["mapped"] = mapped
            if self.last_map_error:
                self.last_fault["map_error"] = self.last_map_error
            if self.last_map_source:
                self.last_fault["map_source"] = self.last_map_source
            return mapped

        def read_page(self, page):
            """Read one page from GDB, falling back to partial chunks."""
            data = read_memory(page, self.page_size, safe=True)
            if data is not None:
                return data, None
            data = bytearray(b"\x00" * self.page_size)
            ok = False
            for off in range(0, self.page_size, 0x100):
                chunk = read_memory(page + off, min(0x100, self.page_size - off), safe=True)
                if chunk is not None:
                    data[off:off + len(chunk)] = chunk
                    ok = True
            if ok:
                return bytes(data), None
            return None, "read_memory {:#x}-{:#x} failed".format(page, page + self.page_size)

        def map_page(self, address, zero_fill=False, translate=True, emu_address=False):
            """Map a GDB or Unicorn page into the emulator."""
            self.last_map_error = None
            self.last_map_source = None
            if address is None:
                self.last_map_error = "address is None"
                return False
            if emu_address:
                emu_page = AddressUtil.normalize_address(address, memalign_size=self.memalign_size) & self.page_mask
            else:
                emu_page = self.to_emu(address) & self.page_mask
            page = self.from_emu(emu_page) & self.page_mask
            if emu_page in self.mapped:
                return True
            if not is_in_kernel():
                section = ProcessMap.process_lookup_address(page)
            else:
                section = None
            try:
                self.emu.mem_map(emu_page, self.page_size, Permission.ALL)
            except self.unicorn.UcError as e:
                self.last_map_error = "mem_map {:#x}: {!s}".format(emu_page, e)
                return False
            self.mapped.add(emu_page)

            data, error = self.read_page(page)
            if data is None:
                if error:
                    errors = [error]
                else:
                    errors = []
                for candidate in self.arm64_kernel_address_candidates(page, allow_low=True):
                    source_page = candidate & self.page_mask
                    data, source_error = self.read_page(source_page)
                    if data is not None:
                        self.last_map_source = "aarch64_kernel+{:#x}->{:#x}".format(
                            page & 0xffff_ffff, source_page,
                        )
                        break
                    if source_error:
                        errors.append(source_error)
                if data is None:
                    if not zero_fill or (not is_in_kernel() and section is None):
                        if errors:
                            self.last_map_error = "; ".join(errors)
                        else:
                            self.last_map_error = error
                        self.emu.mem_unmap(emu_page, self.page_size)
                        self.mapped.discard(emu_page)
                        return False
                    data = b"\x00" * self.page_size

            try:
                if translate:
                    self.emu.mem_write(emu_page, self.translate_pointers(data))
                else:
                    self.emu.mem_write(emu_page, data)
                # the maps of a core file come from NT_FILE without permissions, so all of them are r--
                if section is not None and not is_core_file():
                    self.emu.mem_protect(emu_page, self.page_size, section.permission.value)
            except self.unicorn.UcError as e:
                self.last_map_error = "mem_write {:#x}: {!s}".format(emu_page, e)
                self.emu.mem_unmap(emu_page, self.page_size)
                self.mapped.discard(emu_page)
                return False
            return True

        def write_reg(self, name, value):
            """Write a GDB register value into Unicorn after translation."""
            if value is None or name not in self.regs:
                return
            if is_arm32() and self.regs[name] == self.pc_reg:
                return self.write_pc(value)
            # the registers of x86_16 are 32-bit (wider than its pointer), and need no translation
            if is_x86_16():
                try:
                    self.emu.reg_write(self.regs[name], value & 0xffff_ffff)
                except self.unicorn.UcError:
                    pass
                return
            value = AddressUtil.normalize_address(value)
            for candidate in self.arm64_kernel_address_candidates(value):
                try:
                    if is_valid_addr(candidate):
                        value = candidate
                        break
                except Exception:
                    pass
            translated = self.to_emu(value, create=False)
            if translated != value:
                value = translated
            elif self.anchor(value) is not None:
                try:
                    if is_valid_addr(value):
                        value = self.to_emu(value)
                except Exception:
                    pass
            try:
                self.emu.reg_write(self.regs[name], value)
            except self.unicorn.UcError:
                pass
            return

        def skip_register(self, reg):
            """Return whether a register should be skipped by bulk operations."""
            from gef.arch.x86 import X86
            if reg not in self.regs:
                return True
            if is_x86_64() and reg in ("$fs", "$gs", "$fs_base", "$gs_base"):
                return True
            if is_x86_32() and reg in X86.special_registers:
                return True
            if is_arm32() and reg.startswith("$c13_c0_"):
                return True
            if is_arm() and reg == "$cpsr":
                return True
            return False

        def write_pc(self, address):
            """Write the program counter in the Unicorn address space."""
            value = self.to_emu(address)
            # ARM: writing an even PC clears the cpsr T bit (dropping Thumb mode), so
            # keep bit 0 set when currently in Thumb to preserve the mode.
            if is_arm32():
                try:
                    if self.emu.reg_read(self.regs["$cpsr"]) & 0x20:
                        value |= 1
                except self.unicorn.UcError:
                    pass
            # x86_16: Unicorn keeps the offset from CS in EIP, while gdb uses the linear address
            if is_x86_16():
                value = (value - (self.emu.reg_read(self.unicorn.x86_const.UC_X86_REG_CS) << 4)) & 0xffff_ffff
            self.emu.reg_write(self.pc_reg, value)
            return

        def mem_write_hook(self, emu, _access, address, size, value, _user_data):
            """Record memory changes (before/after) for the modified-memory dump."""
            if self.kwargs["only_insns"] and self.mem_write_callback is None:
                return
            for page in range(address & self.page_mask, address + size, self.page_size):
                if page not in self.mapped and not self.mem_hook(
                    emu, self.unicorn.UC_MEM_WRITE_UNMAPPED, max(address, page), size, value, _user_data,
                ):
                    return
            if self.mem_write_callback is not None:
                self.mem_write_callback(emu, _access, address, size, value, _user_data)
            if self.kwargs["only_insns"]:
                return
            try:
                before = emu.mem_read(address, size)
            except self.unicorn.UcError:
                return
            for i in range(size):
                accessed = address + i
                if accessed not in self.changed_mem:
                    self.changed_mem[accessed] = {}
                    self.changed_mem[accessed]["before"] = before[i]
                self.changed_mem[accessed]["after"] = (value >> (8 * i)) & 0xff
                self.changed_mem[accessed]["type"] = "modified"
            return

        def read_code(self, pc):
            """Read up to one instruction worth of bytes from emulator memory."""
            out = bytearray()
            addr = pc
            while len(out) < 16:
                if not self.map_page(addr, translate=False):
                    break
                emu_addr = self.to_emu(addr)
                page_off = emu_addr & (self.page_size - 1)
                n = min(16 - len(out), self.page_size - page_off)
                try:
                    out += bytes(self.emu.mem_read(emu_addr, n))
                except self.unicorn.UcError:
                    break
                addr += n
            return bytes(out)

        def disasm(self, code, addr):
            """Disassemble a single instruction, handling ARM thumb manually."""
            if is_arm32():
                try:
                    thumb = self.emu.reg_read(self.regs["$cpsr"]) & 0x20
                except Exception:
                    thumb = 0
                if thumb:
                    cs = self.cs_thumb
                else:
                    cs = self.cs_arm
            else:
                cs = self.cs
            for insn in cs.disasm(code, addr):
                return insn
            return None

        def show_insn(self, real_pc, code, insn):
            """Print one line of the instruction trace (and registers if verbose)."""
            if not self.kwargs["quiet"]:
                if self.kwargs["verbose"]:
                    self.print_regs()
                code_hex = bytes(code[:insn.size]).hex()
                gef_print(">>> {:d} {:#x}: {:24s} {:s} {:s}".format(
                    self.count, real_pc, code_hex, insn.mnemonic, insn.op_str,
                ))
            self.count += 1
            return

        def print_regs(self):
            """Print the register dump in the unicorn-emulate layout."""
            if self.kwargs["only_insns"]:
                return
            items = list(self.registers.items())
            line = ""
            for i, (name, uc_reg) in enumerate(items):
                value = self.emu.reg_read(uc_reg)
                if name.startswith("$xmm"):
                    line += "{:7s} = {:#034x}  ".format(name, value)
                    if (i % 2 == 1) or (i == len(items) - 1):
                        gef_print(line)
                        line = ""
                else:
                    if self.use_alias:
                        value = self.from_emu(value)
                    line += "{:7s} = {:#0{:d}x}  ".format(name, value, runtime.current_arch.ptrsize * 2 + 2)
                    if (i % 4 == 3) or (i == len(items) - 1):
                        gef_print(line)
                        line = ""
            if line:
                gef_print(line)
            return

        def print_mems(self):
            """Print the modified-memory diff (before | after) in the unicorn-emulate layout."""
            if self.kwargs["only_insns"]:
                return
            aligned_addrs = {x & ~0xf for x in self.changed_mem.keys()}
            for aligned_addr in aligned_addrs:
                for pad_addr in range(aligned_addr, aligned_addr + 0x10):
                    if pad_addr in self.changed_mem:
                        continue
                    try:
                        byte = self.emu.mem_read(pad_addr, 1)[0]
                    except self.unicorn.UcError:
                        byte = 0
                    self.changed_mem[pad_addr] = {"before": byte, "after": byte, "type": None}
            sorted_data = sorted(self.changed_mem.items())
            sliced = [sorted_data[i:i + 16] for i in range(0, len(sorted_data), 16)]
            prev_address = None
            for chunk in sliced:
                address = chunk[0][0]
                prefix = "{:#0{:d}x}".format(self.from_emu(address), runtime.current_arch.ptrsize * 2 + 2)
                before = ""
                after = ""
                for i in range(16 // runtime.current_arch.ptrsize):
                    atmp = []
                    btmp = []
                    for j in range(runtime.current_arch.ptrsize):
                        idx = i * runtime.current_arch.ptrsize + j
                        a = chunk[idx][1]["after"]
                        b = chunk[idx][1]["before"]
                        if a == b:
                            if chunk[idx][1]["type"] is None:
                                btmp.append("{:02x}".format(b))
                                atmp.append("{:02x}".format(a))
                            else:
                                btmp.append(Color.colorify("{:02x}".format(b), "highlight"))
                                atmp.append(Color.colorify("{:02x}".format(a), "highlight"))
                        else:
                            btmp.append(Color.colorify("{:02x}".format(b), "highlight bold"))
                            atmp.append(Color.colorify("{:02x}".format(a), "highlight bold"))
                    before += "0x" + "".join(btmp[::-1]) + " "
                    after += "0x" + "".join(atmp[::-1]) + " "
                line = "{:s} | {:s}| {:s}|".format(prefix, before, after)
                if prev_address is not None and prev_address + 0x10 != address:
                    gef_print("*")
                gef_print(line)
                prev_address = address
            gef_print("{:s}: write accessed, {:s}: value changes".format(
                Color.colorify("00", "highlight"), Color.colorify("00", "highlight bold"),
            ))
            return

        def patch_got(self):
            """Patch GOT entries to avoid avx/neon optimized functions Unicorn can't emulate."""
            if is_x86_64():
                re_opt = re.compile(r"^(?:\*ABS\*|__str|__mem|str|mem).* \| .+ \| (0x\S+) \| (0x\S+) <(__(\w+)_avx2?.*)>")
                suffixes = ("sse2_unaligned", "sse2")
            elif is_arm32():
                re_opt = re.compile(r"^(?:\*ABS\*|__str|__mem|str|mem).* \| .+ \| (0x\S+) \| (0x\S+) <(__(\w+)_neon.*)>")
                suffixes = ("arm", "noneon")
            else:
                return

            res = gdb.execute("got-all --no-pager", to_string=True)
            for line in res.splitlines():
                line = Color.remove_color(line)
                m = re_opt.search(line)
                if not m:
                    continue
                try:
                    got = int(m.group(1), 16)
                    base_func_name = m.group(4)
                except ValueError:
                    continue

                # get the implementation without SIMD (e.g., __memmove_avx_unaligned_erms -> __memmove_sse2_unaligned),
                # since the original function is an IFUNC (e.g., `memmove` is the address of its resolver)
                for suffix in suffixes:
                    base_func_addr = Symbol.resolve_address("__{:s}_{:s}".format(base_func_name, suffix))
                    if base_func_addr is not None:
                        break
                else:
                    continue

                if not self.map_page(got):
                    continue
                try:
                    self.emu.mem_write(
                        self.to_emu(got),
                        AddressUtil.normalize_address(base_func_addr).to_bytes(self.ptrsize, self.endian),
                    )
                except self.unicorn.UcError:
                    pass
            return

        def is_syscall_insn(self, insn):
            """Return whether the instruction triggers a syscall handled by this command."""
            mnemonic = insn.mnemonic.lower()
            if is_x86_64():
                return mnemonic == "syscall"
            if is_x86_32():
                # future-calls passes a gef Instruction, which has operands instead of op_str
                if hasattr(insn, "op_str"):
                    operands = insn.op_str
                else:
                    operands = ", ".join(insn.operands)
                return mnemonic == "int" and operands.strip() == "0x80"
            if is_arm64():
                return mnemonic == "svc"
            if is_arm32():
                return mnemonic in ("svc", "swi")
            return False

        def handle_syscall(self, insn):
            """Emulate (or report) a syscall; return None to continue or a reason to stop."""
            syscall_register = runtime.current_arch.syscall_register
            if syscall_register in self.regs:
                sysno = self.emu.reg_read(self.regs[syscall_register])
            else:
                sysno = None
            if sysno is not None and self.last_syscall is None:
                self.last_syscall = sysno
            if self.kwargs["emulate_mmap"] and sysno is not None:
                for emulate in (self.emulate_mmap, self.emulate_munmap, self.emulate_brk):
                    if emulate(sysno):
                        self.write_pc(insn.address + insn.size)
                        return None
            if not self.kwargs["quiet"]:
                gef_print("  --> syscall={!s} (not emulated)".format(sysno))
            self.failed_syscall = sysno
            return "syscall {!s} not emulated".format(sysno)

        def emulate_mmap(self, sysno):
            """Best-effort emulation of an anonymous private mmap (for main_arena expansion)."""
            self.last_map_error = None
            entry = self.mmap_entry
            if sysno != entry.nr:
                return False
            a1 = self.emu.reg_read(self.regs[entry.arg_regs[0]])
            if a1 != 0:
                return False
            a2 = self.emu.reg_read(self.regs[entry.arg_regs[1]])
            if a2 == 0 or (a2 & 0xfff) != 0:
                return False
            if a2 > self.MAX_SYSCALL_MAPPING_SIZE: # heuristic value (0x800_0000 is used to create thread arena)
                return False
            a3 = self.emu.reg_read(self.regs[entry.arg_regs[2]]) & 7
            a4 = self.emu.reg_read(self.regs[entry.arg_regs[3]])
            if a4 != 0x22: # MAP_ANONYMOUS|MAP_PRIVATE
                return False
            a5 = self.emu.reg_read(self.regs[entry.arg_regs[4]])
            if a5 not in (0xffff_ffff, (1 << (runtime.current_arch.ptrsize * 8)) - 1):
                return False
            a6 = self.emu.reg_read(self.regs[entry.arg_regs[5]])

            sections = ProcessMap.get_process_maps()
            regions = [(section.page_start, section.page_end - 1) for section in sections]
            regions += [(start, end) for start, end, perm in self.emu.mem_regions()]
            regions.sort()
            occupied = [(0, 0)]
            for start, end in regions:
                if start <= occupied[-1][1] + 1:
                    occupied[-1] = (occupied[-1][0], max(occupied[-1][1], end))
                else:
                    occupied.append((start, end))
            stack_starts = {section.page_start for section in sections if "[stack" in (section.path or "")}
            map_start = None
            for index in range(len(occupied) - 1, 0, -1):
                lower, upper = occupied[index - 1], occupied[index]
                if is_64bit() and upper[0] >= 0x8000_0000_0000_0000: # avoid around [vsyscall]
                    continue
                if upper[0] in stack_starts:
                    continue
                if upper[0] - (lower[1] + 1) >= a2:
                    map_start = upper[0] - a2
                    break
            if map_start is None:
                return False # not found space
            try:
                self.emu.mem_map(map_start, a2, a3)
            except Exception:
                return False
            try:
                self.emu.reg_write(self.regs[entry.ret_regs[0]], map_start)
            except Exception:
                try:
                    self.emu.mem_unmap(map_start, a2)
                except Exception as cleanup_error:
                    for page in range(map_start & self.page_mask, map_start + a2, self.page_size):
                        self.mapped.add(page)
                        self.synthetic_pages.add(page)
                    self.last_map_error = "mmap rollback failed: {!s}".format(cleanup_error)
                return False
            for page in range(map_start & self.page_mask, map_start + a2, self.page_size):
                self.mapped.add(page)
                self.synthetic_pages.add(page)
            if not self.kwargs["quiet"]:
                gef_print("  --> syscall={:d} (emulated)".format(sysno))
                gef_print("    --> {:#x} = mmap({:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x})".format(
                    map_start, a1, a2, a3, a4, a5, a6,
                ))
            return True

        def emulate_munmap(self, sysno):
            """Best-effort emulation of munmap."""
            entry = self.munmap_entry
            if sysno != entry.nr:
                return False
            a1 = self.emu.reg_read(self.regs[entry.arg_regs[0]])
            a2 = self.emu.reg_read(self.regs[entry.arg_regs[1]])
            if a2 == 0 or (a2 & 0xfff) != 0:
                return False
            max_address = (1 << (runtime.current_arch.ptrsize * 8)) - 1
            if (
                a1 < 0
                or a1 > max_address
                or a2 > self.MAX_SYSCALL_MAPPING_SIZE
                or a2 > max_address - a1 + 1
            ):
                return False
            # Only the touched pages are mapped (e.g., a mmapped chunk of try-free), so unmap them one by one.
            for page in range(a1 & self.page_mask, a1 + a2, self.page_size):
                if page not in self.mapped:
                    continue
                try:
                    self.emu.mem_unmap(page, self.page_size)
                except Exception:
                    return False
                self.mapped.discard(page)
                self.synthetic_pages.discard(page)
            self.emu.reg_write(self.regs[entry.ret_regs[0]], 0)
            if not self.kwargs["quiet"]:
                gef_print("  --> syscall={:d} (emulated)".format(sysno))
                gef_print("    --> munmap({:#x}, {:#x})".format(a1, a2))
            return True

        def emulate_brk(self, sysno):
            """Best-effort emulation of brk (for main_arena expansion)."""
            self.last_map_error = None
            entry = self.brk_entry
            if sysno != entry.nr:
                return False
            a1 = self.emu.reg_read(self.regs[entry.arg_regs[0]])

            if a1 == 0 or a1 == self.current_brk:
                self.emu.reg_write(self.regs[entry.ret_regs[0]], self.current_brk)
                if not self.kwargs["quiet"]:
                    gef_print("  --> syscall={:d} (emulated)".format(sysno))
                    gef_print("    --> {:#x} = brk({:#x})".format(self.current_brk, a1))
                return True

            # brk is byte-granular, but the heap mapping is bounded by page-aligned breaks
            max_address = (1 << (runtime.current_arch.ptrsize * 8)) - 1
            if (
                a1 < 0
                or a1 > max_address - (self.page_size - 1)
                or self.current_brk < 0
                or self.current_brk > max_address - (self.page_size - 1)
            ):
                return False
            old_end = (self.current_brk + self.page_size - 1) & self.page_mask
            new_end = (a1 + self.page_size - 1) & self.page_mask
            if abs(new_end - old_end) > self.MAX_SYSCALL_MAPPING_SIZE:
                return False
            newly_mapped = []
            newly_unmapped = []
            unmapped_state = {}

            def rollback_mapped_pages():
                errors = []
                for mapped_page in reversed(newly_mapped):
                    try:
                        self.emu.mem_unmap(mapped_page, self.page_size)
                    except Exception as cleanup_error:
                        errors.append("{:#x}: {!s}".format(mapped_page, cleanup_error))
                    else:
                        self.mapped.discard(mapped_page)
                if errors:
                    self.last_map_error = "brk rollback failed: {:s}".format("; ".join(errors))

            def restore_unmapped_pages():
                errors = []
                for unmapped_page in reversed(newly_unmapped):
                    data, permission, was_synthetic = unmapped_state[unmapped_page]
                    try:
                        self.emu.mem_map(unmapped_page, self.page_size, permission)
                    except Exception as cleanup_error:
                        errors.append("{:#x}: {!s}".format(unmapped_page, cleanup_error))
                    else:
                        self.mapped.add(unmapped_page)
                        if was_synthetic:
                            self.synthetic_pages.add(unmapped_page)
                        try:
                            self.emu.mem_write(unmapped_page, data)
                        except Exception as cleanup_error:
                            errors.append("{:#x}: {!s}".format(unmapped_page, cleanup_error))
                if errors:
                    self.last_map_error = "brk restore failed: {:s}".format("; ".join(errors))

            if new_end > old_end:
                for page in range(old_end, new_end, self.page_size):
                    if page in self.mapped:
                        continue
                    try:
                        self.emu.mem_map(page, self.page_size, Permission.ALL)
                    except Exception:
                        rollback_mapped_pages()
                        return False
                    self.mapped.add(page)
                    newly_mapped.append(page)
            else:
                try:
                    regions = list(self.emu.mem_regions())
                    for page in range(new_end, old_end, self.page_size):
                        if page not in self.mapped:
                            continue
                        permission = Permission.ALL
                        for start, end, region_permission in regions:
                            if start <= page <= end:
                                permission = region_permission
                                break
                        unmapped_state[page] = (
                            bytes(self.emu.mem_read(page, self.page_size)),
                            permission,
                            page in self.synthetic_pages,
                        )
                except Exception as snapshot_error:
                    self.last_map_error = "brk snapshot failed: {!s}".format(snapshot_error)
                    return False
                for page in range(new_end, old_end, self.page_size):
                    if page not in self.mapped:
                        continue
                    try:
                        self.emu.mem_unmap(page, self.page_size)
                    except Exception:
                        restore_unmapped_pages()
                        return False
                    self.mapped.discard(page)
                    self.synthetic_pages.discard(page)
                    newly_unmapped.append(page)

            try:
                self.emu.reg_write(self.regs[entry.ret_regs[0]], a1)
            except Exception:
                rollback_mapped_pages()
                restore_unmapped_pages()
                return False
            if not self.kwargs["quiet"]:
                gef_print("  --> syscall={:d} (emulated)".format(sysno))
                gef_print("    --> {:#x} = brk({:#x})".format(a1, a1))
            self.current_brk = a1
            return True

        def is_arm64_atomic(self, mnemonic):
            """Return True for an AArch64 LSE atomic memory op that Unicorn cannot emulate."""
            return re.match(
                r"^(?:cas|swp|ld(?:add|clr|eor|set|smax|smin|umax|umin)"
                r"|st(?:add|clr|eor|set|smax|smin|umax|umin))(?:al|a|l)?(?:b|h)?$",
                mnemonic,
            ) is not None

        def arm64_atomic_op(self, op, mem_val, src_val, width):
            """Return the value an AArch64 ld<op>/st<op> atomic writes back to memory."""
            from gef.core.utils import u2i
            if op == "add":
                return mem_val + src_val
            if op == "clr":
                return mem_val & ~src_val
            if op == "eor":
                return mem_val ^ src_val
            if op == "set":
                return mem_val | src_val
            # signed min/max sign-extend both values at the access width before comparing
            bits = width * 8
            if op in ("smax", "smin"):
                a = u2i(mem_val, bits)
                b = u2i(src_val, bits)
            else:
                a, b = mem_val, src_val
            if op in ("smax", "umax"):
                return max(a, b)
            return min(a, b)

        def emulate_arm64_atomic(self, insn):
            """Emulate AArch64 LSE atomics (cas/swp/ld<op>/st<op>), which Unicorn does not support."""
            decoded = re.match(
                r"^(cas|swp|ld(add|clr|eor|set|smax|smin|umax|umin)"
                r"|st(add|clr|eor|set|smax|smin|umax|umin))(?:al|a|l)?(b|h)?$",
                insn.mnemonic.lower(),
            )
            if decoded is None:
                return "unsupported atomic {:s}".format(insn.mnemonic)
            base = decoded.group(1) # cas, swp, or the ld<op>/st<op> base mnemonic
            op = decoded.group(2) or decoded.group(3) # the <op> for ld<op>/st<op>, else None
            size = decoded.group(4) # "b"/"h" for byte/halfword variants, else None
            # cas/swp/ld<op> use "Rs, Rt, [Xn]"; st<op> uses "Rs, [Xn]" (no destination Rt)
            if hasattr(insn, "op_str"):
                operands = insn.op_str
            else:
                operands = ", ".join(insn.operands)
            match = re.search(r"([xw](?:\d+|zr))(?:, ([xw](?:\d+|zr)))?, \[(x\d+|sp)\]", operands.lower())
            if not match:
                return "unsupported {:s} operand".format(insn.mnemonic)
            # a b/h suffix forces a 1/2-byte access, otherwise the register width applies
            if size == "b":
                width = 1
            elif size == "h":
                width = 2
            elif match.group(1)[0] == "x":
                width = 8
            else:
                width = 4
            if match.group(1).endswith("zr"):
                src_reg = None
            else:
                src_reg = "$x" + match.group(1)[1:]
            if match.group(2) is None or match.group(2).endswith("zr"):
                dst_reg = None
            else:
                dst_reg = "$x" + match.group(2)[1:]
            if match.group(3) == "sp":
                base_reg = "$sp"
            else:
                base_reg = "$" + match.group(3)
            for reg in (base_reg, src_reg, dst_reg):
                if reg is not None and reg not in self.regs:
                    return "unsupported {:s} register {:s}".format(insn.mnemonic, reg)
            try:
                mem_addr = self.emu.reg_read(self.regs[base_reg])
                if not self.map_page(mem_addr, emu_address=True):
                    if self.last_map_error:
                        detail = " ({:s})".format(self.last_map_error)
                    else:
                        detail = ""
                    return "cannot map {:#x}{:s}".format(self.from_emu(mem_addr), detail)
                mask = (1 << (width * 8)) - 1
                mem_val = int.from_bytes(bytes(self.emu.mem_read(mem_addr, width)), "little")
                if src_reg is not None:
                    src_val = self.emu.reg_read(self.regs[src_reg]) & mask
                else:
                    src_val = 0
                if base == "cas":
                    # compare Rs with memory and store Rt only when they are equal
                    if dst_reg is not None:
                        store_val = self.emu.reg_read(self.regs[dst_reg]) & mask
                    else:
                        store_val = 0
                    if src_val == mem_val:
                        self.mem_write_hook(self.emu, self.unicorn.UC_MEM_WRITE, mem_addr, width, store_val, None)
                        self.emu.mem_write(mem_addr, int(store_val).to_bytes(width, "little"))
                    # cas always loads the original memory value into Rs
                    if src_reg is not None:
                        self.emu.reg_write(self.regs[src_reg], mem_val)
                else:
                    # swp stores Rs as-is; ld<op>/st<op> store mem <op> Rs
                    if base == "swp":
                        store_val = src_val
                    else:
                        store_val = self.arm64_atomic_op(op, mem_val, src_val, width) & mask
                    self.mem_write_hook(self.emu, self.unicorn.UC_MEM_WRITE, mem_addr, width, store_val, None)
                    self.emu.mem_write(mem_addr, int(store_val).to_bytes(width, "little"))
                    # swp/ld<op> load the original memory value into Rt (st<op> has none)
                    if dst_reg is not None:
                        self.emu.reg_write(self.regs[dst_reg], mem_val)
                self.write_pc(insn.address + 4)
                return None
            except self.unicorn.UcError as e:
                return str(e)

        def is_arm64_mops(self, mnemonic):
            """Return True for an AArch64 FEAT_MOPS memory copy/set instruction, which Unicorn cannot emulate."""
            # e.g., setp/setm/sete of memset, cpyfp/cpyfm/cpyfe of memcpy, cpyp/cpym/cpye of memmove, and their variants
            return re.match(r"^(?:setg?|cpyf?)[pme][a-z]*$", mnemonic) is not None

        def emulate_arm64_mops(self, insn):
            """Emulate AArch64 FEAT_MOPS (e.g., `setp; setm; sete` of memset), which Unicorn does not support.
            The prologue (*p) does the whole operation and leaves Xn = 0, so the main (*m) and epilogue (*e) do nothing."""
            mnemonic = insn.mnemonic.lower()
            if hasattr(insn, "op_str"):
                operands = insn.op_str
            else:
                operands = ", ".join(insn.operands)
            if mnemonic.startswith("set"):
                # set* [Xd]!, Xn!, Xs (MTE tags of setg* are not emulated)
                match = re.search(r"\[(x\d+)\]!, (x\d+)!, ([xw](?:\d+|zr))", operands.lower())
            else:
                # cpy* [Xd]!, [Xs]!, Xn!
                match = re.search(r"\[(x\d+)\]!, \[(x\d+)\]!, (x\d+)!", operands.lower())
            if not match:
                return "unsupported {:s} operand".format(insn.mnemonic)
            dst_reg = "$" + match.group(1)
            if mnemonic.startswith("set"):
                size_reg = "$" + match.group(2)
                src_reg = "$" + match.group(3)
            else:
                src_reg = "$" + match.group(2)
                size_reg = "$" + match.group(3)
            if src_reg.endswith("zr"):
                src_reg = None
            else:
                src_reg = "$x" + src_reg[2:]
            for reg in (dst_reg, size_reg, src_reg):
                if reg is not None and reg not in self.regs:
                    return "unsupported {:s} register {:s}".format(insn.mnemonic, reg)
            try:
                dst = self.emu.reg_read(self.regs[dst_reg])
                size = self.emu.reg_read(self.regs[size_reg])
                if src_reg is not None:
                    src = self.emu.reg_read(self.regs[src_reg])
                else:
                    src = 0
                if size > 0x1000_0000: # too large to emulate in Python (or the negative form of option B)
                    return "unsupported {:s} of size {:#x}".format(insn.mnemonic, size)
                if size:
                    if mnemonic.startswith("set"):
                        data = bytes([src & 0xff]) * size
                    else:
                        for page in range(src & self.page_mask, src + size, self.page_size):
                            if not self.map_page(page, emu_address=True):
                                return "cannot map {:#x}".format(self.from_emu(page))
                        # read all at first, so an overlapping copy works like memmove
                        data = bytes(self.emu.mem_read(src, size))
                    self.mem_write_hook(self.emu, self.unicorn.UC_MEM_WRITE, dst, size, int.from_bytes(data, "little"), None)
                    self.emu.mem_write(dst, data)
                    self.emu.reg_write(self.regs[dst_reg], dst + size)
                    self.emu.reg_write(self.regs[size_reg], 0)
                    if not mnemonic.startswith("set"):
                        self.emu.reg_write(self.regs[src_reg], src + size)
                self.write_pc(insn.address + 4)
                return None
            except self.unicorn.UcError as e:
                return str(e)

        def emulate_arm32_mrc(self, insn):
            """Proactively emulate `mrc p15, 0, Rt, c13, c0, {2,3,4}` (TLS); used for kernel too.
            Returns "skip" when the instruction is not such an mrc, None when handled, or
            an error string otherwise."""
            rt = None
            opc2 = None
            opcodes = bytes(insn.bytes)
            if len(opcodes) == 4:
                word = int.from_bytes(opcodes, "little")
                opc1 = (word >> 21) & 0x7
                crn = (word >> 16) & 0xf
                coproc = (word >> 8) & 0xf
                crm = word & 0xf
                is_mrc = (word & 0x0f10_0010) == 0x0e10_0010
                if is_mrc and opc1 == 0 and crn == 13 and coproc == 15 and crm == 0:
                    rt = (word >> 12) & 0xf
                    opc2 = (word >> 5) & 0x7
            if opc2 is None and insn.mnemonic == "mrc":
                operands = insn.op_str.lower()
                match = re.search(
                    r"p15,\s*#?(?:0x)?0,\s*r(\d+),\s*c13,\s*c0,\s*#?(?:0x)?([234])",
                    operands,
                )
                if match:
                    rt = int(match.group(1))
                    operand = match.group(2)
                    if operand.startswith("0x"):
                        opc2 = int(operand, 16)
                    else:
                        opc2 = int(operand, 10)
            if opc2 is None:
                return "skip"
            value = self.arm32_c13_c0.get(opc2)
            dst = "$r{:d}".format(rt)
            if value is None:
                return "unsupported mrc p15, #0, {:s}, c13, c0, #{:d}".format(dst[1:], opc2)
            if rt == 15:
                self.write_pc(insn.address + 4)
                return None
            if dst not in self.regs:
                return "unsupported mrc destination {:s}".format(dst)
            try:
                self.emu.reg_write(self.regs[dst], AddressUtil.normalize_address(value))
                self.write_pc(insn.address + 4)
                return None
            except self.unicorn.UcError as e:
                return str(e)

        def is_x86_avx2(self, mnemonic, operands):
            """Return True for an x86 AVX2 instruction that Unicorn cannot emulate correctly."""
            # Unicorn has no 256-bit ops nor vpbroadcast, and vzeroupper/vzeroall keep the upper halves
            if mnemonic in ("vzeroupper", "vzeroall", "xtest", "vpbroadcastb", "vpbroadcastd"):
                return True
            # the 256-bit ops used by the AVX2 string functions of glibc
            avx2_ops = (
                "vmovdqu", "vmovdqa", "vmovntdq", "vpmovmskb", "vpaddb", "vpand", "vpandn", "vpor", "vpxor",
                "vpcmpeqb", "vpcmpeqd", "vpcmpgtb", "vpminub", "vpminud",
            )
            if mnemonic in avx2_ops and "ymm" in operands:
                return True
            return False

        def emulate_x86_avx2(self, insn):
            """Emulate the AVX2 instructions chosen by is_x86_avx2, which Unicorn does not support."""
            from gef.core.utils import u2i

            def get_address(operand):
                # e.g., "ymmword ptr [rsi + rdx*2 - 0x20]"; a segment prefix is not used by the string functions
                match = re.fullmatch(r"\w+ ptr \[([^\]:]+)\]", operand)
                if not match:
                    raise ValueError("unsupported operand {:s}".format(operand))
                address = 0
                for sign, term in re.findall(r"([+-]?)\s*([^\s+-]+)", match.group(1)):
                    if re.fullmatch(r"0x[0-9a-f]+|\d+", term):
                        value = int(term, 0)
                    elif "*" in term:
                        reg, scale = term.split("*")
                        value = self.emu.reg_read(self.regs["$" + reg]) * int(scale)
                    elif term in ("rip", "eip"):
                        value = self.to_emu(insn.address + insn.size)
                    else:
                        value = self.emu.reg_read(self.regs["$" + term])
                    if sign == "-":
                        address -= value
                    else:
                        address += value
                return AddressUtil.normalize_address(address)

            def read_operand(operand, size):
                match = re.fullmatch(r"[xy]mm(\d+)", operand)
                if match:
                    value = self.emu.reg_read(getattr(x86_const, "UC_X86_REG_YMM" + match.group(1)))
                    return value.to_bytes(32, "little")[:size]
                address = get_address(operand)
                for page in (address, address + size - 1):
                    if not self.map_page(page, emu_address=True):
                        raise ValueError("cannot map {:#x}".format(self.from_emu(page)))
                return bytes(self.emu.mem_read(address, size))

            def write_operand(operand, data):
                # a VEX.128 destination clears the upper half of the YMM register
                match = re.fullmatch(r"[xy]mm(\d+)", operand)
                if match:
                    self.emu.reg_write(getattr(x86_const, "UC_X86_REG_YMM" + match.group(1)), int.from_bytes(data, "little"))
                    return
                address = get_address(operand)
                value = int.from_bytes(data, "little")
                self.mem_write_hook(self.emu, self.unicorn.UC_MEM_WRITE, address, len(data), value, None)
                self.emu.mem_write(address, data)
                return

            x86_const = self.unicorn.x86_const
            mnemonic = insn.mnemonic.lower()
            if hasattr(insn, "op_str"):
                operands = [x.strip() for x in insn.op_str.lower().split(",")]
            else:
                operands = [x.lower() for x in insn.operands]
            try:
                if mnemonic in ("vzeroupper", "vzeroall"):
                    if is_x86_64():
                        count = 16
                    else:
                        count = 8
                    for i in range(count):
                        reg = getattr(x86_const, "UC_X86_REG_YMM{:d}".format(i))
                        if mnemonic == "vzeroupper":
                            self.emu.reg_write(reg, self.emu.reg_read(reg) & ((1 << 128) - 1))
                        else:
                            self.emu.reg_write(reg, 0)
                elif mnemonic == "xtest":
                    # not in a transaction: ZF=1, and CF, PF, AF, SF, OF are cleared
                    eflags = self.emu.reg_read(self.regs["$eflags"])
                    self.emu.reg_write(self.regs["$eflags"], (eflags & ~0x8d5) | 0x40)
                elif mnemonic == "vpmovmskb":
                    data = read_operand(operands[1], 32)
                    mask = 0
                    for i in range(32):
                        if data[i] & 0x80:
                            mask |= 1 << i
                    # writing a 32-bit register clears the upper half of the 64-bit one
                    dst = operands[0]
                    if is_x86_64():
                        if dst.startswith("e"):
                            dst = "r" + dst[1:]
                        elif dst.endswith("d"):
                            dst = dst[:-1]
                    self.emu.reg_write(self.regs["$" + dst], mask)
                elif mnemonic in ("vpbroadcastb", "vpbroadcastd"):
                    if mnemonic == "vpbroadcastb":
                        width = 1
                    else:
                        width = 4
                    if operands[0].startswith("ymm"):
                        size = 32
                    else:
                        size = 16
                    write_operand(operands[0], read_operand(operands[1], width) * (size // width))
                elif mnemonic in ("vmovdqu", "vmovdqa", "vmovntdq"):
                    write_operand(operands[0], read_operand(operands[1], 32))
                else:
                    a = read_operand(operands[1], 32)
                    b = read_operand(operands[2], 32)
                    x = int.from_bytes(a, "little")
                    y = int.from_bytes(b, "little")
                    result = bytearray(32)
                    if mnemonic == "vpand":
                        result = (x & y).to_bytes(32, "little")
                    elif mnemonic == "vpandn":
                        result = (~x & y & ((1 << 256) - 1)).to_bytes(32, "little")
                    elif mnemonic == "vpor":
                        result = (x | y).to_bytes(32, "little")
                    elif mnemonic == "vpxor":
                        result = (x ^ y).to_bytes(32, "little")
                    elif mnemonic == "vpaddb":
                        for i in range(32):
                            result[i] = (a[i] + b[i]) & 0xff
                    elif mnemonic == "vpcmpeqb":
                        for i in range(32):
                            if a[i] == b[i]:
                                result[i] = 0xff
                    elif mnemonic == "vpcmpgtb":
                        for i in range(32):
                            if u2i(a[i], 8) > u2i(b[i], 8):
                                result[i] = 0xff
                    elif mnemonic == "vpminub":
                        for i in range(32):
                            result[i] = min(a[i], b[i])
                    elif mnemonic == "vpcmpeqd":
                        for i in range(0, 32, 4):
                            if a[i:i + 4] == b[i:i + 4]:
                                result[i:i + 4] = b"\xff\xff\xff\xff"
                    elif mnemonic == "vpminud":
                        for i in range(0, 32, 4):
                            x4 = int.from_bytes(a[i:i + 4], "little")
                            y4 = int.from_bytes(b[i:i + 4], "little")
                            result[i:i + 4] = min(x4, y4).to_bytes(4, "little")
                    write_operand(operands[0], bytes(result))
                self.write_pc(insn.address + insn.size)
                return None
            except (ValueError, KeyError, IndexError):
                return "unsupported {:s} {:s}".format(mnemonic, ", ".join(operands))
            except self.unicorn.UcError as e:
                return str(e)

        def zero_ymm_upper(self, mnemonic, operands):
            """Clear the upper half of the destination YMM after Unicorn runs a VEX.128 instruction, as real CPUs do."""
            # these read the first xmm operand without writing it
            not_written = (
                "vptest", "vtestps", "vtestpd", "vucomiss", "vucomisd", "vcomiss", "vcomisd",
                "vpcmpistri", "vpcmpestri", "vpcmpistrm", "vpcmpestrm",
            )
            if not mnemonic.startswith("v"):
                return
            if mnemonic in not_written:
                return
            match = re.match(r"xmm(\d+)\b", operands)
            if not match:
                return
            reg = getattr(self.unicorn.x86_const, "UC_X86_REG_YMM" + match.group(1))
            try:
                self.emu.reg_write(reg, self.emu.reg_read(reg) & ((1 << 128) - 1))
            except self.unicorn.UcError:
                pass
            return

        def step_one(self, insn):
            """Emulate one instruction; return None on success or a reason string on stop."""
            self.last_fault = None
            self.last_map_error = None
            self.current_segment = None
            mnemonic = insn.mnemonic.lower()
            op_str = insn.op_str.lower()
            if is_x86():
                if "gs:" in op_str:
                    self.current_segment = "gs"
                elif "fs:" in op_str:
                    self.current_segment = "fs"
            # arm32 TLS access via mrc p15 (handled directly for userland and kernel)
            if is_arm32():
                reason = self.emulate_arm32_mrc(insn)
                if reason != "skip":
                    return reason
            # arm64 LSE atomic instructions Unicorn cannot emulate (handled in-process)
            if is_arm64() and self.is_arm64_atomic(mnemonic):
                return self.emulate_arm64_atomic(insn)
            # arm64 MOPS instructions (e.g., memset of glibc 2.38+ on a CPU with FEAT_MOPS) are also handled in-process
            if is_arm64() and self.is_arm64_mops(mnemonic):
                return self.emulate_arm64_mops(insn)
            # x86 AVX2 instructions Unicorn cannot emulate (handled in-process)
            if is_x86() and self.is_x86_avx2(mnemonic, op_str):
                return self.emulate_x86_avx2(insn)
            # syscalls
            if self.is_syscall_insn(insn):
                return self.handle_syscall(insn)
            # default: single-step in Unicorn
            start = self.to_emu(insn.address)
            # End bound from the real address; must stay strictly above `start` even when
            # the instruction is a single byte at an odd address (common on x86), otherwise
            # Unicorn stops immediately without executing anything.
            end = start + max(1, insn.size)
            if is_mips():
                # Unicorn does not update the PC of MIPS when it stops at the end bound, and the end of a branch is
                # its delay slot. So use count=1 with the end that is never reached (a branch runs with its delay slot).
                end = 0
            self.write_pc(insn.address)
            # ARM: emu_start selects Thumb mode from bit 0 of the start address, so it
            # must be set when single-stepping Thumb code (otherwise Unicorn drops to ARM
            # mode and clears the cpsr T bit, breaking the rest of the run).
            if is_arm32() and (self.emu.reg_read(self.regs["$cpsr"]) & 0x20):
                start |= 1
            try:
                self.emu.emu_start(start, end, count=1)
            except self.unicorn.UcError as e:
                detail = str(e)
                if self.last_fault is not None:
                    address = self.last_fault.get("address")
                    if address is not None:
                        detail += " (access={:s}, addr={:#x}".format(self.last_fault.get("access", "?"), address)
                        if self.last_fault.get("map_error"):
                            detail += ", {:s}".format(self.last_fault["map_error"])
                        detail += ")"
                return detail
            finally:
                self.current_segment = None
            if is_x86():
                self.zero_ymm_upper(mnemonic, op_str)
            return None

        def run(self, kwargs):
            """Drive the linear emulation and print the unicorn-emulate style output."""
            start = kwargs["start_insn"]
            end = kwargs["end_insn"]
            nb_gadget = kwargs["nb_gadget"]

            # ARM32: bit 0 of the start address selects Thumb, so update the cpsr T bit that write_pc keeps
            if is_arm32():
                cpsr = self.emu.reg_read(self.regs["$cpsr"])
                self.emu.reg_write(self.regs["$cpsr"], (cpsr & ~0x20) | ((start & 1) << 5))
            self.write_pc(start)

            # unicorn fetches the next instruction even with count=1, so the end address needs a page
            # even if it is just a mark without any mapping (e.g., the return address of heap try-free).
            if end is not None and not self.map_page(end, translate=False):
                end_page = self.to_emu(end) & self.page_mask
                try:
                    self.emu.mem_map(end_page, self.page_size, Permission.ALL)
                    self.mapped.add(end_page)
                    self.synthetic_pages.add(end_page)
                except self.unicorn.UcError:
                    pass

            if not kwargs["only_insns"]:
                gef_print("========================= Initial registers =========================")
                self.print_regs()
                gef_print("========================= Starting emulation =========================")

            failed = None
            try:
                while True:
                    pc = self.from_emu(self.emu.reg_read(self.pc_reg))
                    if is_x86_16():
                        pc += self.emu.reg_read(self.unicorn.x86_const.UC_X86_REG_CS) << 4
                    if nb_gadget is None:
                        if end is not None and pc == end:
                            break
                        # safety cap so `-t`/`-n` runs cannot loop forever (e.g., when the
                        # target is never reached, such as emulating an unresolved PLT).
                        if self.count >= self.MAX_INSNS:
                            failed = "instruction limit reached ({:d})".format(self.MAX_INSNS)
                            break
                    elif self.count >= nb_gadget:
                        break
                    if not self.map_page(pc, translate=False):
                        if self.last_map_error:
                            detail = " ({:s})".format(self.last_map_error)
                        else:
                            detail = ""
                        failed = "cannot map {:#x}{:s}".format(pc, detail)
                        break
                    code = self.read_code(pc)
                    insn = self.disasm(code, pc)
                    if insn is None:
                        failed = "cannot disassemble {:#x}".format(pc)
                        break
                    self.show_insn(pc, code, insn)
                    reason = self.step_one(insn)
                    if reason is not None:
                        failed = reason
                        break
            except KeyboardInterrupt:
                failed = "interrupted"
            self.failed = failed

            # -q also shows the reason, otherwise an abnormal end looks like a complete run
            if failed is not None:
                gef_print("========================= Emulation failed =========================")
                gef_print("  --> {:s}".format(failed))

            if not kwargs["only_insns"]:
                gef_print("========================= Final registers =========================")
                self.print_regs()
                gef_print("========================= Modified memories (before | after) =========================")
                self.print_mems()
            return

        def step(self, insn):
            """Emulate one instruction and return a reason string on failure."""
            from gef.commands.debugging.context import ContextCodeCommand
            self.last_fault = None
            self.last_map_error = None
            self.last_map_source = None
            self.current_segment = None
            if is_x86():
                operands = " ".join(insn.operands).lower()
                if "gs:" in operands:
                    self.current_segment = "gs"
                elif "fs:" in operands:
                    self.current_segment = "fs"
            if not self.map_page(insn.address, translate=False):
                if self.last_map_error:
                    detail = " ({:s})".format(self.last_map_error)
                else:
                    detail = ""
                return "cannot map {:#x}{:s}".format(insn.address, detail)
            start = self.to_emu(insn.address)
            end = start + max(1, len(insn.opcodes))
            self.write_pc(insn.address)
            # ARM: emu_start selects Thumb mode from bit 0 of the start address (see step_one).
            if is_arm32() and (self.emu.reg_read(self.regs["$cpsr"]) & 0x20):
                start |= 1
            if is_arm32():
                rt = None
                opc2 = None
                if len(insn.opcodes) == 4:
                    word = int.from_bytes(bytes(insn.opcodes), "little")
                    opc1 = (word >> 21) & 0x7
                    crn = (word >> 16) & 0xf
                    coproc = (word >> 8) & 0xf
                    crm = word & 0xf
                    is_mrc = (word & 0x0f10_0010) == 0x0e10_0010
                    if is_mrc and opc1 == 0 and crn == 13 and coproc == 15 and crm == 0:
                        rt = (word >> 12) & 0xf
                        opc2 = (word >> 5) & 0x7
                if opc2 is None and insn.mnemonic == "mrc":
                    operands = ", ".join(insn.operands).lower()
                    match = re.search(
                        r"p15,\s*#?(?:0x)?0,\s*r(\d+),\s*c13,\s*c0,\s*#?(?:0x)?([234])",
                        operands,
                    )
                    if match:
                        rt = int(match.group(1))
                        operand = match.group(2)
                        if operand.startswith("0x"):
                            opc2 = int(operand, 16)
                        else:
                            opc2 = int(operand, 10)
                if opc2 is not None:
                    value = self.arm32_c13_c0.get(opc2)
                    dst = "$r{:d}".format(rt)
                    if value is None:
                        return "unsupported mrc p15, #0, {:s}, c13, c0, #{:d}".format(dst[1:], opc2)
                    if rt == 15:
                        self.write_pc(insn.address + 4)
                        return None
                    if dst not in self.regs:
                        return "unsupported mrc destination {:s}".format(dst)
                    try:
                        self.emu.reg_write(self.regs[dst], AddressUtil.normalize_address(value))
                        self.write_pc(insn.address + 4)
                        return None
                    except self.unicorn.UcError as e:
                        return str(e)
            if is_arm64() and self.is_arm64_atomic(insn.mnemonic.lower()):
                return self.emulate_arm64_atomic(insn)
            if is_arm64() and self.is_arm64_mops(insn.mnemonic.lower()):
                return self.emulate_arm64_mops(insn)
            if is_x86() and self.is_x86_avx2(insn.mnemonic.lower(), ", ".join(insn.operands).lower()):
                return self.emulate_x86_avx2(insn)
            # syscalls other than the emulated mmap/munmap/brk stop here instead of passing through
            if self.is_syscall_insn(insn):
                return self.handle_syscall(insn)
            try:
                self.emu.emu_start(start, end, count=1)
            except self.unicorn.UcError as e:
                recovered_pc = None
                if is_x86_32() and self.last_fault is not None:
                    fault = self.last_fault.get("address")
                    access = self.last_fault.get("access")
                    try:
                        target = ContextCodeCommand.get_branch_addr(insn)
                    except Exception:
                        target = None
                    if access in ("UC_MEM_FETCH_UNMAPPED", "UC_MEM_FETCH_PROT") and fault is not None and target is not None:
                        fault = AddressUtil.normalize_address(fault)
                        target = AddressUtil.normalize_address(target)
                        if fault != target:
                            if fault <= 0xffff and (target & 0xffff) == fault:
                                recovered_pc = target
                            elif fault <= 0xfffff and (target & 0xfffff) == fault:
                                recovered_pc = target
                if recovered_pc is not None:
                    self.last_fault["recovered_pc"] = recovered_pc
                    self.write_pc(recovered_pc)
                    return None
                return str(e)
            finally:
                self.current_segment = None
            if is_x86():
                self.zero_ymm_upper(insn.mnemonic.lower(), ", ".join(insn.operands).lower())
            return None

        def skip_to(self, saved, address):
            """Restore saved registers and continue at the given address."""
            for reg, value in saved.items():
                # the PC is set below
                if self.skip_register(reg) or self.regs[reg] == self.pc_reg:
                    continue
                try:
                    self.emu.reg_write(self.regs[reg], value)
                except self.unicorn.UcError:
                    pass
            # ARM: continue in the mode of the saved state, since bit 0 of the PC selects Thumb
            if is_arm32() and "$cpsr" in saved:
                self.emu.reg_write(self.pc_reg, self.to_emu(address) | ((saved["$cpsr"] >> 5) & 1))
            else:
                self.write_pc(address)
            return
