"""GEF debugging commands (category 01-e) extracted from the monolithic gef.py.

Assemble/disassemble/patch and the capstone-based helper commands.

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""
import argparse
import binascii
import itertools
import json
import os
import re
import sys

import gdb

from gef.commands.base import (
    ContextManager,
    GenericCommand,
    only_if_gdb_running,
    parse_args,
    register_command,
    require_arch_set,
)
from gef.core import runtime
from gef.core.address import AddressUtil, Endian
from gef.core.cache import Cache
from gef.core.color import err, gef_print, info, warn
from gef.core.config import Config
from gef.core.http import http_get
from gef.core.instruction import Disasm
from gef.core.memory import read_memory
from gef.core.process import is_arm32, is_arm32_cortex_m, is_mips
from gef.core.registers import get_register
from gef.core.symbols import ModuleLoader
from gef.core.unicorn import UnicornKeystoneCapstone
from gef.core.utils import GEF_TEMP_DIR, GefUtil


@register_command
class CapstoneDisassembleCommand(GenericCommand):
    """Use capstone disassembly framework to disassemble code."""

    _cmdline_ = "capstone-disassemble"
    _category_ = "01-e. Debugging Support - Assemble"
    _repeat_ = True
    _aliases_ = ["cs-dis", "pdisas", "nearpc"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", nargs="?",
                        help="the address to disassemble. (default: current_arch.pc)")
    parser.add_argument("-l", "--length", type=AddressUtil.parse_address,
                        help="the length to disassemble. (default: capstone_disassemble.nb_lines_code_default)")
    parser.add_argument("args", metavar="ARGS", nargs="*", help="arguments for capstone. see following example.")
    _syntax_ = parser.format_help()

    valid_arch_modes = {
        "ARM" : ["ARM", "THUMB"],
        "ARM64" : ["ARM"],
        "MIPS" : ["32", "64"],
        "PPC" : ["32", "64"],
        "SPARC" : ["32", "32PLUS", "64"],
        "X86" : ["16", "32", "64"],
    }

    _example_ = "\n".join([
        "{0:s} -l 50 $pc                             # dump from $pc up to 50 lines later",
        "{0:s} -l 50 $pc arch=ARM mode=ARM endian=1  # specify arch, mode and endian (1:big endian)",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Available architectures and modes:",
        *[" - {:8s} {}".format(arch, " / ".join(modes)) for arch, modes in valid_arch_modes.items()],
    ])

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        self.add_setting("nb_lines_code_default", 50, "Number of instructions if no length is specified.")
        return

    @parse_args
    @only_if_gdb_running
    @ModuleLoader.load_capstone
    @require_arch_set
    def do_invoke(self, args):
        # LOCATION is optional, so argparse takes the first KEY=VALUE as LOCATION when it is omitted.
        # LOCATION is parsed here, since gdb evaluates such a string as an assignment (e.g., `code=4142`).
        if args.location is not None and "=" in args.location:
            args.args.insert(0, args.location)
            args.location = None

        kwargs = {}
        for arg in args.args:
            if "=" in arg:
                key, value = arg.split("=", 1)
                if key not in ("arch", "mode", "endian", "nb_prev", "code"):
                    err("Invalid argument: {:s}".format(key))
                    return
                if key == "endian":
                    if value not in ("0", "1"):
                        err("endian must be 0 or 1")
                        return
                    value = value == "1"
                elif key == "nb_prev":
                    try:
                        value = int(value, 0)
                    except ValueError:
                        err("Invalid nb_prev")
                        return
                    if value < 0:
                        err("Invalid nb_prev")
                        return
                elif key == "code":
                    try:
                        bytes.fromhex(value)
                    except ValueError:
                        err("Invalid code")
                        return
                kwargs[key] = value
            else:
                err("ARGS must be KEY=VALUE style")
                return

        if args.length is not None and args.length <= 0:
            err("--length must be greater than zero")
            return

        length = args.length or Config.get_gef_setting("capstone_disassemble.nb_lines_code_default")
        pc = runtime.current_arch.pc
        if is_arm32() or is_arm32_cortex_m():
            pc &= ~1 # Thumb sets the LSB of current_arch.pc
        if args.location is None:
            location = pc
        else:
            try:
                location = AddressUtil.parse_address(args.location)
            except (gdb.error, ValueError):
                err("Invalid address")
                return

        # the repeated runs continue from the end of the previous one, which already showed nb_prev lines
        if self.repeat_count:
            kwargs.pop("nb_prev", None)

        try:
            skip = length * self.repeat_count
            for insn in Disasm.capstone_disassemble(location, length, skip=skip, **kwargs):
                if insn.address == pc:
                    msg = " -> {:s}".format(insn.colored_text(10, highlight=True))
                else:
                    # other lines are not executed now, so the current registers do not tell the branch target
                    msg = "    {:s}".format(insn.colored_text(10, highlight=False, use_regs=False))
                gef_print(msg)
        except AttributeError:
            err("Maybe unsupported architecture")
        except gdb.error:
            pass
        return


@register_command
class AssembleCommand(GenericCommand):
    """Assemble inline code using Keystone."""

    _cmdline_ = "asm"
    _category_ = "01-e. Debugging Support - Assemble"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", dest="arch", help="specify the architecture. (default: current_arch.arch, or X86)")
    parser.add_argument("-m", dest="mode", help="specify the mode. (default: current_arch.mode, or 64)")
    parser.add_argument("-e", dest="big_endian", action="store_true", help="use big-endian.")
    parser.add_argument("-s", dest="as_shellcode", action="store_true", help="output like shellcode style.")
    parser.add_argument("-l", dest="overwrite_location", metavar="LOCATION",
                        type=AddressUtil.parse_address, help="write to memory address.")
    parser.add_argument("-H", "--hex", action="store_true", help="show in hex style.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-i", "--infile", metavar="FILE", help="read assembly from a file.")
    group.add_argument("instruction", metavar="INSTRUCTION", nargs="*", default=[], help="the code to assemble.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        '{0:s} -a X86 -m 64 "mov rax, qword ptr [rax] ; inc rax ;"',
        '{0:s} -a X86 -m 32 "mov eax, dword ptr [eax] ; inc eax ;"',
        '{0:s} -a X86 -m 16 "mov ax, word ptr [bx] ; inc ax"',
        '{0:s} -a ARM -m ARM      "sub r1, r2, r3"',
        '{0:s} -a ARM -m ARM -e   "sub r1, r2, r3"',
        '{0:s} -a ARM -m THUMB    "movs r4, #0xf0"',
        '{0:s} -a ARM -m THUMB -e "movs r4, #0xf0"',
        '{0:s} -a ARM -m ARM+V8   "crc32b r1, r2, r3"',
        '{0:s} -a ARM64 -m ARM    "ldr w1, [sp, #0x8]"',
        '{0:s} -a MIPS -m 32    "and $9, $6, $7"',
        '{0:s} -a MIPS -m 32 -e "and $9, $6, $7"',
        '{0:s} -a MIPS -m 64    "and $9, $6, $7"',
        '{0:s} -a MIPS -m 64 -e "and $9, $6, $7"',
        '{0:s} -a PPC -m 32 -e "add 1, 2, 3"',
        '{0:s} -a PPC -m 64    "add 1, 2, 3"',
        '{0:s} -a PPC -m 64 -e "add 1, 2, 3"',
        '{0:s} -a SPARC -m 32 -e "add %g1, %g2, %g3"',
        '{0:s} -a SPARC -m 32PLUS -e "add %g1, %g2, %g3"',
        '{0:s} -a SPARC -m 64 -e "add %g1, %g2, %g3"',
        '{0:s} -a S390X -m 64 -e "a %r0, 4095(%r15,%r1)"',
        '{0:s} -i code.asm',
    ]).format(_cmdline_)

    @parse_args
    @ModuleLoader.load_keystone
    def do_invoke(self, args):
        # the omitted one of -a and -m comes from runtime.current_arch (it is set by `file` even if not alive), or X86:64
        if args.arch is not None:
            arch_s = args.arch
        elif runtime.current_arch is not None:
            arch_s = runtime.current_arch.arch
        else:
            arch_s = "X86"
        if args.mode is not None:
            mode_s = args.mode
        elif runtime.current_arch is not None and runtime.current_arch.arch == arch_s:
            mode_s = runtime.current_arch.mode
        elif arch_s == "X86":
            mode_s = "64"
        else:
            # keystone gives no error so check here
            err("A mode (-m) must be provided")
            return
        if args.arch is None and runtime.current_arch is not None:
            big_endian = args.big_endian or Endian.is_big_endian()
        else:
            big_endian = args.big_endian

        if arch_s in ["SPARC", "S390X"] and not big_endian:
            # keystone gives no error so check here
            err("A big endian flag (-e) must be provided")
            return
        try:
            arch, mode = UnicornKeystoneCapstone.get_keystone_arch(arch=arch_s, mode=mode_s, endian=big_endian)
        except AttributeError:
            if args.arch is None:
                err("Unsupported architecture: {:s}:{:s}".format(arch_s, mode_s))
            else:
                self.usage()
            return
        arch_mode_s = ":".join([arch_s, mode_s])
        if big_endian:
            endian_s = "big"
        else:
            endian_s = "little"

        if args.infile is not None:
            try:
                # utf-8-sig skips the BOM
                with open(args.infile, encoding="utf-8-sig") as file:
                    insns = file.read().strip()
            except (OSError, UnicodeError) as e:
                err("Cannot read file {:s}: {:s}".format(args.infile, str(e)))
                return
        else:
            insns = " ".join(args.instruction).strip()
        if args.overwrite_location is not None:
            location = args.overwrite_location
        else:
            location = 0x1000
        info("Assembling for {:s} ({:s} endian)".format(arch_mode_s, endian_s))
        raw = UnicornKeystoneCapstone.keystone_assemble(insns, arch, mode, addr=location, raw=True)
        if not raw:
            gef_print("(Invalid)")
            return

        if args.overwrite_location is not None:
            gdb.execute("patch hex {:#x} {:s}".format(location, raw.hex()))
            return

        if args.hex and not args.as_shellcode:
            res = raw.hex()
        else:
            res = "".join("\\x{:02x}".format(byte) for byte in raw)
        if args.as_shellcode:
            gef_print('sc = ""')
            res = 'sc += "{:s}"'.format(res)
        # the comment must be one line, so join the lines of -i
        lines = [line.strip() for line in insns.splitlines() if line.strip()]
        gef_print("{:60s} # {:s}".format(res, "; ".join(lines)))
        return


@register_command
class DisassembleCommand(GenericCommand):
    """Disassemble inline code using Capstone."""

    _cmdline_ = "dasm"
    _category_ = "01-e. Debugging Support - Assemble"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", dest="arch", help="specify the architecture. (default: current_arch.arch, or X86)")
    parser.add_argument("-m", dest="mode", help="specify the mode. (default: current_arch.mode, or 64)")
    parser.add_argument("-e", dest="big_endian", action="store_true", help="use big-endian.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-i", "--infile", metavar="FILE", help="read hex code from a file.")
    group.add_argument("hex_code", metavar="HEX_CODE", nargs="*", default=[], help="the hex code to disassemble.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        '{0:s} -a X86 -m 64 "488b00 48ffc0"',
        '{0:s} -a X86 -m 32 "8b00 40"',
        '{0:s} -a X86 -m 16 "8b07 40"',
        '{0:s} -a ARM -m ARM      "031042e0"',
        '{0:s} -a ARM -m ARM -e   "e0421003"',
        '{0:s} -a ARM -m THUMB    "f024"',
        '{0:s} -a ARM -m THUMB -e "24f0"',
        '{0:s} -a ARM -m ARM+V8   "431002e1"',
        '{0:s} -a ARM64 -m ARM    "e10b40b9"',
        '{0:s} -a MIPS -m 32    "2448c700"',
        '{0:s} -a MIPS -m 32 -e "00c74824"',
        '{0:s} -a MIPS -m 64    "2448c700"',
        '{0:s} -a MIPS -m 64 -e "00c74824"',
        '{0:s} -a PPC -m 32 -e "7c221a14"',
        '{0:s} -a PPC -m 64    "141a227c"',
        '{0:s} -a PPC -m 64 -e "7c221a14"',
        '{0:s} -a SPARC -m 32 -e "86004002"',
        '{0:s} -a SPARC -m 32PLUS -e "86004002"',
        '{0:s} -a SPARC -m 64 -e "86004002"',
        '{0:s} -a RISCV -m 32 "97c10600"',
        '{0:s} -a RISCV -m 64 "97c10600"',
        '{0:s} -a S390X -m 64 -e "5a0f1fff"',
        '{0:s} -a M68K -m 32 -e "9dce"',
        '{0:s} -a LOONGARCH -m 64 "89001500" # capstone v6.x~',
        '{0:s} -a LOONGARCH -m 32 "89001500" # capstone v6.x~',
        '{0:s} -a ALPHA -m 64    "0b00bd27" # capstone v6.x~',
        '{0:s} -a ALPHA -m 64 -e "27bd000b" # capstone v6.x~',
        '{0:s} -a HPPA -m 32 -e "0fc01299" # capstone v6.x~',
        '{0:s} -a HPPA -m 64 -e "0fc01299" # capstone v6.x~',
        '{0:s} -i code.hex',
    ]).format(_cmdline_)

    @parse_args
    @ModuleLoader.load_capstone
    def do_invoke(self, args):
        # the omitted one of -a and -m comes from runtime.current_arch (it is set by `file` even if not alive), or X86:64
        if args.arch is not None:
            arch_s = args.arch
        elif runtime.current_arch is not None:
            arch_s = runtime.current_arch.arch
        else:
            arch_s = "X86"
        if args.mode is not None:
            mode_s = args.mode
        elif runtime.current_arch is not None and runtime.current_arch.arch == arch_s:
            mode_s = runtime.current_arch.mode
        elif arch_s == "X86":
            mode_s = "64"
        else:
            err("A mode (-m) must be provided")
            return
        if args.arch is None and runtime.current_arch is not None:
            big_endian = args.big_endian or Endian.is_big_endian()
        else:
            big_endian = args.big_endian

        if arch_s in ["SPARC", "S390X", "M68K", "HPPA"] and not big_endian:
            # capstone gives no error so check here
            err("A big endian flag (-e) must be provided")
            return
        try:
            arch, mode = UnicornKeystoneCapstone.get_capstone_arch(arch=arch_s, mode=mode_s, endian=big_endian)
        except AttributeError:
            if args.arch is None:
                err("Unsupported architecture: {:s}:{:s}".format(arch_s, mode_s))
            else:
                self.usage()
            return
        arch_mode_s = ":".join([arch_s, mode_s])
        if big_endian:
            endian_s = "big"
        else:
            endian_s = "little"

        if args.infile is not None:
            try:
                # utf-8-sig skips the BOM
                with open(args.infile, encoding="utf-8-sig") as file:
                    insns = file.read()
            except (OSError, UnicodeError) as e:
                err("Cannot read file {:s}: {:s}".format(args.infile, str(e)))
                return
        else:
            insns = " ".join(args.hex_code)
        insns = "".join(insns.split())
        try:
            insns = binascii.unhexlify(insns)
        except ValueError: # binascii.Error, or a non-ASCII character
            err("Invalid format")
            return

        info("Disassembling {:d} bytes for {:s} ({:s} endian)".format(
            len(insns), arch_mode_s, endian_s,
        ))

        capstone = sys.modules["capstone"]
        try:
            cs = capstone.Cs(arch, mode)
        except capstone.CsError:
            err("CsError")
            return
        cs.detail = True

        consumed = 0
        for insn in cs.disasm(insns, 0x0):
            b = binascii.hexlify(insn.bytes).decode("utf-8")
            gef_print("{:>#6x}:\t{:<10s}\t{:s}\t{:s}".format(insn.address, b, insn.mnemonic, insn.op_str))
            consumed = insn.address + insn.size
        if consumed < len(insns):
            warn("Undecoded bytes at {:#x}: {:s}".format(consumed, insns[consumed:].hex()))
        return


@register_command
class AsmListCommand(GenericCommand):
    """List general instructions by capstone (x64/x86 only)."""

    _cmdline_ = "asm-list"
    _category_ = "01-e. Debugging Support - Assemble"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", dest="arch", help="specify the architecture. (default: current_arch.arch, or X86)")
    parser.add_argument("-m", dest="mode", help="specify the mode. (default: current_arch.mode, or 64)")
    parser.add_argument("-e", dest="big_endian", action="store_true", help="use big-endian.")
    parser.add_argument("-b", dest="nbyte", type=int, help="filter by the instruction length in bytes.")
    parser.add_argument("-f", dest="include", action="append",
                        help="show only the lines with the specified string. (all of them must match)")
    parser.add_argument("-v", dest="exclude", action="append", help="hide the lines with the specified string.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -a X86 -m 64",
        "{0:s} -a X86 -m 32",
        "{0:s} -a X86 -m 16",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "- F0 (LOCK prefix) is ignored",
        "- F2/F3 (REPNE/REP prefix) are ignored",
        "- 2E/36/3E/26/64/65 (CS/SS/DS/ES/FS/GS override prefix) are ignored",
        "- 2E/3E (branch hint prefix) are ignored",
        "- 66 (operand size prefix) is included",
        "- 67 (address size prefix) is included only in the entries that have it (e.g., jecxz, loop)",
        "- 40-4F (REX prefix) are ignored",
        "- C4/C5 (VEX prefix) are ignored",
        "- 8F (XOP prefix) is ignored",
        "- 62 (EVEX prefix) is ignored",
    ])

    cache = None

    def listup_x86(self, arch, mode):
        if self.cache is None:
            self.cache = {}
        if (arch, mode) in self.cache:
            return self.cache[arch, mode]

        capstone = sys.modules["capstone"]
        if mode == capstone.CS_MODE_16:
            bits = 16
        elif mode == capstone.CS_MODE_32:
            bits = 32
        else:
            bits = 64

        DISP64 = "1122334455667788"
        DISP32 = "11223344"
        DISP16 = "1122"
        DISP8 = "11"

        @Cache.cache_this_session
        def get_typical_bytecodes_modrm(reg_value, addr16):
            mod_list = range(4)
            assert 0 <= reg_value <= 7
            reg_list = [reg_value]
            rm_list = [0, 0b100] # The correct value is range(8), but it is reduced for speed.
            sib_list = [0, 0b01001001] # The correct value is range(256), but it is reduced for speed.

            bytecodes = []
            for mod, reg, rm in itertools.product(mod_list, reg_list, rm_list):
                modrm = "{:02X}".format((mod << 6) | (reg << 3) | rm)
                if addr16:
                    # the 16-bit addressing has no SIB, and its displacement is 16-bit
                    if mod == 0b01: # [REG + disp8]
                        bytecode = modrm + DISP8
                    elif mod == 0b10: # [REG + disp16]
                        bytecode = modrm + DISP16
                    else: # [REG] or REG (rm=110 of mod=00 is [disp16], but rm is 000 or 100 here)
                        bytecode = modrm
                elif mod == 0b00:
                    if rm == 0b101: # special case; [REG + disp32]
                        bytecode = modrm + DISP32
                    elif rm == 0b100: # use sib; [INDEX * SCALE + BASE]
                        bytecode = []
                        for sib in sib_list:
                            b = modrm + "{:02X}".format(sib)
                            bytecode.append(b)
                    else: # [REG]
                        bytecode = modrm
                elif mod == 0b01:
                    if rm == 0b100: # use sib; [INDEX * SCALE + BASE + disp8]
                        bytecode = []
                        for sib in sib_list:
                            b = modrm + "{:02X}".format(sib) + DISP8
                            bytecode.append(b)
                    else: # [REG + disp8]
                        bytecode = modrm + DISP8
                elif mod == 0b10:
                    if rm == 0b100: # use sib; [INDEX * SCALE + BASE + disp32]
                        bytecode = []
                        for sib in sib_list:
                            b = modrm + "{:02X}".format(sib) + DISP32
                            bytecode.append(b)
                    else: # [REG + disp32]
                        bytecode = modrm + DISP32
                elif mod == 0b11: # REG
                    bytecode = modrm
                if isinstance(bytecode, list):
                    bytecodes.extend(bytecode)
                else:
                    bytecodes.append(bytecode)
            return bytecodes

        def get_typical_bytecodes(opcodes):
            tokens = opcodes.split()
            # 67 switches the address size (16-bit <-> 32-bit, 64-bit -> 32-bit)
            addr16 = (bits == 16 and "67" not in tokens) or (bits == 32 and "67" in tokens)
            bytecodes = []
            for operand in tokens:
                if operand in ["ib", "cb"]:
                    bytecode = [DISP8]
                elif operand in ["iw", "cw"]:
                    bytecode = [DISP16]
                elif operand in ["id", "cd"]:
                    bytecode = [DISP32]
                elif operand in ["iq"]:
                    bytecode = [DISP64]
                elif operand in ["/0", "/1", "/2", "/3", "/4", "/5", "/6", "/7"]:
                    bytecode = get_typical_bytecodes_modrm(int(operand[1]), addr16)
                elif operand == "/r":
                    bytecode = get_typical_bytecodes_modrm(0, addr16)
                elif operand.endswith(("+r", "+i")):
                    b = int(operand.split("+")[0], 16)
                    bytecode = ["{:02X}".format(b + x) for x in range(8)]
                else:
                    bytecode = [operand]
                bytecodes.append(bytecode)
            return ["".join(b) for b in itertools.product(*bytecodes)]

        def parse_x86_json(x86):
            x86 = x86.split(b"// ${JSON:BEGIN}", 1)[1].split(b"// ${JSON:END}", 1)
            if len(x86) != 2:
                raise ValueError("Missing JSON end marker")
            x86 = json.loads(x86[0])
            if not isinstance(x86, dict) or not isinstance(x86.get("instructions"), list):
                raise ValueError("Missing instruction list")
            for insn in x86["instructions"]:
                if not isinstance(insn, list) or len(insn) < 5:
                    raise ValueError("Invalid instruction entry")
                if not isinstance(insn[1], str):
                    raise ValueError("Invalid operands")
                if not isinstance(insn[3], str) or not insn[3].strip() or not isinstance(insn[4], str):
                    raise ValueError("Invalid opcode or attributes")
            return x86

        def load_x86_json():
            x86data_js = os.path.join(GEF_TEMP_DIR, "x86data.js")
            if os.path.exists(x86data_js) and os.path.getsize(x86data_js) > 0:
                try:
                    return parse_x86_json(open(x86data_js, "rb").read())
                except (IndexError, ValueError, UnicodeDecodeError):
                    # a broken cache (e.g., an HTML page of a captive portal, or a file cut by no space), so get it again
                    os.unlink(x86data_js)

            url = "https://raw.githubusercontent.com/MarcoApollonio02/gef/dev/asmdb/x86data.js"
            x86 = http_get(url)
            if x86 is None:
                err("Connection timed out: {:s}".format(url))
                return None
            try:
                parsed = parse_x86_json(x86)
            except (IndexError, ValueError, UnicodeDecodeError) as e:
                err("Invalid instruction data: {!s}".format(e))
                return None

            # cache it after the validation, through a temporary file, since another gdb may read it
            try:
                fd, tmp_path = GefUtil.mkstemp(prefix="x86data-")
                with os.fdopen(fd, "wb") as f:
                    f.write(x86)
                os.replace(tmp_path, x86data_js)
            except OSError as e:
                warn("Failed to cache instruction data: {!s}".format(e))
            return parsed

        # load capstone
        try:
            cs = capstone.Cs(arch, mode)
        except capstone.CsError:
            err("CsError")
            return None

        # default instruction set
        try:
            x86 = load_x86_json()
        except OSError as e:
            err("Failed to load instruction data: {!s}".format(e))
            return None
        if x86 is None:
            return None
        # manually added
        x86_insns = x86["instructions"]
        # [opcode_str, unused, unused, opcodes, attr]
        x86_insns.append(["icebp", "", "", "F1", "Undocumented"])
        x86_insns.append(["salc", "", "", "D6", "Undocumented"])
        #x86_insns.append(["umov", "", "", "0F 10 /r", "Undocumented"]) # used by another opcode
        #x86_insns.append(["umov", "", "", "0F 11 /r", "Undocumented"]) # used by another opcode
        #x86_insns.append(["umov", "", "", "0F 12 /r", "Undocumented"]) # used by another opcode
        #x86_insns.append(["umov", "", "", "0F 13 /r", "Undocumented"]) # used by another opcode
        #x86_insns.append(["loadall", "", "", "0F 05", "Undocumented"]) # used by another opcode
        #x86_insns.append(["loadall", "", "", "0F 07", "Undocumented"]) # used by another opcode
        #x86_insns.append(["xbts", "", "", "0F A6", "Undocumented"]) # removed now
        #x86_insns.append(["ibts", "", "", "0F A7", "Undocumented"]) # removed now

        # The bytes made from the pattern of an entry may be another instruction that has its own exact entry
        # (e.g., 0F 01 /7 of invlpg makes 0F 01 F8 of swapgs), so the exact entries go first to claim them.
        exact_insns = []
        pattern_insns = []
        for insn in x86_insns:
            for token in insn[3].split():
                if token in ["/r", "/0", "/1", "/2", "/3", "/4", "/5", "/6", "/7"] or token.endswith(("+r", "+i")):
                    pattern_insns.append(insn)
                    break
            else:
                exact_insns.append(insn)
        x86_insns = exact_insns + pattern_insns

        # parse it
        valid_patterns = []
        seen_patterns = set()
        for insn in x86_insns:
            opcodes = insn[3]
            attr = insn[4].split()

            # x86data is for the 32-bit mode, but the operand size of the 16-bit mode is 16-bit without 66
            if bits == 16:
                tokens = opcodes.split()
                if "66" in tokens:
                    swap = {"iw": "id", "cw": "cd"}
                else:
                    swap = {"id": "iw", "cd": "cw"}
                opcodes = " ".join(swap.get(x, x) for x in tokens)

            # X86 is only for the 16/32-bit mode, X64 is only for the 64-bit mode
            if "X86" in attr and bits == 64:
                continue
            if "X64" in attr and bits != 64:
                continue

            # filter ignore prefix pattern
            if "REX.W" in opcodes.split():
                continue
            if "VEX" in opcodes.split()[0].split("."):
                continue
            if "EVEX" in opcodes.split()[0].split("."):
                continue
            if "XOP" in opcodes.split()[0].split("."):
                continue

            # e.g., "FF /2" -> ["FF10", "FF5011", ...]
            try:
                bytecodes = get_typical_bytecodes(opcodes)
                # moffs is only in the operands, and its size is the address size (e.g., A1 of `mov eax, moff32`)
                if "moff" in insn[1]:
                    disp = {16: DISP16, 32: DISP32, 64: DISP64}[bits]
                    bytecodes = [b + disp for b in bytecodes]
                bytecodes = [(hex_code, bytes.fromhex(hex_code)) for hex_code in bytecodes]
            except ValueError:
                err("Invalid opcode data: {:s}".format(opcodes))
                return None

            # check it is valid or not
            for hex_code, code in bytecodes:
                # dup check
                if hex_code in seen_patterns:
                    continue
                # disasm
                asms = list(cs.disasm(code, 0))
                # the instruction must use up the code (e.g., `mov cr` ignores mod, and ud1 of capstone has no ModRM)
                if not asms or sum(x.size for x in asms) != len(code):
                    continue
                # capstone splits 9B of fsave etc. as `wait`
                if len(asms) > 1 and not opcodes.startswith("9B"):
                    continue
                opstr = "; ".join(asm.mnemonic + " " + asm.op_str for asm in asms)
                # add
                valid_patterns.append([hex_code, opstr, opcodes, attr])
                seen_patterns.add(hex_code)

        self.cache[arch, mode] = valid_patterns
        return valid_patterns

    @parse_args
    @ModuleLoader.load_capstone
    def do_invoke(self, args):
        # the omitted one of -a and -m comes from runtime.current_arch (it is set by `file` even if not alive), or X86:64
        if args.arch is not None:
            arch_s = args.arch
        elif runtime.current_arch is not None:
            arch_s = runtime.current_arch.arch
        else:
            arch_s = "X86"
        if args.mode is not None:
            mode_s = args.mode
        elif runtime.current_arch is not None and runtime.current_arch.arch == arch_s:
            mode_s = runtime.current_arch.mode
        else:
            mode_s = "64"

        if arch_s != "X86":
            err("Only x86/x64 is supported")
            return
        if args.big_endian:
            err("X86 is not big endian")
            return
        try:
            arch, mode = UnicornKeystoneCapstone.get_capstone_arch(arch=arch_s, mode=mode_s, endian=False)
        except AttributeError:
            self.usage()
            return

        # list bytecode pattern
        patterns = self.listup_x86(arch, mode)

        if patterns is None:
            err("Failed to list entries")
            return

        # filter and print
        self.out = []
        fmt = "{:22s} {:70s} {:22s} {!s}"
        legend = ["Hex code", "Assembly code", "Opcode", "Attributes"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        for hex_code, opstr, opcodes, attr in patterns:
            # byte length filter
            if args.nbyte is not None and args.nbyte * 2 != len(hex_code):
                continue

            # keyword filter
            line = "{:22s} {:70s} {:22s} {!s}".format(hex_code, opstr, opcodes, ",".join(attr))
            if args.include and any(f not in line for f in args.include):
                continue
            if args.exclude and any(f in line for f in args.exclude):
                continue

            # not filtered
            self.out.append(line)

        gef_print("\n".join(self.out), less=not args.no_pager)
        return


@register_command
class IiCommand(GenericCommand):
    """Shortcut `x/50i $pc` with opcode bytes."""

    _cmdline_ = "ii"
    _category_ = "01-e. Debugging Support - Assemble"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", nargs="?", type=AddressUtil.parse_address,
                        help="the dump start address.")
    parser.add_argument("-l", "--length", type=lambda x: AddressUtil.parse_address(x, signed=True), default=50,
                        help="the number of instructions to dump.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    def ii(self, addr, N):
        if N <= 0:
            err("Invalid instruction count")
            return

        # x/Ni discards all the output if it fails to read in the middle, so count the readable instructions first
        arch = gdb.selected_frame().architecture()
        count = 0
        next_addr = addr
        while count < N:
            try:
                insn = arch.disassemble(next_addr)[0]
            except gdb.MemoryError:
                break
            next_addr = insn["addr"] + insn["length"]
            count += 1
        if count == 0:
            err("Memory read error")
            return

        # get instruction size
        # x/Ni also prints the delay slot of the last branch, so the sizes are of the printed lines
        try:
            res = gdb.execute("x/{:d}i {:#x}".format(count, addr), to_string=True).splitlines()
            insns = arch.disassemble(addr, count=len(res))
        except gdb.MemoryError:
            err("Memory read error")
            return
        insn_sizes = [(insn["addr"], insn["length"]) for insn in insns]
        max_insn_width = max([x[1] for x in insn_sizes], default=0) * 2

        # print
        for i, line in enumerate(res):
            addr, size = insn_sizes[i]
            if is_mips():
                # the address of MIPS16e and microMIPS has the ISA bit
                addr &= ~1
            bytecode = read_memory(addr, size)
            bytecode_hex = "{:{:d}s}".format(bytecode.hex(), max_insn_width)

            line = line.rstrip()
            line = line.expandtabs(8)

            # get position to split
            # [x64]
            # "0x55555555aac0:      endbr64"
            # "0x55555555aac4:      xor    ebp,ebp"
            #                ^
            # [arm]
            # "0x10340 <_start>:    mov.w   r11, #0"
            # "0x10344 <_start+4>:  mov.w   lr, #0"
            #         ^
            # Since it depends on the presence or absence of symbols, it must be calculated line by line each time.
            pos = None
            r = re.search("[: ]", line[3:])
            if r:
                pos = 3 + r.span()[0]

            if pos is None:
                # something is wrong
                gef_print(line)
            else:
                gef_print(line[:pos] + ": " + bytecode_hex + " " + line[pos:])
        return

    @parse_args
    @only_if_gdb_running
    @require_arch_set
    def do_invoke(self, args):
        if args.location is None:
            if is_arm32() or is_arm32_cortex_m():
                # runtime.current_arch.pc has the LSB for Thumb, but gdb decides the mode of $pc by mapping symbols and CPSR
                location = get_register("$pc")
            else:
                location = runtime.current_arch.pc
        else:
            location = args.location

        if (is_arm32() or is_arm32_cortex_m()) and location & 1:
            # forcing Thumb also misreads the following ARM functions, so mapping symbols take precedence
            with ContextManager.gdb_parameter("arm fallback-mode", "thumb"):
                self.ii(location & ~1, args.length)
        else:
            self.ii(location, args.length)
        return
