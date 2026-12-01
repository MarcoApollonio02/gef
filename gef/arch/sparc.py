"""GEF architecture family: sparc. Extracted verbatim from gef.py by Task 6."""

import abc
import ctypes
import enum
import struct

import gdb

from gef.core import runtime
from gef.core.arch_base import Architecture
from gef.core.address import AddressUtil
from gef.core.color import Color
from gef.core.elf import Elf
from gef.core.memory import (read_int_from_memory, read_cstring_from_memory,
                             read_memory, write_memory, is_valid_addr,
                             u8, u16, u32, u64)
from gef.core.process import is_alive, is_sparc32plus
from gef.core.registers import get_register
from gef.core.utils import GefUtil, u2i


class SPARC(Architecture):
    """GEF representation of SPARC-32 architecture."""

    arch = "SPARC"
    mode = "32"

    load_condition = [
        Elf.EM_SPARC,
        "SPARC",
        "SPARC32",
        "SPARC:V8",
    ]

    # http://www.cse.scu.edu/~atkinson/teaching/sp05/259/sparc.pdf
    all_registers = [
        "$g0", "$g1", "$g2", "$g3", "$g4", "$g5", "$g6", "$g7",
        "$o0", "$o1", "$o2", "$o3", "$o4", "$o5", "$sp", "$o7",
        "$l0", "$l1", "$l2", "$l3", "$l4", "$l5", "$l6", "$l7",
        "$i0", "$i1", "$i2", "$i3", "$i4", "$i5", "$fp", "$i7",
        "$y", "$psr", "$wim", "$tbr", "$pc", "$npc", "$fsr", "$csr",
    ]
    alias_registers = {
        "$g0": "$zero", "$g7": "$tp", "$sp": "$o6", "$fp": "$i6",
    }
    flag_register = "$psr"
    flags_table = {
        23: "negative",
        22: "zero",
        21: "overflow",
        20: "carry",
        7: "supervisor",
        5: "trap",
    }
    return_register = "$o0"
    function_parameters = ["$o0", "$o1", "$o2", "$o3", "$o4", "$o5"]
    function_parameters_infunc = ["$i0", "$i1", "$i2", "$i3", "$i4", "$i5"]
    syscall_register = "$g1"
    syscall_parameters = ["$o0", "$o1", "$o2", "$o3", "$o4", "$o5"]

    bit_length = 32
    endianness = "big"
    instruction_length = 4
    has_delay_slot = True
    has_syscall_delay_slot = True
    has_ret_delay_slot = True
    stack_grow_down = True
    tls_supported = True

    keystone_support = True
    capstone_support = True
    unicorn_support = True

    nop_insn = b"\x00\x00\x00\x01" # nop
    infloop_insn = b"\x00\x00\x80\x10" # b self
    trap_insn = None
    ret_insn = b"\x08\xe0\xc7\x81" # ret
    syscall_insn = b"\x10\x20\xd0\x91" # trap 0x10

    def flag_register_to_human(self, val=None):
        # https://courses.grainger.illinois.edu/cs423/sp2011/lectures/sim_public/sparcv8.pdf
        if val is None:
            reg = self.flag_register
            val = get_register(reg)
        return Architecture.flags_to_human(val, self.flags_table)

    def is_syscall(self, insn):
        try:
            return insn.mnemonic == "ta" and int(insn.operands[0], 0) == 0x10
        except Exception:
            return False

    def is_call(self, insn):
        return insn.mnemonic in ["jmpl", "call"]

    def is_jump(self, insn):
        mnemo = insn.mnemonic.split(",")[0]
        if mnemo.startswith("b"):
            return mnemo not in ["btst", "bset", "bclr", "btog"]
        if mnemo.startswith("fb"):
            return True
        if mnemo in ["jmp", "jmpl"]: # gdb shows `jmpl %g1, %g0` as `jmp %g1`
            return True
        return False

    def is_ret(self, insn):
        return insn.mnemonic in ["ret", "retl", "return"]

    def is_conditional_branch(self, insn):
        branch_mnemos = [
            # http://moss.csc.ncsu.edu/~mueller/codeopt/codeopt00/notes/condbranch.html
            "be", "bne", "bg", "bge", "bgeu", "bgu", "bl", "ble", "blu", "bleu",
            "bneg", "bpos", "bvs", "bvc", "bcs", "bcc",
            # https://www.gaisler.com/doc/sparcv8.pdf
            "fbu", "fbg", "fbug", "fbl", "fbul", "fblg", "fbne", "fbe", "fbue", "fbge",
            "fbuge", "fble", "fbule", "fbo",
            # https://docs.oracle.com/cd/E18752_01/html/816-1681/sparcv9-30990.html
            "bpne", "bpe", "bpg", "bple", "bpge", "bpl", "bpgu", "bpleu", "bpcc", "bpcs",
            "bppos", "bpneg", "bpvc", "bpvs", "brz", "brlez", "brlz", "brnz", "brgz", "brgez",
            "fbpu", "fbpg", "fbpug", "fbpl", "fbpul", "fbplg", "fbpne", "fbpe", "fbpue", "fbpge",
            "fbpuge", "fbple", "fbpule", "fbpo",
        ]
        # e.g., bne,pn -> bne
        mnemo = insn.mnemonic.split(",")[0]
        return mnemo in branch_mnemos

    def is_branch_taken(self, insn):
        mnemo = insn.mnemonic.split(",")[0]
        try:
            if mnemo in ("brz", "brlez", "brlz", "brnz", "brgz", "brgez"):
                reg = insn.operands[0].strip().replace("%", "$")
                value = get_register(reg)
                if value is None:
                    return None, "register unavailable"
                value = u2i(value, self.bit_length)
                taken, op = {
                    "brz": (value == 0, "=="), "brlez": (value <= 0, "<="), "brlz": (value < 0, "<"),
                    "brnz": (value != 0, "!="), "brgz": (value > 0, ">"), "brgez": (value >= 0, ">="),
                }[mnemo]
                # the reason is the condition itself, since the caller shows `!(reason)` when not taken
                return taken, "{:s}{:s}0".format(reg, op)
            if mnemo.startswith("fb"):
                fsr = get_register("$fsr")
                if fsr is None:
                    return None, "FSR unavailable"
                fcc = next((op.strip().lstrip("%$") for op in insn.operands if "fcc" in op), "fcc0")
                shift = {"fcc0": 10, "fcc1": 32, "fcc2": 34, "fcc3": 36}.get(fcc)
                if shift is None:
                    return None, "unknown FPU condition register"
                condition = (fsr >> shift) & 3
                if mnemo.startswith("fbp"):
                    suffix = mnemo[3:]
                else:
                    suffix = mnemo[2:]
                conditions = {
                    "u": (3,), "g": (2,), "ug": (2, 3), "l": (1,), "ul": (1, 3), "lg": (1, 2),
                    "ne": (1, 2, 3), "e": (0,), "ue": (0, 3), "ge": (0, 2), "uge": (0, 2, 3), # codespell:ignore
                    "le": (0, 1), "ule": (0, 1, 3), "o": (0, 1, 2),
                }
                if suffix not in conditions:
                    return None, "unsupported FPU branch"
                reason = " || ".join("{:s}=={:d}".format(fcc, x) for x in conditions[suffix])
                return condition in conditions[suffix], reason
            flags = {self.flags_table[k]: k for k in self.flags_table}
            val = get_register(self.flag_register)
            if val is None:
                return None, "condition register unavailable"
            if any("xcc" in op for op in insn.operands):
                if is_sparc32plus():
                    # $psr has only icc, and gdb shows no $ccr for SPARC32PLUS
                    return None, "xcc unavailable"
                val >>= 4
        except (gdb.error, ValueError):
            return None, "condition register unavailable"
        taken, reason = None, "unsupported condition"

        zero = bool(val & (1 << flags["zero"]))
        negative = bool(val & (1 << flags["negative"]))
        overflow = bool(val & (1 << flags["overflow"]))
        carry = bool(val & (1 << flags["carry"]))

        if mnemo in ["be", "bpe"]:
            taken, reason = zero, "Z"
        elif mnemo in ["bne", "bpne"]:
            taken, reason = not zero, "!Z"
        elif mnemo in ["bg", "bpg"]:
            taken, reason = not zero and (negative == overflow), "!Z && (N == V)"
        elif mnemo in ["bge", "bpge"]:
            taken, reason = negative == overflow, "N == V"
        elif mnemo in ["bgu", "bpgu"]:
            taken, reason = not carry and not zero, "!C && !Z"
        elif mnemo in ["bgeu"]:
            taken, reason = not carry, "!C"
        elif mnemo in ["bl", "bpl"]:
            taken, reason = negative != overflow, "N != V"
        elif mnemo in ["blu"]:
            taken, reason = carry, "C"
        elif mnemo in ["ble", "bple"]:
            taken, reason = zero or (negative != overflow), "Z || (N != V)"
        elif mnemo in ["bleu", "bpleu"]:
            taken, reason = carry or zero, "C || Z"
        elif mnemo in ["bneg", "bpneg"]:
            taken, reason = negative, "N"
        elif mnemo in ["bpos", "bppos"]:
            taken, reason = not negative, "!N"
        elif mnemo in ["bvs", "bpvs"]:
            taken, reason = overflow, "V"
        elif mnemo in ["bvc", "bpvc"]:
            taken, reason = not overflow, "!V"
        elif mnemo in ["bcs", "bpcs"]:
            taken, reason = carry, "C"
        elif mnemo in ["bcc", "bpcc"]:
            taken, reason = not carry, "!C"
        return taken, reason

    def is_register_window_saved(self):
        try:
            frame = gdb.selected_frame()
            caller = frame.older()
            if caller is not None:
                return int(frame.read_register("fp")) == int(caller.read_register("sp"))
        except (gdb.error, ValueError):
            pass
        return True

    def get_ith_parameter(self, i, in_func=True, sp=None):
        in_func = in_func and self.is_register_window_saved()
        if i < len(self.function_parameters):
            if in_func:
                reg = self.function_parameters_infunc[i]
            else:
                reg = self.function_parameters[i]
            val = get_register(reg)
            key = reg
            return key, val
        else:
            BIAS = 0
            OUT_ARG_OVERFLOW = 0x5c
            if in_func:
                regname, base_addr = "fp", get_register("$fp")
            else:
                regname, base_addr = "sp", sp
                if sp is None:
                    base_addr = runtime.current_arch.sp
            offset = BIAS + OUT_ARG_OVERFLOW + ((i - 6) * runtime.current_arch.ptrsize)
            val = read_int_from_memory(base_addr + offset)
            key = "[{:s} + {:#x}]".format(regname, offset)
            return key, val

    def get_ra(self, insn, frame):
        ra = None
        try:
            if insn.mnemonic == "retl":
                ra = get_register("$o7") + self.instruction_length * 2 # call, delay-slot
            elif insn.mnemonic == "ret":
                ra = get_register("$i7") + self.instruction_length * 2 # call, delay-slot
            elif frame.older():
                ra = frame.older().pc()
        except gdb.error:
            pass
        return ra

    def get_tls(self):
        return get_register("$g7")

    def get_canary_offset(self):
        return 0x14

    def decode_cookie(self, value, cookie):
        return value ^ cookie

    def encode_cookie(self, value, cookie):
        return value ^ cookie

    def decode_cookie_legacy(self, value, cookie):
        return value ^ cookie

    def encode_cookie_legacy(self, value, cookie):
        return value ^ cookie


class SPARC32PLUS(SPARC):
    """GEF representation of SPARC-32+ architecture."""

    arch = "SPARC"
    mode = "32PLUS"

    load_condition = [
        Elf.EM_SPARC32PLUS,
        "SPARC32PLUS",
        "SPARC32+",
        "SPARCV8PLUS",
        "SPARCV8+",
        "SPARC:V8PLUS",
        "SPARC:V8PLUSA",
        "SPARC:V8PLUSB",
        "SPARC:V8PLUSC",
        "SPARC:V8PLUSD",
        "SPARC:V8PLUSE",
        "SPARC:V8PLUSM",
        "SPARC:V8PLUSV",
    ]


class SPARC64(SPARC):
    """GEF representation of SPARC-64 architecture."""

    arch = "SPARC"
    mode = "64"

    load_condition = [
        Elf.EM_SPARCV9,
        "SPARC64",
        "SPARC:V9",
        "SPARC:V9A",
        "SPARC:V9B",
        "SPARC:V9C",
        "SPARC:V9D",
        "SPARC:V9E",
        "SPARC:V9M",
        "SPARC:V9V",
    ]

    # http://math-atlas.sourceforge.net/devel/assembly/abi_sysV_sparc.pdf
    # https://cr.yp.to/2005-590/sparcv9.pdf
    all_registers = [
        "$g0", "$g1", "$g2", "$g3", "$g4", "$g5", "$g6", "$g7",
        "$o0", "$o1", "$o2", "$o3", "$o4", "$o5", "$sp", "$o7",
        "$l0", "$l1", "$l2", "$l3", "$l4", "$l5", "$l6", "$l7",
        "$i0", "$i1", "$i2", "$i3", "$i4", "$i5", "$fp", "$i7",
        "$pc", "$npc", "$state", "$fsr", "$fprs", "$y", "$cwp",
        "$pstate", "$asi", "$ccr",
    ]
    flag_register = "$state" # sparcv9.pdf, 5.1.5.1 (ccr), because $state includes $ccr.
    flags_table = {
        35: "negative",
        34: "zero",
        33: "overflow",
        32: "carry",
    }

    bit_length = 64

    syscall_insn = b"\x6d\x20\xd0\x91" # trap 0x6d

    def get_canary_offset(self):
        return 0x28

    def is_syscall(self, insn):
        try:
            return insn.mnemonic == "ta" and int(insn.operands[0], 0) == 0x6d
        except Exception:
            return False

    def get_ith_parameter(self, i, in_func=True, sp=None):
        in_func = in_func and self.is_register_window_saved()
        if i < len(self.function_parameters):
            if in_func:
                reg = self.function_parameters_infunc[i]
            else:
                reg = self.function_parameters[i]
            val = get_register(reg)
            key = reg
            return key, val
        else:
            BIAS = 0x7ff
            OUT_ARG_OVERFLOW = 0xb0
            if in_func:
                regname, base_addr = "fp", get_register("$fp")
            else:
                regname, base_addr = "sp", sp
                if sp is None:
                    base_addr = runtime.current_arch.sp
            offset = BIAS + OUT_ARG_OVERFLOW + ((i - 6) * runtime.current_arch.ptrsize)
            val = read_int_from_memory(base_addr + offset)
            key = "[{:s} + {:#x}]".format(regname, offset)
            return key, val


