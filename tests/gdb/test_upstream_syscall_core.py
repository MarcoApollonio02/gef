"""Focused parity checks for the pinned upstream syscall models."""

import os
import sys
import types

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

from gef import Gef  # noqa: E402

Gef.main()

from gef.core.syscall import (
    Syscall,
    SyscallALPHA,
    SyscallARM32Emulated,
    SyscallCRIS,
    SyscallLOONGARCH64,
    SyscallMIPS32,
    SyscallS390X,
    SyscallSPARC32,
    SyscallSPARC64,
)
from gef.core.cache import Cache
from gef.core import process
from gef.core.syscall import SyscallCSKY


def clear_syscall_cache():
    for cache in Cache.__gef_caches__["this_session"].values():
        cache.clear()


def install_fake_arch_modules(csky_class):
    """Install isolated architecture stubs for make_syscall_table's late imports."""
    modules = {
        "gef.arch.alpha": ["ALPHA"],
        "gef.arch.arc": ["ARC", "ARC64", "ARCv3"],
        "gef.arch.arm": ["AARCH64", "ARM"],
        "gef.arch.cris": ["CRIS"],
        "gef.arch.csky": ["CSKY"],
        "gef.arch.hppa": ["HPPA"],
        "gef.arch.loongarch64": ["LOONGARCH64"],
        "gef.arch.m68k": ["M68K"],
        "gef.arch.microblaze": ["MICROBLAZE"],
        "gef.arch.mips": ["MIPS", "MIPS64", "MIPSN32"],
        "gef.arch.nios2": ["NIOS2"],
        "gef.arch.or1k": ["OR1K"],
        "gef.arch.ppc": ["PPC", "PPC64"],
        "gef.arch.riscv": ["RISCV", "RISCV64"],
        "gef.arch.s390x": ["S390X"],
        "gef.arch.sh4": ["SH4"],
        "gef.arch.sparc": ["SPARC", "SPARC32PLUS", "SPARC64"],
        "gef.arch.x86": ["X86", "X86_64"],
        "gef.arch.xtensa": ["XTENSA"],
    }

    class GenericArch:
        return_register = "$ret"
        syscall_parameters = ["$arg0"]

    class AArch64:
        return_register = "$x0"
        syscall_parameters = ["$x0", "$x1", "$x2", "$x3", "$x4", "$x5"]

    class Arm:
        return_register = "$r0"
        syscall_parameters = ["$r0", "$r1", "$r2", "$r3"]
        function_parameters = ["$r0", "$r1", "$r2", "$r3"]

    original = {}
    for module_name, class_names in modules.items():
        original[module_name] = sys.modules.get(module_name)
        module = types.ModuleType(module_name)
        for class_name in class_names:
            value = GenericArch
            if class_name == "AARCH64":
                value = AArch64
            elif class_name == "ARM":
                value = Arm
            elif class_name == "CSKY":
                value = csky_class
            setattr(module, class_name, value)
        sys.modules[module_name] = module
    return original


def restore_modules(original):
    for module_name, module in original.items():
        if module is None:
            sys.modules.pop(module_name, None)
        else:
            sys.modules[module_name] = module


assert Syscall.is_64bit_arg("loff_t offset")
assert Syscall.is_64bit_arg("u64 mask")
assert Syscall.is_64bit_arg("arg_u32p(offset)")
assert not Syscall.is_64bit_arg("u64 __user *mask")
assert not Syscall.is_64bit_arg("unsigned long value")

table = Syscall.get_syscall_table("X86", "64")
assert table.args_register == ["$rdi", "$rsi", "$rdx", "$r10", "$r8", "$r9"]
assert table.name_table["read"] is table.nr_table[0]

assert SyscallARM32Emulated.arch_specific_dic["compat_sys_aarch32_readahead"][2] == "arg_u32p(offset)"
assert SyscallMIPS32.arch_specific_dic["sys_sigaction"][0] == "int sig"
assert SyscallALPHA.arch_specific_dic["sys_osf_sigaction"][0] == "int sig"
assert SyscallCRIS.arch_specific_dic["sys_clone"][:2] == [
    "unsigned long newsp",
    "unsigned long clone_flags",
]
assert SyscallS390X.arch_specific_dic["sys_s390_ipc"][0] == "uint call"
assert SyscallSPARC32.arch_specific_dic["sys_clone"][3:] == [
    "unsigned long tls",
    "int __user *child_tidptr",
]
assert "sys_rt_sigaction" in SyscallSPARC32.arch_specific_dic
assert "sys_rt_sigaction" in SyscallSPARC64.arch_specific_dic

loongarch = {name: args for _, name, args in SyscallLOONGARCH64.make_syscall_list()}
assert loongarch["read"] == ["unsigned int fd", "char __user* buf", "size_t count"]
assert loongarch["memfd_secret"] == ["unsigned int flags"]

# Automatic Cortex-M selection must route THUMB targets to the native ARM table.
predicate_names = [
    "is_x86_64", "is_x86_32", "is_arm64", "is_arm32", "is_arm32_cortex_m",
]
saved_predicates = {name: getattr(process, name) for name in predicate_names}
saved_make_table = Syscall.make_syscall_table
selected = []
try:
    for name in predicate_names:
        setattr(process, name, lambda: False)
    process.is_arm32_cortex_m = lambda: True
    Syscall.make_syscall_table = classmethod(
        lambda cls, arch, mode: selected.append((arch, mode)) or (arch, mode)
    )
    assert Syscall.get_syscall_table() == ("ARM", "Native-32")
    assert selected == [("ARM", "Native-32")]
finally:
    Syscall.make_syscall_table = saved_make_table
    for name, predicate in saved_predicates.items():
        setattr(process, name, predicate)


class FakeCSKY:
    def __init__(self):
        self.return_register = "$abi-ret"
        self.syscall_parameters = ["$abi-a0", "$abi-a1"]


saved_modules = install_fake_arch_modules(FakeCSKY)
saved_csky_list = SyscallCSKY.make_syscall_list
try:
    clear_syscall_cache()
    aarch64_secure = Syscall.make_syscall_table("ARM64", "Secure-World")
    assert aarch64_secure.args_register == [
        "$x0", "$x1", "$x2", "$x3", "$x4", "$x5", "$x6", "$x7",
    ]

    clear_syscall_cache()
    arm_secure = Syscall.make_syscall_table("ARM", "Secure-World")
    assert arm_secure.args_register == [
        "$r0", "$r1", "$r2", "$r3", "$r5+0x0", "$r5+0x4", "$r5+0x8", "$r5+0xc",
    ]

    SyscallCSKY.make_syscall_list = classmethod(
        lambda cls: [[0, "abi_probe", ["int first", "int second"]]]
    )
    clear_syscall_cache()
    csky = Syscall.make_syscall_table("CSKY", "CSKY")
    assert csky.args_register == ["$abi-a0", "$abi-a1"]
    assert csky.nr_table[0].ret_regs == ["$abi-ret"]
finally:
    SyscallCSKY.make_syscall_list = saved_csky_list
    restore_modules(saved_modules)
    clear_syscall_cache()

print("UPSTREAM SYSCALL CORE PASS")
