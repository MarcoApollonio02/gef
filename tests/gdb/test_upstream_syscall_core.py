"""Focused parity checks for the pinned upstream syscall models."""

import os
import sys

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

print("UPSTREAM SYSCALL CORE PASS")
