#!/usr/bin/env python3
"""Focused upstream process predicate, PID, path, and signal checks."""

import os
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import process, runtime  # noqa: E402
from gef.core.process import LinuxSignal, Path, Pid  # noqa: E402

Gef.main()


class FakeArch:
    def __init__(self, arch, mode="64"):
        self.arch = arch
        self.mode = mode
        self.flag_register = "$flags"

    def is_cortex_m(self):
        return False


def test_architecture_family_predicates_follow_late_bound_architecture():
    checks = (
        ("X86", process.is_x86),
        ("ARM64", process.is_arm),
        ("MIPS", process.is_mips),
        ("PPC", process.is_ppc),
        ("SPARC", process.is_sparc),
        ("RISCV", process.is_riscv),
    )
    saved = runtime.current_arch
    try:
        for arch, predicate in checks:
            runtime.current_arch = FakeArch(arch)
            assert predicate(), (arch, predicate.__name__)
    finally:
        runtime.current_arch = saved


def test_kgdb_accepts_riscv_serial_targets():
    saved = (process.is_alive, process.is_over_serial, runtime.current_arch)
    try:
        process.is_alive = lambda: True
        process.is_over_serial = lambda: True
        runtime.current_arch = FakeArch("RISCV")
        process.Cache.reset_gef_caches(all=True)
        assert process.is_kgdb()
    finally:
        process.is_alive, process.is_over_serial, runtime.current_arch = saved
        process.Cache.reset_gef_caches(all=True)


def test_kernel_classification_covers_mips_ppc_and_sparc():
    saved = (process.is_alive, process.is_qiling, process.get_register, runtime.current_arch)
    try:
        process.is_alive = lambda: True
        process.is_qiling = lambda: False
        cases = (("MIPS", "$sr", 0b110), ("PPC", "$msr", 0), ("SPARC", "$psr", 0x80))
        for arch, register, value in cases:
            runtime.current_arch = FakeArch(arch, "32")
            process.get_register = lambda name, expected=register, result=value: result if name == expected else None
            process.Cache.reset_gef_caches(all=True)
            assert process.is_in_kernel(), arch
    finally:
        process.is_alive, process.is_qiling, process.get_register, runtime.current_arch = saved
        process.Cache.reset_gef_caches(all=True)


def test_missing_pid_and_multiline_info_proc_are_safe():
    assert Pid.get_tcp_sess(2 ** 30) == []
    saved_execute = gdb.execute
    try:
        gdb.execute = lambda *args, **kwargs: "process 1\nexe = '/tmp/a file'\ncmdline = 'ignored'\n"
        assert Path.get_filepath_from_info_proc() == "/tmp/a file"
    finally:
        gdb.execute = saved_execute


def test_signal_tables_follow_architecture_and_libc_conventions():
    saved = runtime.current_arch
    try:
        runtime.current_arch = FakeArch("MIPS")
        assert LinuxSignal.format_flags(0x8) == "SA_SIGINFO"
        assert LinuxSignal.ARCH_NAMES["MIPS"][9] == "SIGBUS"
        assert LinuxSignal.get_libc_names("glibc")[34] == "SIGRTMIN"
    finally:
        runtime.current_arch = saved


_failures = []
for _name, _fn in sorted(globals().items()):
    if not _name.startswith("test_"):
        continue
    try:
        _fn()
        print("PASS: {}".format(_name))
    except Exception as _exc:
        _failures.append((_name, _exc))
        print("FAIL: {}: {!r}".format(_name, _exc))

if _failures:
    raise AssertionError(_failures)
print("UPSTREAM PROCESS PREDICATES PASS")
