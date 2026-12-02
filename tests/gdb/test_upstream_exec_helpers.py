#!/usr/bin/env python3
"""Focused upstream execution/syscall-helper regression checks.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_exec_helpers.py
"""

import os
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import runtime  # noqa: E402
from gef.core.exec import ExecAsm, ExecSyscall  # noqa: E402
import gef.core.exec as exec_module  # noqa: E402

Gef.main()


def test_exec_asm_executes_and_restores_representative_instruction():
    gdb.execute("file /bin/true")
    gdb.execute("starti")
    original_pc = runtime.current_arch.pc
    original_rax = int(gdb.parse_and_eval("$rax"))
    original_byte = bytes(gdb.selected_inferior().read_memory(original_pc, 1))

    result = ExecAsm([b"\x90"], regs={"$rax": 0x1234}).exec_code(check_complete=True)

    assert result is not None
    assert result["reg"]["$rax"] == 0x1234
    assert runtime.current_arch.pc == original_pc
    assert int(gdb.parse_and_eval("$rax")) == original_rax
    assert bytes(gdb.selected_inferior().read_memory(original_pc, 1)) == original_byte


def test_syscall_errno_decoding_matches_architecture_conventions():
    saved_arch = runtime.current_arch

    class Arch:
        return_register = "$ret"
        ptrsize = 8
        arch = "X86"
        mode = "64"

    try:
        runtime.current_arch = Arch()
        assert ExecSyscall.get_errno({"reg": {"$ret": (1 << 64) - 2}}) == 2
        assert ExecSyscall.get_errno({"reg": {"$ret": 123}}) is None

        runtime.current_arch.arch = "MIPS"
        assert ExecSyscall.get_errno({"reg": {"$ret": 14, "$a3": 1}}) == 14
        assert ExecSyscall.get_errno({"reg": {"$ret": 14, "$a3": 0}}) is None
    finally:
        runtime.current_arch = saved_arch


def test_syscall_argument_write_ignores_only_verified_gdb_error():
    saved_arch = runtime.current_arch
    saved_execute = exec_module.gdb.execute
    saved_get_register = exec_module.get_register
    saved_is_mips32 = exec_module.is_mips32
    saved_is_s390x = exec_module.is_s390x
    saved_is_sh4 = exec_module.is_sh4

    class Arch:
        syscall_parameters = ("$arg",)
        syscall_register = "$nr"

    helper = object.__new__(ExecSyscall)
    helper.syscall_args = (7,)
    helper.syscall_nr = 9

    try:
        runtime.current_arch = Arch()
        exec_module.is_mips32 = lambda: False
        exec_module.is_s390x = lambda: False
        exec_module.is_sh4 = lambda: False
        def fail_argument_write(command, **kwargs):
            if "$arg" in command:
                raise gdb.error("write failed")

        exec_module.gdb.execute = fail_argument_write
        exec_module.get_register = lambda reg: 7 if reg == "$arg" else 9
        helper.modify_regs()

        exec_module.get_register = lambda reg: 6
        try:
            helper.modify_regs()
        except gdb.error as error:
            assert str(error) == "write failed"
        else:
            raise AssertionError("unverified register-write failure was swallowed")
    finally:
        runtime.current_arch = saved_arch
        exec_module.gdb.execute = saved_execute
        exec_module.get_register = saved_get_register
        exec_module.is_mips32 = saved_is_mips32
        exec_module.is_s390x = saved_is_s390x
        exec_module.is_sh4 = saved_is_sh4


_failures = []
for _name, _fn in sorted(globals().items()):
    if not _name.startswith("test_"):
        continue
    try:
        _fn()
    except Exception as _error:
        _failures.append("{}: {}: {}".format(_name, type(_error).__name__, _error))

if _failures:
    raise AssertionError("\n".join(_failures))

print("UPSTREAM EXEC HELPERS PASS")
