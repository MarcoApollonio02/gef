"""Focused upstream parity checks for Task 17A kernel basic commands."""

import sys
import traceback
from types import SimpleNamespace
from unittest.mock import patch

import gdb

sys.path.insert(0, ".")

from gef import Gef

Gef.main()

from gef.commands.kernel import basic
from gef.core import runtime


def command_instance(name):
    command = runtime.CommandRegistry.get(name)
    if command is None:
        raise AssertionError("{} was not registered".format(name))
    return command


def undecorated(method):
    while hasattr(method, "__wrapped__"):
        method = method.__wrapped__
    return method


def test_kbase_invalid_layout_clears_stale_convenience_variables():
    # Mutation caught: omitting the pre-scan reset leaves values from the
    # previous target visible when the new target cannot resolve its layout.
    command = command_instance("kbase")
    command.args = SimpleNamespace(quiet=True)
    layout = SimpleNamespace(
        text_base=None,
        text_end=None,
        text_size=None,
        ro_base=None,
        ro_end=None,
        ro_size=None,
        rw_base=None,
        rw_end=None,
        rw_size=None,
    )
    for name in ("kbase", "kro_base", "kdata_base"):
        gdb.set_convenience_variable(name, 0x41414141)

    with patch.object(basic.Kernel, "layout", return_value=layout):
        undecorated(type(command).do_invoke)(command, SimpleNamespace(rescan=False))

    for name in ("kbase", "kro_base", "kdata_base"):
        assert gdb.convenience_variable(name) is None, name


def test_selftest_accepts_symbol_in_candidate_list():
    command = command_instance("ks-selftest")
    verdict = command.get_verdict(
        "get_printk_ring_candidates", 0x1234, None, True, (0x1111, 0x1234), None
    )
    assert verdict == "OK", verdict


def test_selftest_kgdb_syscall_miss_is_not_a_failure():
    command = command_instance("ks-selftest")
    with patch.object(basic, "is_kgdb", return_value=True):
        verdict = command.get_verdict(
            "get_sys_call_table_x64", 0x1234, None, True, None, None
        )
    assert verdict == "n/a", verdict


def run_checks():
    test_kbase_invalid_layout_clears_stale_convenience_variables()
    test_selftest_accepts_symbol_in_candidate_list()
    test_selftest_kgdb_syscall_miss_is_not_a_failure()


try:
    gdb.execute("file /bin/sleep")
    gdb.execute("start 30", to_string=True)
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM KERNEL BASIC 17A FAIL")
    gdb.execute("quit 1")
finally:
    try:
        gdb.execute("kill", to_string=True)
    except gdb.error:
        pass

print("UPSTREAM KERNEL BASIC 17A PASS")
gdb.execute("quit 0")
