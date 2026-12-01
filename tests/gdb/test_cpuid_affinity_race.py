"""CPUID affinity is best effort when the inferior thread exits during setup."""

import os

import gdb

from gef.commands.registers import view
from gef.core import runtime


command = runtime.CommandRegistry.instances["cpuid"]
command.out = []
command.dump_cpuid = lambda: command.out.append("dumped")
command.print_output = lambda: None
original_remote = view.is_remote_debug
original_pid = view.Pid.get_pid
original_tid = view.Pid.get_tid
original_getaffinity = os.sched_getaffinity
original_setaffinity = os.sched_setaffinity
original_open = view.open if hasattr(view, "open") else None
try:
    view.is_remote_debug = lambda: False
    view.Pid.get_pid = staticmethod(lambda: 123)
    view.Pid.get_tid = staticmethod(lambda: 456)
    os.sched_getaffinity = lambda tid: (_ for _ in ()).throw(ProcessLookupError())
    invoke = view.CpuidCommand.do_invoke
    while hasattr(invoke, "__wrapped__"):
        invoke = invoke.__wrapped__
    invoke(command, None)
    assert command.out == ["dumped"]

    command.out = []
    view.open = lambda path: type("Stat", (), {"read": lambda self: "1 (x) " + "0 " * 36 + "7"})()
    os.sched_getaffinity = lambda tid: {0, 1}
    affinity_calls = []
    def setaffinity(tid, affinity):
        affinity_calls.append((tid, affinity))
        if len(affinity_calls) == 2:
            raise ProcessLookupError()
    os.sched_setaffinity = setaffinity
    invoke(command, None)
    assert command.out == ["dumped"]
    assert len(affinity_calls) == 2
finally:
    view.is_remote_debug = original_remote
    view.Pid.get_pid = original_pid
    view.Pid.get_tid = original_tid
    os.sched_getaffinity = original_getaffinity
    os.sched_setaffinity = original_setaffinity
    if original_open is None:
        del view.open
    else:
        view.open = original_open

gdb.write("CPUID AFFINITY RACE PASS\n")
