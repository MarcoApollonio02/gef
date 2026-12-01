"""Focused upstream parity checks for Task 17B kernel task commands."""

import sys
import traceback

import gdb

sys.path.insert(0, ".")

from gef import Gef

Gef.main()

from gef.core import runtime


def command_instance(name):
    command = runtime.CommandRegistry.get(name)
    if command is None:
        raise AssertionError("{} was not registered".format(name))
    return command


def test_new_task_commands_are_registered():
    # Mutations caught: dropping either decorator makes the public command
    # unavailable even though its implementation remains importable.
    command_instance("kbt")
    command_instance("kmem-task")


def test_ktask_empty_map_boundary_reports_warnings_and_returns_false():
    # Mutation caught: returning None or skipping pop_warnings loses the
    # inspection boundary used to distinguish an empty map from output.
    class FakeKernelMM:
        def __init__(self):
            self.warnings_popped = False

        def get_task_maps(self, task):
            assert task == 0x1234
            return []

        def pop_warnings(self):
            self.warnings_popped = True
            return ["unreadable VMA"]

    command = command_instance("ktask")
    command.ktask = type("FakeTask", (), {})()
    command.ktask.kmm = FakeKernelMM()
    command.out = []
    warnings = []
    command.quiet_warn = warnings.append

    assert command.dump_maps(0x1234, "demo") is False
    assert command.ktask.kmm.warnings_popped
    assert warnings == ["unreadable VMA"], warnings


def run_checks():
    test_new_task_commands_are_registered()
    test_ktask_empty_map_boundary_reports_warnings_and_returns_false()


try:
    gdb.execute("file /bin/sleep")
    gdb.execute("start 30", to_string=True)
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM KERNEL BASIC 17B FAIL")
    gdb.execute("quit 1")
finally:
    try:
        gdb.execute("kill", to_string=True)
    except gdb.error:
        pass

print("UPSTREAM KERNEL BASIC 17B PASS")
gdb.execute("quit 0")
