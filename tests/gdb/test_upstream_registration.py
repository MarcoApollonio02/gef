"""Focused Task 9 registration and command lifecycle checks."""
import os
import sys

sys.path.insert(0, os.getcwd())

import gdb

from gef import Gef

Gef.main()

from gef.commands.base import Decorator, GefAlias, GenericCommand
from gef.core import runtime


class Task9ProbeCommand(GenericCommand):
    """Record how GDB invoked this command."""

    _cmdline_ = "task9-probe"
    _syntax_ = "task9-probe"
    _example_ = ""
    _note_ = ""
    _repeat_ = False
    _aliases_ = ()

    def do_invoke(self, argv):
        self.seen = (argv, self.from_tty)


probe = Task9ProbeCommand()
probe.invoke("one two", True)
assert probe.seen == (["one", "two"], True), probe.seen

# The upstream facade remains complete while modular commands can keep importing
# the individual decorators.
expected_decorators = {
    "parse_args", "switch_to_intel_syntax", "only_if_gdb_running",
    "only_if_gdb_target_local", "only_if_in_kernel", "in_kernel_or_kpti_disabled",
    "only_if_in_kernel_or_kpti_disabled", "only_if_kvm_disabled", "only_if_smp_disabled",
    "require_arch_set", "only_if_specific_gdb_mode", "exclude_specific_gdb_mode",
    "only_if_specific_arch", "exclude_specific_arch", "timeout",
    "only_if_events_supported", "perf", "cperf",
}
actual_decorators = {name for name in Decorator.__dict__ if not name.startswith("_")}
assert actual_decorators == expected_decorators, actual_decorators ^ expected_decorators

alias = GefAlias("task9-alias", "task9-probe")
runtime.alias_instances.pop("task9-alias")
removed_output = gdb.execute("task9-alias", to_string=True)
assert "Alias 'task9-alias' has been removed" in removed_output, removed_output
assert not getattr(alias, "running", False)

circular = GefAlias("task9-cycle", "task9-cycle")
circular_output = gdb.execute("task9-cycle", to_string=True)
assert "Not allowed due to circular references" in circular_output, circular_output
assert circular.running is False

print("UPSTREAM REGISTRATION PASS")
gdb.execute("quit")
