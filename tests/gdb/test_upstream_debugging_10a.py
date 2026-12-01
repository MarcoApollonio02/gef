"""Focused Task 10A debugging utility and timeout checks."""
import os
import sys
import threading
import time

sys.path.insert(0, os.getcwd())

import gdb

from gef import Gef


class BlockContextImport:
    """Prove utility command discovery does not require its sibling module."""

    @staticmethod
    def find_spec(fullname, path=None, target=None):
        if fullname == "gef.commands.debugging.context":
            raise ImportError("blocked sibling context command module")
        return None


blocker = BlockContextImport()
sys.meta_path.insert(0, blocker)
try:
    import gef.commands.debugging.other
finally:
    sys.meta_path.remove(blocker)

Gef.main()

from gef.commands.debugging.other import TimeoutCommand
from gef.core import runtime


commands = {command._cmdline_ for command in runtime.CommandRegistry.registered}
assert "timeout" in commands, commands

for seconds in ("nope", "nan", "inf", "-inf", "0", "-1"):
    output = gdb.execute("timeout {} echo unreachable".format(seconds), to_string=True)
    assert "Invalid seconds" in output, (seconds, output)
    assert TimeoutCommand.expired is False

before = {thread.ident for thread in threading.enumerate()}
output = gdb.execute("timeout 0.2 echo timeout-early-finish", to_string=True)
assert "timeout-early-finish" in output, output
deadline = time.monotonic() + 1
while time.monotonic() < deadline:
    leaked = [thread for thread in threading.enumerate()
              if thread.ident not in before and thread.is_alive()]
    if not leaked:
        break
    time.sleep(0.01)
assert not leaked, leaked
assert TimeoutCommand.expired is False

gdb.execute("file /bin/sleep")
gdb.execute("set args 2")
started = time.monotonic()
gdb.execute("timeout 0.05 run", to_string=True)
elapsed = time.monotonic() - started
assert elapsed < 1, elapsed
assert TimeoutCommand.expired is False
deadline = time.monotonic() + 1
while time.monotonic() < deadline:
    leaked = [thread for thread in threading.enumerate()
              if thread.ident not in before and thread.is_alive()]
    if not leaked:
        break
    time.sleep(0.01)
assert not leaked, leaked

# A semicolon inside a quoted argument belongs to the first GDB command.
output = gdb.execute('multi-line echo "alpha;beta"; echo omega', to_string=True)
assert "alpha;beta" in output, output
assert "omega" in output, output

print("UPSTREAM DEBUGGING 10A PASS")
gdb.execute("quit")
