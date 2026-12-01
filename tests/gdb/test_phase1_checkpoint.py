#!/usr/bin/env python3
"""Package decomposition checkpoint: boot the package and validate its wiring."""

import os
import sys
import traceback

sys.path.insert(0, os.getcwd())
os.environ["GEF_RC"] = "/tmp/gef-phase1-checkpoint-no-rc"

import gdb  # noqa: E402

from gef import Gef  # noqa: E402
from gef.core import runtime  # noqa: E402
from gef.core.config import Config  # noqa: E402


def main():
    assert os.path.isdir("gef/core")
    assert os.path.isdir("gef/arch")
    assert os.path.isdir("gef/commands")
    assert not os.path.exists("gef.py"), "the removed monolith must not return"

    Gef.main()
    assert len(runtime.CommandRegistry.registered) == 508
    assert len(runtime.CommandRegistry.instances) == 508
    assert len(runtime.ArchRegistry.all()) == 30
    assert len(Config.names()) == 127
    assert not runtime.missing_modules, runtime.missing_modules
    assert not runtime.missing_commands, runtime.missing_commands
    assert runtime.CommandRegistry.get("gef") is not None
    assert runtime.ArchRegistry.find("X86_64") is not None


try:
    main()
except Exception:
    traceback.print_exc()
    gdb.execute("quit 1")

print("PHASE1 CHECKPOINT PASS: modular package booted with complete registries")
gdb.execute("quit 0")
