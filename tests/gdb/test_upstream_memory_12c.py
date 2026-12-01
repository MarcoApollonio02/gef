#!/usr/bin/env python3
"""Focused parity checks for Task 12C XOR replacement commands."""

import os
import re
import subprocess
import sys
import tempfile
import traceback

import gdb

sys.path.insert(0, os.getcwd())
from gef import Gef
from gef.core import runtime


def check(condition, message):
    if not condition:
        raise AssertionError(message)


failures = []
source = "volatile unsigned char data[] = {0x10,0x20,0x30,0x40}; int main(void) { __builtin_trap(); }"
try:
    Gef.main()
    from gef.commands.memory.calc import XorCommand
    parsed = XorCommand.parser.parse_args(["memory"])
    check(parsed.command == "memory", "xor root parser did not preserve selected subcommand")
    names = [c._cmdline_ for c in runtime.CommandRegistry.registered if hasattr(c, "_cmdline_")]
    check(names.count("xor") == 1 and names.count("xor memory") == 1 and names.count("xor file") == 1, repr(names))
    check(not any(name.startswith("xor-memory") for name in names), repr(names))
    with tempfile.TemporaryDirectory(prefix="gef-memory-12c-") as directory:
        src = os.path.join(directory, "inferior.c")
        binary = os.path.join(directory, "inferior")
        with open(src, "w") as stream:
            stream.write(source)
        subprocess.check_call(["gcc", "-g", "-O0", src, "-o", binary])
        gdb.execute("file {}".format(binary), to_string=True)
        gdb.execute("run", to_string=True)
        address = int(gdb.parse_and_eval("&data[0]"))
        output = gdb.execute("xor memory {:#x} 4 ff".format(address), to_string=True)
        plain_output = re.sub(r"\x1b\[[0-9;:]*m", "", output)
        check("Original block" in plain_output and "10 20 30 40" in plain_output, output)
        check("XOR-ed block" in plain_output and "ef df cf bf" in plain_output.lower(), output)
        gdb.execute("xor memory {:#x} 4 ff --patch".format(address), to_string=True)
        check(bytes(gdb.selected_inferior().read_memory(address, 4)) == b"\xef\xdf\xcf\xbf", "patch mismatch")
        infile = os.path.join(directory, "in.bin")
        outfile = os.path.join(directory, "out.bin")
        with open(infile, "wb") as stream:
            stream.write(b"\x01\x02\x03")
        output = gdb.execute("xor file {} ff -o {}".format(infile, outfile), to_string=True)
        check("Saved 3 bytes" in output, output)
        with open(outfile, "rb") as stream:
            check(stream.read() == b"\xfe\xfd\xfc", "file XOR mismatch")
except BaseException:
    failures.append(traceback.format_exc())

if failures:
    print("FAIL:\n" + "\n".join(failures))
    print("UPSTREAM MEMORY 12C FAIL")
    gdb.execute("quit 1")
print("UPSTREAM MEMORY 12C PASS")
gdb.execute("quit 0")
