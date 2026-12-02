#!/usr/bin/env python3
"""Focused parity checks for Task 12D memory view commands."""

import os
import re
import subprocess
import sys
import tempfile
import traceback

import gdb

sys.path.insert(0, os.getcwd())
from gef import Gef


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def plain(value):
    return re.sub(r"\x1b\[[0-9;:]*m", "", value)


failures = []
source = r"""
#include <sys/mman.h>
#include <unistd.h>
volatile unsigned char *boundary;
int main(void) {
    long page = sysconf(_SC_PAGESIZE);
    boundary = mmap(0, page * 2, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    boundary[page - 16] = 0x41;
    munmap((void *)(boundary + page), page);
    __builtin_trap();
}
"""

try:
    Gef.main()

    # Formatting must preserve duplicate keys and number spelling while validating JSON.
    output = plain(gdb.execute('json value \'{"a":1e2,"a":100}\'', to_string=True))
    check('"a": 1e2' in output and '"a": 100' in output, output)
    output = plain(gdb.execute("json value NaN", to_string=True))
    check("Invalid JSON" in output, output)

    with tempfile.TemporaryDirectory(prefix="gef-memory-12d-") as directory:
        src = os.path.join(directory, "inferior.c")
        binary = os.path.join(directory, "inferior")
        with open(src, "w") as stream:
            stream.write(source)
        subprocess.check_call(["gcc", "-g", "-O0", src, "-o", binary])
        gdb.execute("file {}".format(binary), to_string=True)
        gdb.execute("run", to_string=True)

        output = plain(gdb.execute("hexdump byte $sp 0", to_string=True))
        check("COUNT must be positive" in output, output)

        page = int(gdb.parse_and_eval("(long)sysconf(30)"))
        boundary = int(gdb.parse_and_eval("boundary")) + page - 16
        output = plain(gdb.execute("hexdump byte {:#x} 32".format(boundary), to_string=True))
        check("Partial memory read: 16/32 bytes" in output, output)
        check("Cannot access memory" not in output, output)

        output = plain(gdb.execute("xc /4gx {:#x}".format(boundary), to_string=True))
        check("41" in output, output)
        check("Cannot access memory" in output, output)
except BaseException:
    failures.append(traceback.format_exc())

if failures:
    print("FAIL:\n" + "\n".join(failures))
    print("UPSTREAM MEMORY 12D FAIL")
    sys.stdout.flush()
    os._exit(1)
print("UPSTREAM MEMORY 12D PASS")
sys.stdout.flush()
os._exit(0)
