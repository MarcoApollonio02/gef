#!/usr/bin/env python3
"""Focused parity checks for Task 12C3 calculation commands."""

import hashlib
import os
import re
import sys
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
try:
    Gef.main()
    import gef.commands.memory.calc as calc

    crc_names = [params[0] for params in calc.CrcEngine.PARAMETERS]
    check("CrcBase" not in crc_names, "zero-width CRC definition remains available")

    hash_command = calc.HashMemoryCommand()
    hash_command.args = type("Args", (), {
        "filter": [re.compile("sha256")],
        "length_filter": None,
        "smart": 0,
    })()
    selected = [
        element[0] for element in hash_command.get_valid_hash_funcs(filtered=True)
        if not isinstance(element, str)
    ]
    check("SHA-256" in selected, "normalized hash filtering must ignore case and separators")

    reads = []
    original_read_memory = calc.read_memory
    original_get_pagesize = calc.get_pagesize
    original_is_qemu_system = calc.is_qemu_system
    try:
        def bounded_read(address, size, safe=False):
            reads.append((address, size, safe))
            return bytes((address + offset) & 0xff for offset in range(size))

        calc.read_memory = bounded_read
        calc.get_pagesize = lambda: 4
        calc.is_qemu_system = lambda: True
        digest = hash_command.calc_hash(hashlib.sha256(), 0x1000, 0x1009)
    finally:
        calc.read_memory = original_read_memory
        calc.get_pagesize = original_get_pagesize
        calc.is_qemu_system = original_is_qemu_system
    check(reads == [(0x1000, 4, True), (0x1004, 4, True), (0x1008, 1, True)], repr(reads))
    check(digest == "f8348e0b1df00833cbbbd08f07abdecc10c0efb78829d7828c62a7f36d0cc549", digest)

    output = plain(gdb.execute("hash file /dev/null -1 1", to_string=True))
    check("Start position and size must be >= 0" in output, output)
    gdb.execute("file /bin/true", to_string=True)
    gdb.execute("start", to_string=True)
    output = plain(gdb.execute("seq-length 0x1 0", to_string=True))
    check("Invalid unit size" in output, output)
except BaseException:
    failures.append(traceback.format_exc())

if failures:
    print("FAIL:\n" + "\n".join(failures))
    print("UPSTREAM MEMORY 12C3 FAIL")
    sys.stdout.flush()
    os._exit(1)
print("UPSTREAM MEMORY 12C3 PASS")
sys.stdout.flush()
os._exit(0)
