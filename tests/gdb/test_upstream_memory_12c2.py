#!/usr/bin/env python3
"""Focused parity checks for Task 12C2 Base-N and Morse commands."""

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
source = """
volatile unsigned char encoded[] = "QUJD\\0ignored";
volatile unsigned char text[] = "SOS\\0ignored";
int main(void) { __builtin_trap(); }
"""
try:
    Gef.main()
    from gef.commands.memory.calc import BaseNCodec

    check(BaseNCodec.encode(b"AB", "base32-crockford") == b"8510", "Crockford base32 must be unpadded")
    check(BaseNCodec.decode(b"8-5l0", "base32-crockford") == b"AB", "Crockford aliases did not decode")
    for malformed in (b"A", b"AB=C", b"AB==AB"):
        try:
            BaseNCodec.decode(malformed, "base64")
        except ValueError:
            pass
        else:
            raise AssertionError("malformed base64 accepted: {!r}".format(malformed))

    value_output = plain(gdb.execute('base-n-decode value "\\\\xZZ"', to_string=True))
    check('Could not decode "\\xXX" encoded string' in value_output, value_output)
    file_output = plain(gdb.execute("base-n-encode file /definitely/missing/gef-12c2", to_string=True))
    check("File not found" in file_output, file_output)

    with tempfile.TemporaryDirectory(prefix="gef-memory-12c2-") as directory:
        filename = os.path.join(directory, "data.bin")
        with open(filename, "wb") as stream:
            stream.write(b"abcdef")
        output = plain(gdb.execute("base-n-encode file {} 4 8".format(filename), to_string=True))
        check("Range: 0x4-0x6 (2 bytes)" in output, output)
        check("Requested 8 bytes; truncated at EOF" in output, output)

        src = os.path.join(directory, "inferior.c")
        binary = os.path.join(directory, "inferior")
        with open(src, "w") as stream:
            stream.write(source)
        subprocess.check_call(["gcc", "-g", "-O0", src, "-o", binary])
        gdb.execute("file {}".format(binary), to_string=True)
        gdb.execute("run", to_string=True)
        encoded = int(gdb.parse_and_eval("&encoded[0]"))
        text = int(gdb.parse_and_eval("&text[0]"))
        output = plain(gdb.execute("morse-encode memory {:#x} 11".format(text), to_string=True))
        check("... --- ..." in output and "ignored" not in output, output)
        output = plain(gdb.execute("base-n-decode memory {:#x} 4".format(encoded), to_string=True))
        check("base64           : b'ABC'" in output, output)
        for command in ("base-n-encode", "base-n-decode", "morse-encode", "morse-decode"):
            output = plain(gdb.execute("{} memory 0x1 4".format(command), to_string=True))
            check("Memory read error" in output, "{}: {}".format(command, output))
except BaseException:
    failures.append(traceback.format_exc())

if failures:
    print("FAIL:\n" + "\n".join(failures))
    print("UPSTREAM MEMORY 12C2 FAIL")
    sys.stdout.flush()
    os._exit(1)
print("UPSTREAM MEMORY 12C2 PASS")
sys.stdout.flush()
os._exit(0)
