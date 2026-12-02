#!/usr/bin/env python3
"""Focused upstream ELF and checksec model regression checks.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_elf.py
"""

import os
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core.elf import Checksec, Elf  # noqa: E402

Gef.main()


def test_local_elf():
    elf = Elf(sys.executable)
    assert elf.is_valid()
    assert elf.phdrs
    assert elf.get_bits() in (32, 64)


def test_symbol_values_match_independent_nm_value():
    source = "int gef_symbol_fixture = 0x12345678; int main(void) { return gef_symbol_fixture == 0; }\n"
    with tempfile.TemporaryDirectory(prefix="gef-elf-symbol-") as directory:
        source_path = os.path.join(directory, "symbol.c")
        binary_path = os.path.join(directory, "symbol")
        with open(source_path, "w") as stream:
            stream.write(source)
        subprocess.check_call(["gcc", "-g", "-no-pie", source_path, "-o", binary_path])

        nm_lines = subprocess.check_output(["nm", "-P", binary_path], text=True).splitlines()
        nm_output = next(line.split() for line in nm_lines if line.startswith("gef_symbol_fixture "))
        expected_value = int(nm_output[2], 16)
        assert expected_value != 0

        values = Elf(binary_path).get_symbol_values(("gef_symbol_fixture",))
        assert values == {"gef_symbol_fixture": expected_value}


def test_get_elf_cache_tracks_replaced_file_identity():
    with tempfile.TemporaryDirectory(prefix="gef-elf-") as directory:
        path = os.path.join(directory, "binary")
        shutil.copyfile(sys.executable, path)
        first = Elf.get_elf(path)
        assert first is not None
        stat = os.stat(path)
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1))
        second = Elf.get_elf(path)
        assert second is not None
        assert second is not first


def test_truncated_program_and_section_tables_are_discarded():
    with open(sys.executable, "rb") as stream:
        data = bytearray(stream.read())
    elf_class = data[4]
    endian = "<" if data[5] == Elf.LITTLE_ENDIAN else ">"
    if elf_class == Elf.ELF_64_BITS:
        struct.pack_into(endian + "Q", data, 32, len(data) - 1)  # e_phoff
        struct.pack_into(endian + "Q", data, 40, len(data) - 1)  # e_shoff
    else:
        struct.pack_into(endian + "I", data, 28, len(data) - 1)
        struct.pack_into(endian + "I", data, 32, len(data) - 1)

    with tempfile.NamedTemporaryFile(prefix="gef-malformed-elf-") as stream:
        stream.write(data)
        stream.flush()
        malformed = Elf(stream.name)
        assert malformed.is_valid()
        assert malformed.phdrs == []
        assert malformed.shdrs == []


def test_checksec_syscall_helper_surface():
    assert callable(Checksec.call_syscall)
    assert Checksec.call_syscall("gef_syscall_that_does_not_exist", []) is None


_failures = []
for _name, _fn in sorted(globals().items()):
    if not _name.startswith("test_"):
        continue
    try:
        _fn()
    except Exception as _error:
        _failures.append("{}: {}: {}".format(_name, type(_error).__name__, _error))

if _failures:
    raise AssertionError("\n".join(_failures))

print("UPSTREAM ELF PASS")
