#!/usr/bin/env python3
"""Focused upstream ELF and checksec model regression checks.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_elf.py
"""

import os
import shutil
import struct
import sys
import tempfile

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core.elf import Checksec, Elf  # noqa: E402

Gef.main()


def test_local_elf_and_symbol_values():
    elf = Elf(sys.executable)
    assert elf.is_valid()
    assert elf.phdrs
    assert elf.get_bits() in (32, 64)
    values = elf.get_symbol_values(("main", "Py_Main", "_start"), dynamic=True)
    assert isinstance(values, dict)
    assert all(name in ("main", "Py_Main", "_start") for name in values)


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
