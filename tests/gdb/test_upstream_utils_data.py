#!/usr/bin/env python3
"""Focused upstream raw-data and chunk utility regression checks.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_utils_data.py
"""

import os
import sys
import tempfile
from types import SimpleNamespace

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import utils  # noqa: E402
from gef.core.address import Endian  # noqa: E402
from gef.core.utils import GefUtil  # noqa: E402

Gef.main()


def test_hex_tokens_discard_their_prefixes_and_reject_odd_input():
    # Mutations caught: treating the zero in each 0x prefix as data produces
    # the wrong bytes, while dropping the odd-length guard accepts bad input.
    assert GefUtil.fromhex_ignore_invalid("0x41, 0X42") == b"AB"
    assert GefUtil.fromhex_ignore_invalid("0x41 0x4") is None


def test_failed_cross_page_chunks_are_split_and_gaps_are_preserved():
    # Mutation caught: omitting the page retry loses readable bytes on either
    # side of an unreadable page, or merges data across the unreadable gap.
    page_size = utils.get_pagesize()
    start = page_size - 2
    gap = page_size

    def reader(addr, size):
        if addr < page_size < addr + size:
            return None
        if addr == gap:
            return None
        return bytes((addr + offset) & 0xFF for offset in range(size))

    chunks = list(GefUtil.iter_readable_chunks(start, page_size + 4, 6, reader))
    assert chunks == [(start, b"\xfe\xff"), (gap, None)]

    merged = list(GefUtil.iter_readable_chunks(start, page_size + 6, 6, reader, merge_adjacent=True))
    assert merged == [(start, b"\xfe\xff"), (gap, None), (page_size + 4, b"\x04\x05")]


def test_ascii_and_bitfield_helpers_preserve_pinned_layout_rules():
    assert GefUtil.bytes_to_ascii(b"A\x00~\x7f", separator="_") == "A_~_"
    saved = Endian.__dict__["is_big_endian"]
    try:
        Endian.is_big_endian = staticmethod(lambda: False)
        assert GefUtil.extract_bitfield(0b11010110, 8, 1, 3) == 0b011
        Endian.is_big_endian = staticmethod(lambda: True)
        assert GefUtil.extract_bitfield(0b11010110, 8, 1, 3) == 0b101
    finally:
        Endian.is_big_endian = saved


def test_which_python_prefers_the_installer_environment():
    # Mutation caught: delegating directly to PATH ignores the interpreter
    # whose packages the installer-managed environment loads.
    saved = utils.GEF_FILEPATH
    with tempfile.TemporaryDirectory(prefix="gef-which-python-") as directory:
        pythonbin = os.path.join(directory, "venv-gef", "bin", "python")
        os.makedirs(os.path.dirname(pythonbin))
        with open(pythonbin, "wb"):
            pass
        try:
            utils.GEF_FILEPATH = os.path.join(directory, "gef-bootstrap.py")
            assert GefUtil.which_python() == pythonbin
        finally:
            utils.GEF_FILEPATH = saved


def test_qemu_mapped_file_accepts_a_sysroot_suffix():
    # Mutation caught: comparing only exact guest/host paths fails when qemu
    # exposes /guest/lib.so as /sysroot/guest/lib.so in outer mappings.
    saved = (utils.is_qemu_user, utils.ProcessMap.get_process_maps)
    section = SimpleNamespace(path="/guest/libexample.so")
    with tempfile.TemporaryDirectory(prefix="gef-qemu-map-") as directory:
        mapped = os.path.join(directory, "guest", "libexample.so")
        os.makedirs(os.path.dirname(mapped))
        with open(mapped, "wb") as stream:
            stream.write(b"mapped")
        try:
            utils.is_qemu_user = lambda: True
            utils.ProcessMap.get_process_maps = staticmethod(
                lambda outer=False: [SimpleNamespace(path=mapped)] if outer else []
            )
            assert GefUtil.read_mapped_file(section) == (b"mapped", mapped)
        finally:
            utils.is_qemu_user = saved[0]
            utils.ProcessMap.get_process_maps = saved[1]


_failures = []
for _name, _fn in sorted(globals().items()):
    if not _name.startswith("test_"):
        continue
    try:
        _fn()
    except Exception as _error:
        _failures.append("{}: {}: {}".format(_name, type(_error).__name__, _error))

if _failures:
    print("\n".join(_failures), file=sys.stderr)
    gdb.execute("quit 1")

print("UPSTREAM UTILS DATA PASS")
