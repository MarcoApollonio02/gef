#!/usr/bin/env python3
"""Focused parity checks for Task 12E memory commands."""

import os
import sys
import tempfile
import traceback
from contextlib import contextmanager
from types import SimpleNamespace

import gdb

sys.path.insert(0, os.getcwd())
from gef import Gef


def check(condition, message):
    if not condition:
        failures.append("AssertionError: {!s}".format(message))


failures = []

try:
    Gef.main()

    from gef.commands.memory import calc, compare, dump, investigate

    stack_address_help = next(
        action.help for action in investigate.StackRecoverCommand.parser._actions
        if action.dest == "address"
    )
    check("(default: current_arch.sp)" in stack_address_help, stack_address_help)

    # A short physical read must not be accepted as a complete comparison.
    memcmp = compare.MemoryCompareCommand.__new__(compare.MemoryCompareCommand)
    memcmp.args = SimpleNamespace(phys1=True, phys2=True)
    errors = []
    old_read_physmem, old_err = compare.read_physmem, compare.err
    try:
        compare.read_physmem = lambda address, size: b"A" * (size - 1)
        compare.err = errors.append
        check(memcmp.read_data(0x1000, 0x2000, 8) is None, "short memcmp read was accepted")
        check(errors == ["Read error 0x1000"], errors)
    finally:
        compare.read_physmem, compare.err = old_read_physmem, old_err

    # An incomplete strlen read must reject the result and name the current page.
    strlen = calc.StringLengthCommand.__new__(calc.StringLengthCommand)
    reads = iter((b"A" * 0x1000, b"B" * 0x0f + b"\0"))
    errors = []
    old_read_memory, old_err = calc.read_memory, calc.err
    try:
        calc.read_memory = lambda address, size: next(reads)
        calc.err = errors.append
        check(strlen.check(False, 0x1000) is None, "short strlen read was accepted")
        check(errors == ["Read error 0x2000"], errors)
    finally:
        calc.read_memory, calc.err = old_read_memory, old_err

    # Binwalk must request a safe read and remove its temporary file after scanning.
    entry = SimpleNamespace(
        page_start=0x1000, page_end=0x1004, size=4, permission="rw-", path="[heap]",
    )
    calls = []
    scanned = []
    old_maps = investigate.ProcessMap.get_process_maps_exclude_special_regions
    old_read_memory = investigate.read_memory
    old_tempfile = investigate.ContextManager.temporary_file
    old_binwalk = sys.modules.get("binwalk")
    old_arch = investigate.runtime.current_arch
    old_temp_dir = investigate.GEF_TEMP_DIR

    @contextmanager
    def temporary_file(data, prefix="", suffix=None):
        fd, path = tempfile.mkstemp(prefix=prefix, suffix=suffix or "")
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
            yield path
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def scan(path, signature):
        scanned.append((path, os.path.exists(path), signature))
        raise RuntimeError("synthetic scan failure")

    fake_binwalk = SimpleNamespace(scan=scan)
    try:
        with tempfile.TemporaryDirectory(prefix="gef-memory-12e-") as temp_dir:
            investigate.ProcessMap.get_process_maps_exclude_special_regions = lambda allow_vdso: [entry]
            investigate.read_memory = lambda address, size, **kwargs: calls.append((address, size, kwargs)) or b"DATA"
            investigate.ContextManager.temporary_file = temporary_file
            investigate.runtime.current_arch = SimpleNamespace(ptrsize=8)
            investigate.GEF_TEMP_DIR = temp_dir
            sys.modules["binwalk"] = fake_binwalk
            command = investigate.BinwalkMemoryCommand.__new__(investigate.BinwalkMemoryCommand)
            command.args = SimpleNamespace(maxsize=0x1000, filter=[], exclude=[], commit=True)
            try:
                command.memory_binwalk()
            except RuntimeError as exception:
                check(str(exception) == "synthetic scan failure", exception)
            else:
                check(False, "binwalk scan failure was swallowed")
            check(calls == [(0x1000, 4, {"safe": True})], calls)
            check(len(scanned) == 1 and scanned[0][1:] == (True, True), scanned)
            check(not os.path.exists(scanned[0][0]), "binwalk temporary file leaked")
    finally:
        investigate.ProcessMap.get_process_maps_exclude_special_regions = old_maps
        investigate.read_memory = old_read_memory
        investigate.ContextManager.temporary_file = old_tempfile
        investigate.runtime.current_arch = old_arch
        investigate.GEF_TEMP_DIR = old_temp_dir
        if old_binwalk is None:
            sys.modules.pop("binwalk", None)
        else:
            sys.modules["binwalk"] = old_binwalk

    # An offset at EOF cannot produce a meaningful load and must be rejected.
    errors = []
    old_err = dump.err
    try:
        dump.err = errors.append
        with tempfile.NamedTemporaryFile() as stream:
            stream.write(b"ABCD")
            stream.flush()
            args = SimpleNamespace(file_path=stream.name, file_offset=4, load_size=None)
            check(dump.LoadFileCommand.get_load_size(args) is None, "EOF offset was accepted")
        check(errors and "FILE_OFFSET is out of the file" in errors[-1], errors)
    finally:
        dump.err = old_err
except BaseException:
    failures.append(traceback.format_exc())

if failures:
    print("FAIL:\n" + "\n".join(failures))
    print("UPSTREAM MEMORY 12E FAIL")
    sys.stdout.flush()
    os._exit(1)
print("UPSTREAM MEMORY 12E PASS")
sys.stdout.flush()
os._exit(0)
