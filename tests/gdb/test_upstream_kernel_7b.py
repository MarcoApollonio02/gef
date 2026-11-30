#!/usr/bin/env python3
"""Focused upstream path/filesystem/process-state regression checks."""

import os
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import kernel  # noqa: E402

Gef.main()


def test_path_and_filesystem_helpers_match_kernel_encodings():
    assert kernel.KernelPath.mode_string(0o100755) == "-rwxr-xr-x"
    assert kernel.KernelPath.mode_string(0o104755) == "-rwsr-xr-x"
    assert kernel.KernelPath.mode_string(0o042770) == "drwxrws---"
    assert kernel.KernelDevice.split_devt((8 << 20) | 17) == (8, 17)
    assert kernel.KernelFileSystem.FsEntry._fields == (
        "fst", "name", "super_block", "devname", "major", "minor",
        "mount", "parsed_mount", "mount_point",
    )


def test_malformed_vfs_object_is_rejected_without_leaking_exceptions():
    original_read = kernel.read_int_from_memory
    original_arch = kernel.runtime.current_arch
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        path = object.__new__(kernel.KernelPath)
        path.offset_mount_mnt = 0x20
        path.offset_vfsmount_mnt_root = 0
        path.offset_file_mnt = 0
        path.offset_file_dentry = 8
        path.is_vfsmount = lambda address: True
        path.is_dentry = lambda address, strict=True: True

        def malformed_read(address, safe=False):
            raise OverflowError("wrapped inferior address")

        kernel.read_int_from_memory = malformed_read
        assert path.resolve_object(0xffffffffffffffff, "path") == []
        assert path.resolve_object(0xffffffffffffffff, "mount") == []
        assert path.resolve_object(0xffffffffffffffff, "unknown") == []
    finally:
        kernel.read_int_from_memory = original_read
        kernel.runtime.current_arch = original_arch


def test_process_state_helpers_cover_arch_signals_and_warning_lifecycle():
    original_mips = kernel.is_mips
    try:
        kernel.is_mips = lambda: True
        assert kernel.KernelSighand.get_nsig() == 128
        kernel.is_mips = lambda: False
        assert kernel.KernelSighand.get_nsig() == 64
    finally:
        kernel.is_mips = original_mips

    mm = object.__new__(kernel.KernelMM)
    mm.warnings = ["broken VMA", "cyclic VMA"]
    assert mm.pop_warnings() == ["broken VMA", "cyclic VMA"]
    assert mm.pop_warnings() == []


def test_filesystem_walk_stops_at_the_registered_type_limit():
    original_read = kernel.read_int_from_memory
    original_valid = kernel.is_valid_addr
    try:
        fs = object.__new__(kernel.KernelFileSystem)
        fs.file_systems = 0x1000
        fs.offset_hlist_node = 0
        fs.offset_link = 0
        fs.parse_file_system_type = lambda fst, skip=False: iter(())
        kernel.is_valid_addr = lambda address: True
        reads = [0]

        def bounded_reader(address, safe=False):
            reads[0] += 1
            assert reads[0] <= fs.MAX_FILE_SYSTEM_TYPES + 1
            return address + 8

        kernel.read_int_from_memory = bounded_reader
        output = list(fs.parse_file_systems())
        assert output == [(
            "warn",
            "Stopped at file_system_type traversal limit: 0x3008",
        )]
    finally:
        kernel.read_int_from_memory = original_read
        kernel.is_valid_addr = original_valid


for test in (
    test_path_and_filesystem_helpers_match_kernel_encodings,
    test_malformed_vfs_object_is_rejected_without_leaking_exceptions,
    test_process_state_helpers_cover_arch_signals_and_warning_lifecycle,
    test_filesystem_walk_stops_at_the_registered_type_limit,
):
    test()

print("UPSTREAM KERNEL 7B PASS")
gdb.execute("quit 0")
