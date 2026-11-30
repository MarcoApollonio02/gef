#!/usr/bin/env python3
"""Focused upstream process-map regression checks.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_process_maps.py
"""

import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core.address import Permission, Section  # noqa: E402
from gef.core.cache import Cache  # noqa: E402
from gef.core.process import ProcessMap  # noqa: E402

Gef.main()


def build_inferior():
    directory = tempfile.TemporaryDirectory(prefix="gef-process-maps-")
    source = os.path.join(directory.name, "process_maps.c")
    binary = os.path.join(directory.name, "process_maps")
    with open(source, "w", encoding="utf-8") as stream:
        stream.write("int main(void) { return 0; }\n")
    subprocess.run(["cc", "-g", "-O0", "-o", binary, source], check=True)
    gdb.execute("file {}".format(binary))
    gdb.execute("start", to_string=True)
    return directory, binary


_inferior_dir, BINARY = build_inferior()


def test_local_map_discovery_finds_the_inferior_image():
    Cache.reset_gef_caches()
    pid = gdb.selected_inferior().pid
    maps = ProcessMap.get_process_maps_linux(pid, with_thread_info=False)
    assert maps, "pid={!r} proc_exists={!r}".format(pid, os.path.exists("/proc/{}/maps".format(pid)))
    assert any(os.path.basename(section.path) == os.path.basename(BINARY) for section in maps), repr(
        [section.path for section in maps]
    )


def test_malformed_info_proc_mapping_falls_back_without_raising():
    saved_execute = gdb.execute
    saved_explored = ProcessMap.__dict__["get_explored_regions"]
    saved_override = ProcessMap.__dict__["__gef_use_info_proc_mappings__"]

    def controlled_execute(command, *args, **kwargs):
        if command == "info proc mappings":
            return "Mapped address spaces:\nStart Addr End Addr Perms\n0x1000 malformed\n"
        return saved_execute(command, *args, **kwargs)

    try:
        gdb.execute = controlled_execute
        ProcessMap.get_explored_regions = staticmethod(lambda: [])
        ProcessMap.__gef_use_info_proc_mappings__ = True
        assert ProcessMap.get_process_maps_heuristic() == []
    finally:
        gdb.execute = saved_execute
        ProcessMap.get_explored_regions = saved_explored
        ProcessMap.__gef_use_info_proc_mappings__ = saved_override


def test_target_paths_and_region_end_use_strict_boundaries():
    assert ProcessMap.is_target_region("libc", "/usr/lib/libc.so.6")
    assert not ProcessMap.is_target_region("libc", "/usr/lib/libcrypto.so.3")
    assert ProcessMap.is_target_region("stack", "[stack]<tls-th1><stack-th2>")

    section = Section(
        page_start=0x1000,
        page_end=0x2000,
        permission=Permission.from_process_maps("rw-p"),
        path="[heap]",
    )
    saved_lookup = ProcessMap.__dict__["process_lookup_address"]
    try:
        ProcessMap.process_lookup_address = staticmethod(
            lambda address: section if section.page_start <= address < section.page_end else None
        )
        assert ProcessMap.lookup_range(section.page_start) == (0x1000, 0x2000)
        assert ProcessMap.lookup_range(section.page_end - 1) == (0x1000, 0x2000)
        assert ProcessMap.lookup_range(section.page_end) is None
    finally:
        ProcessMap.process_lookup_address = saved_lookup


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

gdb.execute("kill", to_string=True)
_inferior_dir.cleanup()
print("UPSTREAM PROCESS MAPS PASS")
