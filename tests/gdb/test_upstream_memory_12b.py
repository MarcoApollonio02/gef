#!/usr/bin/env python3
"""Focused parity checks for Task 12B search and value-scan commands."""

import os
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


def test_each_search_command_has_one_registry_entry():
    # Mutation caught: stacking @register_command appends the same class twice,
    # causing redundant command and alias construction during boot.
    owned_names = {
        "ScanSectionCommand",
        "FindSyscallCommand",
        "SearchPatternCommand",
        "SearchCfiGadgetsCommand",
        "StringsCommand",
        "XRefTelescopeCommand",
        "XrefToStringCommand",
    }
    counts = {
        name: sum(command.__name__ == name for command in runtime.CommandRegistry.registered)
        for name in owned_names
    }
    check(all(count == 1 for count in counts.values()), "duplicate registry entries: {!r}".format(counts))


def test_value_scan_new_next_undo_and_reset():
    from gef.commands.memory.search import ValueScanCommand

    first = int(gdb.parse_and_eval("&scan_values[0]"))
    second = int(gdb.parse_and_eval("&scan_values[1]"))
    output = gdb.execute("value-scan new -t dword -s 0x10000 0x6a09e667", to_string=True)
    check("candidate(s)" in output, output)
    history = ValueScanCommand.get_history()
    check(history, "new scan did not create history")
    check(first in history[-1][0] and second in history[-1][0], "new scan missed fixture values")

    gdb.execute("set scan_values[0] = 0xbb67ae85")
    output = gdb.execute("value-scan next changed", to_string=True)
    check("candidate(s) remain" in output, output)
    check(list(ValueScanCommand.get_history()[-1][0]) == [first], "changed scan retained wrong candidates")

    output = gdb.execute("value-scan undo", to_string=True)
    check("Restored" in output, output)
    restored = ValueScanCommand.get_history()[-1][0]
    check(first in restored and second in restored, "undo did not restore candidates")

    output = gdb.execute("value-scan next 0xbb67ae85", to_string=True)
    check(list(ValueScanCommand.get_history()[-1][0]) == [first], "exact next scan retained wrong candidates")

    output = gdb.execute("value-scan reset", to_string=True)
    check("candidates cleared" in output, output)
    check(not ValueScanCommand.get_history(), "reset left candidate history")


def test_search_pattern_skips_an_unreadable_gap_and_resumes():
    base = int(gdb.parse_and_eval("search_mapping"))
    page = int(gdb.parse_and_eval("page_size"))
    end = base + 3 * page
    output = gdb.execute(
        "search-pattern --disable-utf16 GAP_NEEDLE {:#x}-{:#x}".format(base, end),
        to_string=True,
    )
    check("Skipped unreadable memory" in output, output)
    check("{:#x}".format(base) in output, "match before unreadable gap missing: " + output)
    check("{:#x}".format(base + 2 * page) in output, "match after unreadable gap missing: " + output)


tests = [
    test_each_search_command_has_one_registry_entry,
    test_value_scan_new_next_undo_and_reset,
    test_search_pattern_skips_an_unreadable_gap_and_resumes,
]

failures = []
source = r"""
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

volatile uint32_t scan_values[2] = {0x6a09e667, 0x6a09e667};
volatile char *search_mapping;
volatile long page_size;

int main(void) {
    page_size = sysconf(_SC_PAGESIZE);
    search_mapping = mmap(0, 3 * page_size, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memcpy((void *)search_mapping, "GAP_NEEDLE", 10);
    memcpy((void *)(search_mapping + 2 * page_size), "GAP_NEEDLE", 10);
    munmap((void *)(search_mapping + page_size), page_size);
    __builtin_trap();
    return 0;
}
"""

try:
    Gef.main()
    with tempfile.TemporaryDirectory(prefix="gef-memory-12b-") as directory:
        source_path = os.path.join(directory, "inferior.c")
        binary_path = os.path.join(directory, "inferior")
        with open(source_path, "w") as stream:
            stream.write(source)
        subprocess.check_call(["gcc", "-g", "-O0", source_path, "-o", binary_path])
        gdb.execute("file {}".format(binary_path), to_string=True)
        gdb.execute("run", to_string=True)
        for test in tests:
            try:
                test()
            except BaseException:
                failures.append((test.__name__, traceback.format_exc()))
except BaseException:
    failures.append(("initialization", traceback.format_exc()))

if failures:
    for name, detail in failures:
        print("FAIL: {}\n{}".format(name, detail))
    print("UPSTREAM MEMORY 12B FAIL ({:d} failures)".format(len(failures)))
    gdb.execute("quit 1")

print("UPSTREAM MEMORY 12B PASS")
gdb.execute("quit 0")
