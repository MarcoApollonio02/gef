"""Focused parity checks for Task 14D Chromium/V8 heap commands."""

import sys
import traceback
from types import SimpleNamespace
from unittest.mock import patch

import gdb

sys.path.insert(0, ".")
from gef import Gef

Gef.main()

from gef.commands.heap import chromium
from gef.core import runtime


def command_instance(name):
    command = runtime.CommandRegistry.get(name)
    if command is None:
        raise AssertionError("{} was not registered".format(name))
    return command


def test_metadata_and_cache_scope():
    cage = command_instance("cage")
    partition = command_instance("partition-alloc-dump")
    assert cage._category_ == "05-c. Heap - Chromium/V8"
    assert partition._category_ == "05-c. Heap - Chromium/V8"
    assert "Chromium v160" in partition.__doc__
    assert "sentinel bucket" in partition._syntax_
    assert cage.get_isolate.cache_per_cpu is True
    assert cage.get_isolate.cache_per_inferior is True


def test_safe_v8_meta_map_scan():
    command = command_instance("v8-list-maps")
    cage_base = 0x100000000
    command_text = "0x100001000 0x100002000 rw- 0 [v8:ro_space]\n"
    with patch.object(chromium.gdb, "execute", return_value=command_text), \
         patch.object(chromium, "read_memory", return_value=None):
        assert command.get_meta_map(cage_base) is None

    compressed_self = 0x1041
    data = b"\x00" * 0x40 + compressed_self.to_bytes(4, "little") + b"\x00" * 4
    with patch.object(chromium.gdb, "execute", return_value=command_text), \
         patch.object(chromium, "read_memory", return_value=data):
        assert command.get_meta_map(cage_base) == 0x100001041


def test_partition_invalid_target_metadata():
    command = command_instance("partition-alloc-dump")
    invalid = SimpleNamespace(
        buckets_=1,
        sentinel_bucket_=SimpleNamespace(slot_size=1, num_system_pages_per_slot_span=0),
        global_empty_slot_span_ring_size_=0,
        global_empty_slot_span_ring_=(),
    )
    try:
        command.validate_root(invalid)
    except gdb.error as error:
        assert "invalid sentinel bucket" in str(error)
    else:
        raise AssertionError("invalid target metadata was accepted")


def run_checks():
    test_metadata_and_cache_scope()
    test_safe_v8_meta_map_scan()
    test_partition_invalid_target_metadata()


try:
    gdb.execute("file /bin/sleep")
    gdb.execute("start 30", to_string=True)
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM HEAP 14D FAIL")
    gdb.execute("quit 1")
finally:
    try:
        gdb.execute("kill", to_string=True)
    except gdb.error:
        pass

print("UPSTREAM HEAP 14D PASS")
gdb.execute("quit 0")
