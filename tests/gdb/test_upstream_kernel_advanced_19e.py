"""Focused upstream parity checks for Task 19E kernel commands."""

import inspect
import sys
import traceback
from types import SimpleNamespace
from unittest.mock import patch

import gdb

sys.path.insert(0, ".")

from gef import Gef

Gef.main()

from gef.commands.kernel import advanced
from gef.core import runtime


def unwrap(func):
    while hasattr(func, "__wrapped__"):
        func = func.__wrapped__
    return func


def test_owned_commands_and_pinned_method_surfaces():
    expected = {
        advanced.KernelBlockDevicesCommand: {"__init__", "do_invoke"},
        advanced.KernelCharacterDevicesCommand: {"print_meta", "print_nodes", "do_invoke"},
        advanced.KernelDeviceIOCommand: {"get_resources", "do_invoke"},
        advanced.KernelDmaBufCommand: {"dump_sgl", "dump_db_list", "do_invoke"},
        advanced.KernelFileSystemsCommand: {"initialize", "parse_file_systems", "do_invoke"},
        advanced.KernelMountCommand: {"initialize", "make_row", "dump_namespace", "do_invoke"},
        advanced.KernelPathCommand: {
            "initialize", "initialize_tasks", "resolve_root", "resolve_targets",
            "dump", "dump_without_mount", "do_invoke",
        },
        advanced.KernelPciDeviceCommand: {
            "get_description", "search_label", "dump_devices", "dump_pci", "do_invoke",
        },
        advanced.KernelPipeCommand: {"get_flags_str", "dump_pipe", "do_invoke"},
    }
    for cls, methods in expected.items():
        assert cls._cmdline_ in runtime.CommandRegistry.instances
        actual = {name for name, value in cls.__dict__.items() if inspect.isfunction(value)}
        assert actual == methods, (cls.__name__, actual, methods)
        source = inspect.getsource(cls)
        assert "LOONGARCH64" in source
        assert "SPARC32" in source


def test_pipe_uses_triple_discovery_contract_and_pinned_legacy_label():
    class FakePipe:
        meta = []
        ring_buffer = False

        def get_pipe_files(self):
            return [(0x1000, 0x2000)], {0x1000: [("init", 1, 3)]}, None

        def initialize(self, pipe_files, force=False):
            assert pipe_files == [(0x1000, 0x2000)]
            assert force is False
            return True

        def get_pipe(self, inode):
            assert inode == 0x2000
            return {
                "pipe_inode_info": 0x3000, "bufs": 0x4000, "used": 1,
                "tail": 0, "ring_size": 2, "buffers": [], "watch_queue": 0,
                "notification": False,
            }

    output = []
    command = SimpleNamespace(
        quiet_info=lambda _line: None, quiet_err=lambda line: output.append(line),
        print_output=lambda **_kwargs: None, err_add_out=lambda line: output.append(line),
    )
    command.dump_pipe = lambda pipe_files, owners: advanced.KernelPipeCommand.dump_pipe(
        command, pipe_files, owners
    )
    args = SimpleNamespace(
        inode_filter=[], file_filter=[], rescan=False, meta=False, quiet=True, no_pager=True,
    )
    command.args = args
    with patch.object(advanced.Kernel, "get_slab_type", return_value="SLUB"), patch.object(
        advanced.Kernel, "layout", return_value=SimpleNamespace(is_complete=True)
    ), patch.object(advanced.Kernel, "pipe", return_value=FakePipe()):
        unwrap(advanced.KernelPipeCommand.do_invoke)(command, args)
    assert any("nrbufs: 1, curbuf: 0, buffers: 2" in line for line in command.out)


def test_device_io_explicit_resource_limits_target_walk_to_requested_root():
    seen = []
    layout = {
        "source": "test", "size": 0x40, "width": 8,
        "start": 0, "end": 8, "name": 16, "flags": 24,
        "desc": None, "parent": 32, "sibling": 40, "child": 48,
    }
    command = SimpleNamespace(
        quiet_info=lambda _line: None, print_output=lambda **_kwargs: None,
        get_resources=lambda root, expected_name, expected_flag: seen.append(
            (root, expected_name, expected_flag)
        ) or [],
        layout=layout, incomplete=[],
    )
    args = SimpleNamespace(resource=0x12340000, meta=True, quiet=True, no_pager=True)
    with patch.object(
        advanced.KernelAddressHeuristicFinder, "get_ioport_resource",
        side_effect=AssertionError("unexpected heuristic target read"),
    ), patch.object(
        advanced.KernelAddressHeuristicFinder, "get_iomem_resource",
        side_effect=AssertionError("unexpected heuristic target read"),
    ):
        unwrap(advanced.KernelDeviceIOCommand.do_invoke)(command, args)
    assert seen == [(0x12340000, None, None)]


def run_checks():
    test_owned_commands_and_pinned_method_surfaces()
    test_pipe_uses_triple_discovery_contract_and_pinned_legacy_label()
    test_device_io_explicit_resource_limits_target_walk_to_requested_root()


try:
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM KERNEL ADVANCED 19E FAIL")
    gdb.execute("quit 1")

print("UPSTREAM KERNEL ADVANCED 19E PASS")
gdb.execute("quit 0")
