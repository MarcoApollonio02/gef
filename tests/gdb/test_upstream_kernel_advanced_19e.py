"""Focused upstream parity checks for Task 19E kernel commands."""

import contextlib
import io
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


def test_owned_parsers_reject_invalid_arguments_before_target_reads():
    invalid = [
        (advanced.KernelPathCommand.parser, ["--type", "not-a-kernel-object", "0x1000"]),
        (advanced.KernelMountCommand.parser, ["--pid", "not-a-pid"]),
        (advanced.KernelDeviceIOCommand.parser, ["--resource", "not-an-address"]),
    ]
    for parser, argv in invalid:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            try:
                parser.parse_args(argv)
            except SystemExit as exc:
                assert exc.code == 2
            else:
                raise AssertionError("invalid arguments were accepted: {!r}".format(argv))
        assert "error:" in stderr.getvalue()


def test_mount_reports_mutually_exclusive_target_error_before_rendering():
    errors = []
    args = SimpleNamespace(
        pid=7, task=0x1000, all=False, tasks=False, verbose=False,
        meta=False, quiet=True, no_pager=True,
    )
    fake_mount = SimpleNamespace(
        namespaces={},
        resolve_targets=lambda pid, task, all_namespaces: (
            (None, None, "--pid and --task are mutually exclusive")
            if (pid, task, all_namespaces) == (7, 0x1000, False)
            else (_ for _ in ()).throw(AssertionError("unexpected arguments"))
        ),
    )
    command = SimpleNamespace(
        quiet_info=lambda _line: None, initialize=lambda: True, meta=[], kmount=fake_mount,
        print_output=lambda **_kwargs: (_ for _ in ()).throw(AssertionError("rendered invalid target")),
    )
    with patch.object(advanced, "err", side_effect=errors.append):
        unwrap(advanced.KernelMountCommand.do_invoke)(command, args)
    assert errors == ["--pid and --task are mutually exclusive"]


def test_changed_device_path_and_mount_rendering():
    # kcdev --nodes renders the newly exposed device/class/range resolution fields.
    device = SimpleNamespace(args=SimpleNamespace(quiet=True), print_output=lambda **_kwargs: None)
    with patch.object(advanced.Symbol, "format", return_value="driver_ops"):
        advanced.KernelCharacterDevicesCommand.print_nodes(device, [
            (0x1000, "ttyS0", "tty", 4, 64, "serial", 0x2000, 0x3000),
        ])
    assert len(device.out) == 1
    assert "ttyS0" in device.out[0] and "serial" in device.out[0]
    assert "0x0000000000002000" in device.out[0] and "driver_ops" in device.out[0]

    # kpath renders mount/vfsmount separately and decorates deleted paths.
    path_info = SimpleNamespace(status="normal")
    fake_path = SimpleNamespace(
        offset_mount_mnt=0x20,
        prepend_path=lambda dentry, vfsmnt, root: path_info,
        decorate_path=lambda info, dentry: "/tmp/removed",
        is_unlinked=lambda dentry: True,
    )
    path = SimpleNamespace(
        args=SimpleNamespace(quiet=True, all=True), kpath=fake_path, out=[],
        quiet_info_add_out=lambda _line: None,
    )
    advanced.KernelPathCommand.dump(path, [(0x4020, 0x5000)], None)
    assert path.out == [
        "0x0000000000005000 0x0000000000004000 0x0000000000004020 normal       /tmp/removed (deleted)"
    ]

    # kmount renders the tree marker, path status, flags, and propagation columns.
    mount_info = SimpleNamespace(
        mount=0x6000, vfsmnt=0x6020, mnt_root=0x7000, super_block=0x8000,
        fstype="ext4", devname="/dev/vda1",
        path_info=SimpleNamespace(path="/srv", status="outside-root"), flags="rw",
        mnt_id=17, group_id=9, master=0, propagation="shared",
    )
    fake_mount = SimpleNamespace(
        get_namespace=lambda root_mount: {"mnt_ns": 0x9000, "tasks": []},
        walk_tree=lambda tree_root: ([(0x6000, "└─ ")], None),
        get_mount_info=lambda mount, root, verbose: mount_info,
    )
    mount = SimpleNamespace(
        args=SimpleNamespace(verbose=True, tasks=False, quiet=True), kmount=fake_mount, out=[],
        quiet_info_add_out=lambda _line: None, warn_add_out=lambda _line: None,
        err_add_out=lambda _line: None,
    )
    mount.make_row = lambda info, mark: advanced.KernelMountCommand.make_row(mount, info, mark)
    advanced.KernelMountCommand.dump_namespace(mount, 0x6000, 0x6000, None)
    row = mount.out[-1]
    assert "ext4" in row and "/dev/vda1" in row
    assert "└─ /srv (outside-root)" in row and "rw" in row
    assert "17" in row and "9" in row and "none" in row and "shared" in row


def run_checks():
    test_owned_commands_and_pinned_method_surfaces()
    test_pipe_uses_triple_discovery_contract_and_pinned_legacy_label()
    test_device_io_explicit_resource_limits_target_walk_to_requested_root()
    test_owned_parsers_reject_invalid_arguments_before_target_reads()
    test_mount_reports_mutually_exclusive_target_error_before_rendering()
    test_changed_device_path_and_mount_rendering()


try:
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM KERNEL ADVANCED 19E FAIL")
    gdb.execute("quit 1")

print("UPSTREAM KERNEL ADVANCED 19E PASS")
gdb.execute("quit 0")
