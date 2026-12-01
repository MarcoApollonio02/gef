"""Focused upstream parity checks for SMM and other kernel commands."""

import sys
import traceback
from types import SimpleNamespace
from unittest.mock import patch

import gdb

sys.path.insert(0, ".")

from gef import Gef

Gef.main()

from gef.commands.kernel import other
from gef.core import runtime


def test_owned_command_registrations():
    for cmdline in (
        "kdiff", "ksearch-code-ptr", "qemu-device-info", "smm-dump",
        "smm-info", "smm-status", "uefi-ovmf-info",
    ):
        assert cmdline in runtime.CommandRegistry.instances


def test_smm_commands_share_the_smm_category():
    commands = (other.SmmStatusCommand, other.SmmDumpCommand, other.SmmInfoCommand)
    assert {command._category_ for command in commands} == {
        "06-k. Qemu-system/KGDB Cooperation - SMM"
    }


def test_smm_status_classifies_recorded_states():
    base = {
        "pc": 0x38000,
        "pc_phys": 0x38000,
        "smram": (0x30000, 0x10000, "TSEG"),
        "monitor_token": "SMM=1",
        "pc_in_smram": True,
    }
    cases = (
        ({"state": True, "monitor_state": True, "source": "monitor"}, "CURRENTLY IN SMM"),
        ({"state": False, "monitor_state": False, "source": "monitor"}, "NOT in SMM"),
        ({"state": None, "monitor_state": None, "source": None}, "SMM STATE UNKNOWN"),
    )
    for changes, verdict in cases:
        status = dict(base)
        status.update(changes)
        rendered = "\n".join(other.SmmStatusCommand.format_status(status))
        assert verdict in rendered


def test_smm_preview_warns_when_system_address_space_is_masked():
    status = {
        "state": False,
        "pc_phys": 0x38000,
        "pc_in_smram": True,
        "smram": (0x30000, 0x10000, "TSEG"),
    }
    command = SimpleNamespace(out=[], warn_add_out=lambda line: command.out.append(line))
    with patch.object(
        other.SystemManagementMemory,
        "read_smram",
        return_value=(bytes(range(16)), {"masked": True, "read_bytes": 16, "unreadable_ranges": []}),
    ):
        other.SmmStatusCommand.add_smram_preview(command, status)
    assert any("chipset masking may have hidden the contents" in line for line in command.out)


def test_kdiff_custom_commands_do_not_add_default_targets():
    args = other.KernelDiffCommand.parser.parse_args(["save", "-c", "maintenance info sections"])
    command = SimpleNamespace(default_targets=other.KernelDiffCommand.default_targets,
                              target_commands=other.KernelDiffCommand.target_commands)
    with patch.object(other, "is_x86", return_value=True):
        commands = other.KernelDiffCommand.get_commands(command, args)
    assert commands == ["maintenance info sections"]


def test_qemu_device_alias_resolves_to_canonical_driver():
    instance = {
        "driver": "virtio-net-pci", "id": "net0",
        "qom_path": "/machine/peripheral/net0", "memory_regions": [], "bars": [],
    }
    command = SimpleNamespace(args=SimpleNamespace(device="virtio-net"), out=[])
    command.err_add_out = lambda line: command.out.append(line)
    command.info_add_out = lambda line: command.out.append(line)
    resolved = other.QemuDeviceInfoCommand.resolve_device_instance(
        command, {"argument": "virtio-net", "properties": {}}, [instance],
        {"virtio-net": "virtio-net-pci"}
    )
    assert resolved["driver"] == "virtio-net-pci"
    assert resolved["id"] == "net0"


def run_checks():
    test_owned_command_registrations()
    test_smm_commands_share_the_smm_category()
    test_smm_status_classifies_recorded_states()
    test_smm_preview_warns_when_system_address_space_is_masked()
    test_kdiff_custom_commands_do_not_add_default_targets()
    test_qemu_device_alias_resolves_to_canonical_driver()


try:
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM KERNEL OTHER 20B FAIL")
    gdb.execute("quit 1")

print("UPSTREAM KERNEL OTHER 20B PASS")
gdb.execute("quit 0")
