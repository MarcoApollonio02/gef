"""GEF register access (Layer 1).

`get_register` reads a register through gdb (with fallbacks for qemu-system,
vmware and kgdb targets); `to_unsigned_long` casts a gdb.Value to unsigned long.

References to `process` helpers and to command classes (Phase 2) are
late-imported inside `get_register`, because those modules do not exist yet.
"""
import gdb
import re

from gef.core.address import AddressUtil
from gef.core.color import Color
from gef.core.memory import u128


def to_unsigned_long(v):
    """Cast a gdb.Value to unsigned long."""
    mask = AddressUtil.get_vmem_end_mask()
    return int(v.cast(gdb.Value(mask).type)) & mask


# Don't use cache.
# This is because there is a command that performs step execution internally.
def get_register(regname, use_mbed_exec=False, use_monitor=False, full_width=False):
    """Return a register's value."""

    from gef.core.process import is_arm32, is_arm64, is_hppa32, is_kgdb, is_qemu_system, is_riscv32, is_riscv64, is_vmware, is_x86

    if regname[0] in ["%", "@"]:
        regname = "$" + regname[1:]

    if regname[0] != "$":
        regname = "$" + regname

    try:
        # `read_register` is about 2.7x faster than `parse_and_eval` for the same register,
        # but it only knows the real and pseudo registers of the target, so keep
        # `parse_and_eval` as a fallback.
        try:
            value = gdb.selected_frame().read_register(regname[1:])
        except (gdb.error, ValueError, AttributeError):
            value = gdb.parse_and_eval(regname)

        if value.type.code == gdb.TYPE_CODE_INT:
            if full_width:
                return int(value) & ((1 << (value.type.sizeof * 8)) - 1)
            return to_unsigned_long(value)
        elif value.type.name == "vec128":
            if hasattr(value, "bytes"):
                return u128(value.bytes)
            else:
                return eval(str(value["uint128"]))
        else:
            return int(value)
    except gdb.error:
        if is_hppa32() and regname == "$r0":
            return 0
        try:
            value = gdb.selected_frame().read_register(regname[1:])
            return int(value)
        except (gdb.error, ValueError, AttributeError):
            pass

    if use_mbed_exec and is_qemu_system() and is_arm32():
        # Note that attempting to read a non-existent register will jump to an Undefined exception
        try:
            r = gdb.execute("read-system-register-for-qemu-arm {:s}".format(regname), to_string=True)
            # the output of a failure (e.g., "Unknown register name") has no value
            match = re.search(re.escape(regname.lstrip("$").upper()) + r"\s*=\s*(0x[0-9a-fA-F]+)", Color.remove_color(r))
            if match:
                return int(match.group(1), 16)
        except gdb.error:
            pass

    if use_monitor and is_qemu_system() and is_x86():
        regname = regname.lstrip("$").upper()
        from gef.core.pagewalk import PageTable

        try:
            res = PageTable.execute_monitor("info registers")
        except gdb.error:
            res = ""
        r = re.search(r"{:s}=(\S+)".format(regname), res)
        if r:
            return int(r.group(1), 16)

    if use_monitor and is_vmware() and is_x86():
        regname = regname.lstrip("$")
        try:
            res = gdb.execute("monitor r {:s}".format(regname), to_string=True)
        except gdb.error:
            res = ""
        r = re.search(r"{:s}=(\S+)".format(regname), res)
        if r:
            return int(r.group(1), 16)

    if use_mbed_exec and is_kgdb() and (is_x86() or is_arm64() or is_riscv32() or is_riscv64()):
        from gef.commands.kernel.register import ReadSystemRegisterForKgdbCommand

        if ReadSystemRegisterForKgdbCommand.is_supported_reg(regname):
            try:
                r = gdb.execute("read-system-register-for-kgdb {:s}".format(regname), to_string=True)
                match = re.search(re.escape(regname.lstrip("$")) + r"\s*=\s*(0x[0-9a-fA-F]+)", Color.remove_color(r))
                if match:
                    return int(match.group(1), 16)
            except gdb.error:
                pass

    return None

