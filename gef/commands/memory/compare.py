"""GEF memory commands (category 03-c) extracted from the monolithic gef.py.

Memory compare commands.

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""

import argparse
import os

import gdb

from gef.commands.base import (
    BufferingOutput,
    GenericCommand,
    only_if_gdb_running,
    parse_args,
    register_command,
)
from gef.core import runtime
from gef.core.address import AddressUtil
from gef.core.color import err
from gef.core.memory import read_memory
from gef.core.process import ProcessMap, is_qemu_system
from gef.core.qemu import read_physmem
from gef.core.utils import GefUtil

@register_command
class MemoryCompareCommand(GenericCommand, BufferingOutput):
    """Compare the memory contents of two locations."""

    _cmdline_ = "memcmp"
    _category_ = "03-c. Memory - Compare"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--phys1", action="store_true", help="treat LOCATION1 as a physical address.")
    parser.add_argument("location1", metavar="LOCATION1", type=AddressUtil.parse_address,
                        help="first address for comparison.")
    parser.add_argument("--phys2", action="store_true", help="treat LOCATION2 as a physical address.")
    parser.add_argument("location2", metavar="LOCATION2", type=AddressUtil.parse_address,
                        help="second address for comparison.")
    parser.add_argument("size", metavar="SIZE", type=AddressUtil.parse_address, help="the size for comparison.")
    parser.add_argument("-f", "--full", action="store_true", help="display the same line without omitting.")
    parser.add_argument("-t", "--telescope-like", action="store_true", help="compare the output like telescope.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    def read_data(self, from1, from2, size):
        try:
            if self.args.phys1:
                from1data = read_physmem(from1, size)
            else:
                from1data = read_memory(from1, size)
            if from1data is None or len(from1data) != size:
                raise gdb.MemoryError
        except (gdb.MemoryError, ValueError, OverflowError, MemoryError):
            err("Read error {:#x}".format(from1))
            return None

        try:
            if self.args.phys2:
                from2data = read_physmem(from2, size)
            else:
                from2data = read_memory(from2, size)
            if from2data is None or len(from2data) != size:
                raise gdb.MemoryError
        except (gdb.MemoryError, ValueError, OverflowError, MemoryError):
            err("Read error {:#x}".format(from2))
            return None

        return from1data, from2data

    def memcmp_telescope_like(self, from1data, from2data):
        unpack = GefUtil.get_unpack()
        diff_found = False
        asterisk = False

        for pos in range(0, self.args.size, runtime.current_arch.ptrsize):
            f1_bin = from1data[pos : pos + runtime.current_arch.ptrsize]
            f2_bin = from2data[pos : pos + runtime.current_arch.ptrsize]

            if not self.args.full:
                if f1_bin == f2_bin:
                    if asterisk is False:
                        self.out.append("*")
                        asterisk = True
                    continue

            diff_found = True
            asterisk = False

            f1_hex = ProcessMap.lookup_address(unpack(f1_bin))
            f2_hex = ProcessMap.lookup_address(unpack(f2_bin))

            addr1 = ProcessMap.lookup_address(self.args.location1 + pos)
            addr2 = ProcessMap.lookup_address(self.args.location2 + pos)
            self.out.append("{!s}|{:+#07x}|{:+04d}: {:s}  |  {!s}|{:+#07x}|{:+04d}: {:s}".format(
                addr1, pos, pos // runtime.current_arch.ptrsize, f1_hex.long_fmt(),
                addr2, pos, pos // runtime.current_arch.ptrsize, f2_hex.long_fmt(),
            ))

        if diff_found is False:
            self.info_add_out("No difference")
        return

    def memcmp(self, from1data, from2data):
        lines = GefUtil.hexdump_diff(
            from1data, from2data,
            lambda pos: ProcessMap.lookup_address(self.args.location1 + pos),
            lambda pos: ProcessMap.lookup_address(self.args.location2 + pos),
            full=self.args.full,
        )
        self.out.extend(lines)

        if all(line == "*" for line in lines):
            self.info_add_out("No difference")
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        if args.phys1 or args.phys2:
            if not is_qemu_system():
                err("Unsupported `--phys` option in this gdb mode")
                return

        self.out = []
        if args.size == 0:
            self.info_add_out("The size is zero, maybe wrong")

        ret = self.read_data(args.location1, args.location2, args.size)
        if ret is None:
            return

        from1data, from2data = ret
        if args.telescope_like:
            if runtime.current_arch is None:
                err("runtime.current_arch is None")
                return
            if args.size % runtime.current_arch.ptrsize != 0:
                err("The size must be aligned {:#x}".format(runtime.current_arch.ptrsize))
                return
            self.memcmp_telescope_like(from1data, from2data)
        else:
            self.memcmp(from1data, from2data)
        self.print_output(check_terminal_size=True)
        return


@register_command
class BincompareCommand(GenericCommand, BufferingOutput):
    """Compare an binary file with the memory position looking for badchars."""

    _cmdline_ = "bincompare"
    _category_ = "03-c. Memory - Compare"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("filename", metavar="FILENAME", help="specifies the binary file to be compared.")
    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="specifies the memory address.")
    parser.add_argument("size", metavar="SIZE", nargs="?", type=AddressUtil.parse_address,
                        help="specifies the size.")
    parser.add_argument("--file-offset", type=AddressUtil.parse_address, default=0,
                        help="specifies the file offset.")
    parser.add_argument("-f", "--full", action="store_true", help="display the same line without omitting.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_FILENAME)
        return

    def compare(self, from1data, from2data, size):
        if len(from1data) < size or len(from2data) < size:
            self.err_add_out("Insufficient data: requested {:#x} bytes, file has {:#x}, memory has {:#x}".format(
                size, len(from1data), len(from2data),
            ))
            return

        width = len(hex(self.args.file_offset + size))
        lines = GefUtil.hexdump_diff(
            from1data[:size], from2data[:size],
            lambda pos: "{:#{:d}x}".format(self.args.file_offset + pos, width),
            lambda pos: ProcessMap.lookup_address(self.args.address + pos),
            full=self.args.full,
        )
        self.out.extend(lines)

        if all(line == "*" for line in lines):
            self.info_add_out("No difference")
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        # file_data
        if args.file_offset < 0:
            err("File offset must be >= 0")
            return
        if args.size is not None and args.size < 0:
            err("Size must be >= 0")
            return
        if not os.path.isfile(args.filename):
            err("Specified file '{:s}' does not exist".format(args.filename))
            return
        try:
            with open(args.filename, "rb") as fd:
                fd.seek(args.file_offset)
                if args.size is not None:
                    file_data = fd.read(args.size)
                else:
                    file_data = fd.read()
        except (OSError, ValueError, OverflowError) as e:
            err("Cannot read file '{:s}': {!s}".format(args.filename, e))
            return
        file_size = len(file_data)

        # size
        if args.size is None:
            size = file_size
        else:
            if args.size > file_size:
                err("The file size is too short")
                return
            size = args.size
            file_data = file_data[:size]

        if size == 0:
            err("Comparing size is 0, nothing to do")
            return

        # memory_data
        memory_data = read_memory(args.address, size, safe=True)
        if memory_data is None:
            err("Cannot reach memory {:#x}".format(args.address))
            return

        self.out = []
        self.compare(file_data, memory_data, size)
        self.print_output(check_terminal_size=True)
        return
