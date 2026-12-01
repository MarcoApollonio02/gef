"""GEF process-info commands (category 02-c) extracted from the monolithic gef.py.

Memory/section commands.

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""
import argparse
import re

import gdb

from gef.commands.base import (
    BufferingOutput,
    GenericCommand,
    exclude_specific_gdb_mode,
    only_if_gdb_running,
    parse_args,
    register_command,
    require_arch_set,
)
from gef.core import runtime
from gef.core.address import AddressUtil, Permission, Section
from gef.core.cache import Cache
from gef.core.color import Color, err, gef_print, info, titlify, warn
from gef.core.config import Config
from gef.core.process import (
    Path,
    ProcessMap,
    is_arm32_cortex_m,
    is_arm,
    is_arm32,
    is_arm64,
    is_in_kernel,
    is_qemu_system,
    is_qemu_user,
    is_vmware,
    is_loongarch64,
    is_mips,
    is_ppc,
    is_riscv,
    is_s390x,
    is_sparc32,
    is_x86,
    is_x86_32,
    is_x86_64,
)
from gef.core.kernel import AddrMap
from gef.core.registers import get_register
from gef.core.symbols import Symbol
from gef.core.utils import GefUtil

@register_command
class VMMapCommand(GenericCommand, BufferingOutput):
    """Display a comprehensive layout of the virtual memory mapping."""

    _cmdline_ = "vmmap"
    _category_ = "02-c. Process Information - Memory/Section"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--outer", action="store_true",
                        help="display qemu-user's memory map instead of emulated process's memory map.")
    parser.add_argument("filter", metavar="FILTER", nargs="?",
                        help="a part of the path, an address or an expression, or `binary` for the executable itself.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="do not display the offset from the filter address and register information.")
    parser.add_argument("-w", "--writable", action="store_true", help="display writable maps only.")
    parser.add_argument("-x", "--executable", action="store_true", help="display executable maps only.")
    parser.add_argument("-A", "--lines-after", type=int, help="show this many maps after each match.")
    parser.add_argument("-B", "--lines-before", type=int, help="show this many maps before each match.")
    parser.add_argument("-C", "--context", type=int, help="show this many maps before and after each match.")
    parser.add_argument("--gaps", action="store_true", help="display unmapped gaps between maps.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} libc             # show only lines containing the string `libc`",
        "{0:s} binary           # 'binary' means the maps of the executable itself",
        "{0:s} 0x555555577ab0   # show only the line that includes the specified address",
        "{0:s} --outer          # show qemu-user memory map; only valid in qemu-user mode",
    ]).format(_cmdline_)

    def dump_entry(self, entry, print_offset=False):
        # get color
        line_color = ""
        if entry.path.startswith("[stack]"):
            line_color = Config.get("theme.address_stack")
        elif entry.path.startswith("[heap]"):
            line_color = Config.get("theme.address_heap")
        elif entry.permission.value & Permission.EXECUTE:
            line_color = Config.get("theme.address_code")
        elif entry.permission.value & Permission.WRITE:
            line_color = Config.get("theme.address_writable")
        elif entry.permission.value & Permission.READ:
            line_color = Config.get("theme.address_readonly")
        elif entry.permission.value == Permission.NONE:
            line_color = Config.get("theme.address_valid_but_none")
        if entry.permission.value == (Permission.READ | Permission.WRITE | Permission.EXECUTE):
            line_color += " " + Config.get("theme.address_rwx")

        # if qemu-xxx(32bit arch) runs on x86-64 machine, memalign_size does not match
        # AddressUtil.get_memory_alignment()
        if self.args.outer:
            memalign_size = 8
        else:
            memalign_size = None

        # make line
        lines = []
        lines.append(Color.colorify(
            AddressUtil.format_address(entry.page_start, memalign_size, long_fmt=True), line_color,
        ))
        lines.append(Color.colorify(
            AddressUtil.format_address(entry.page_end, memalign_size, long_fmt=True), line_color,
        ))
        lines.append(Color.colorify(
            AddressUtil.format_address(entry.size, memalign_size, long_fmt=True), line_color,
        ))
        lines.append(Color.colorify(
            AddressUtil.format_address(entry.offset, memalign_size, long_fmt=True), line_color,
        ))
        lines.append(Color.colorify(
            str(entry.permission), line_color,
        ))
        if entry.path:
            path = entry.path
            if any(ord(char) < 32 or ord(char) == 127 for char in path):
                path = repr(path)
            lines.append(Color.colorify(path, line_color))
        line = " ".join(lines)

        # offset info
        if not self.args.quiet:
            if print_offset is not False:
                line += Color.colorify(" {:+#x}".format(print_offset), line_color)

        # register info
        if not self.args.quiet and runtime.current_arch is not None:
            register_hints = []
            for regname in runtime.current_arch.all_registers:
                regvalue = get_register(regname)
                if regvalue is None:
                    continue
                if entry.page_start <= regvalue < entry.page_end:
                    register_hints.append(regname)
            if register_hints:
                m = "  <-  {:s}".format(", ".join(list(register_hints)))
                registers_color = Config.get("theme.dereference_register_value")
                line += Color.colorify(m, registers_color)

        self.out.append(line)
        return
    def show_legend(self):
        legend = "[ Legend: {:s} ]".format(
            " | ".join([
                Color.colorify("Code", Config.get("theme.address_code")),
                Color.colorify("Heap", Config.get("theme.address_heap")),
                Color.colorify("Stack", Config.get("theme.address_stack")),
                Color.colorify("Writable", Config.get("theme.address_writable")),
                Color.colorify("ReadOnly", Config.get("theme.address_readonly")),
                Color.colorify("None", Config.get("theme.address_valid_but_none")),
                Color.colorify("RWX", Config.get("theme.address_rwx")),
            ]),
        )
        self.out.append(legend)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("kgdb",))
    def do_invoke(self, args):
        if is_qemu_system() or is_vmware():
            if is_arm32_cortex_m():
                info("Redirect to `xfiles` (args are ignored)")
                gdb.execute("xfiles")
                return
            if is_in_kernel():
                # `kvmmap` supports the same architectures as the other kernel commands (not x86_16)
                if (
                    is_x86_32() or is_x86_64() or is_arm() or is_riscv() or is_mips() or is_ppc() or is_s390x()
                    or is_loongarch64() or is_sparc32()
                ):
                    info("Redirect to `kvmmap` (args are ignored; use `pagewalk` to show phys addr)")
                    gdb.execute("kvmmap")
                    return
            info("Redirect to `pagewalk` (args are ignored)")
            gdb.execute("pagewalk --quiet")
            return

        if args.outer and not is_qemu_user():
            err("Unsupported `--outer` option in this gdb mode")
            return

        if is_qemu_user():
            # the memory map may be changed, so retry memory exploring in get_process_maps()
            Cache.reset_gef_caches(all=True)

        # get maps
        vmmap = ProcessMap.get_process_maps(args.outer)
        if not vmmap:
            for line in gdb.execute("info files", to_string=True).splitlines():
                if line.startswith("Symbols from"):
                    break
            else:
                err("Missing info about architecture. Please set: `file /path/to/target_binary`")
            err("No address mapping information found")
            return

        before = args.lines_before
        after = args.lines_after
        if args.context is not None:
            if before is None:
                before = args.context
            if after is None:
                after = args.context
        before = before or 0
        after = after or 0
        if before < 0 or after < 0 or (args.context is not None and args.context < 0):
            err("Context line counts must not be negative")
            return

        if args.gaps or before or after:
            vmmap = sorted(vmmap, key=lambda section: section.page_start)
        if args.gaps:
            entries = []
            last_end = None
            for entry in sorted(vmmap, key=lambda section: section.page_start):
                if last_end is not None and last_end < entry.page_start:
                    entries.append(Section(
                        page_start=last_end, page_end=entry.page_start,
                        permission=Permission(value=Permission.NONE), path="[gap]"
                    ))
                entries.append(entry)
                if last_end is None or entry.page_end > last_end:
                    last_end = entry.page_end
            vmmap = entries

        # color legend
        self.out = []
        if not Config.get("gef.disable_color"):
            self.show_legend()

        # legend
        fmt = "{:{:d}s} {:{:d}s} {:{:d}s} {:{:d}s} {:4s} {:s}"
        if args.outer:
            memalign_size = 8
        else:
            memalign_size = AddressUtil.get_memory_alignment()
        width =  memalign_size * 2 + 2
        legend = ["Start", width, "End", width, "Size", width, "Offset", width, "Perm", "Path"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        # for filter
        filter_addr1 = None
        filter_addr2 = None
        binary_path = None
        if args.filter == "binary":
            # the local file may be mapped as another path (e.g., the remote path of gdbserver)
            binary_path = Path.get_binary_map_path()
        elif args.filter is not None:
            # a name of a path (e.g., heap and libc) can also be a symbol of the target, so evaluate it only if unmatched
            if not any(args.filter in entry.path for entry in vmmap):
                try:
                    filter_addr1 = AddressUtil.parse_address(args.filter)
                except gdb.error:
                    pass
            try:
                filter_addr2 = int(args.filter, 0)
            except ValueError:
                pass

        matches = {}
        for index, entry in enumerate(vmmap):
            if entry.path != "[gap]":
                if args.writable and not entry.is_writable():
                    continue
                if args.executable and not entry.is_executable():
                    continue

            if not args.filter:
                matches[index] = False
                continue

            if filter_addr1 is not None:
                if entry.page_start <= filter_addr1 < entry.page_end:
                    matches[index] = filter_addr1 - entry.page_start
                    filter_addr1 = None # It never matches a different region
                    continue

            if filter_addr2 is not None:
                if entry.page_start <= filter_addr2 < entry.page_end:
                    matches[index] = filter_addr2 - entry.page_start
                    filter_addr2 = None # It never matches a different region
                    continue

            if args.filter == "binary":
                if binary_path and entry.path in (binary_path, binary_path + " (deleted)"):
                    matches[index] = False
                    continue

            if args.filter in entry.path:
                matches[index] = False

        displayed = set(matches)
        if before or after:
            map_indices = [index for index, entry in enumerate(vmmap) if entry.path != "[gap]"]
            map_positions = {index: position for position, index in enumerate(map_indices)}
            for index in matches:
                if index in map_positions:
                    position = map_positions[index]
                    start = map_indices[max(0, position - before)]
                    end = map_indices[min(len(map_indices) - 1, position + after)]
                else:
                    # a gap is between two maps, so count the maps from its both sides
                    position = sum(1 for map_index in map_indices if map_index < index)
                    start = index
                    end = index
                    if before:
                        start = map_indices[max(0, position - before)]
                    if after:
                        end = map_indices[min(len(map_indices) - 1, position + after - 1)]
                displayed.update(range(start, end + 1))

        for index, entry in enumerate(vmmap):
            if index in displayed:
                self.dump_entry(entry, print_offset=matches.get(index, False))

        # warning message
        if is_qemu_user() and not args.outer:
            if (
                ProcessMap.__gef_use_info_proc_mappings__ is False
                or (ProcessMap.__gef_use_info_proc_mappings__ is None and not ProcessMap.supports_info_proc_mappings())
            ):
                self.info_add_out("Some areas may be undetectable due to heuristic search (auxv, registers, stack)")
                self.info_add_out("Permissions use ELF header or default rw-; dynamic changes undetectable")

        # print
        self.print_output(check_terminal_size=True)
        return



@register_command
class XFilesCommand(GenericCommand, BufferingOutput):
    """Display all libraries (and sections) loaded by binary."""

    _cmdline_ = "xfiles"
    _category_ = "02-c. Process Information - Memory/Section"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("filter", metavar="FILTER", nargs="*", help="regex filter string.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} libc",
        "{0:s} got plt",
        "{0:s} IO_vtables",
    ]).format(_cmdline_)

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        try:
            patterns = [re.compile(filt) for filt in args.filter]
        except re.error as e:
            err("Invalid regex: {!s}".format(e))
            return
        self.out = []

        fmt = "{:{:d}s} {:{:d}s} {:<21s} {:s}"
        width = AddressUtil.get_format_address_width()
        legend = ["Start", width, "End", width, "Name", "File"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        for xfile in ProcessMap.get_info_files():
            lines = []
            lines.append(str(ProcessMap.lookup(xfile.zone_start)))
            lines.append(str(ProcessMap.lookup(xfile.zone_end)))
            lines.append("{:<21s}".format(xfile.name))
            lines.append(xfile.filename)
            line = " ".join(lines)

            if not patterns:
                self.out.append(line)
                continue

            # match against the text without the escape sequences of the colored addresses
            plain_line = Color.remove_color(line)
            for pattern in patterns:
                if pattern.search(plain_line):
                    self.out.append(line)
                    break

        self.print_output(check_terminal_size=True)
        return



@register_command
class XInfoCommand(GenericCommand):
    """Retrieve and display runtime information for the location(s) given as parameter."""

    _cmdline_ = "xinfo"
    _category_ = "02-c. Process Information - Memory/Section"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", nargs="*", type=AddressUtil.parse_address,
                        help="the memory address to show the information. (default: runtime.current_arch.pc)")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} $pc",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    def xinfo(self, address):
        addr = ProcessMap.lookup(address)
        if not addr.valid:
            # a mapped region may not be readable (e.g., [vvar] via ptrace, or [vsyscall] of xonly)
            if not addr.section and not addr.info:
                warn("Cannot reach {:#x} in memory space".format(address))
                return
            warn("Cannot read {:#x}".format(address))

        gdb.execute("vmmap {:#x}".format(address))

        if addr.section:
            page_start = ProcessMap.lookup(addr.section.page_start)
            gef_print("Offset (from mapped):  {!s} + {:#x}".format(
                page_start, addr.value - addr.section.page_start,
            ))

            if addr.section.path and addr.section.path.startswith("/"):
                base_address = ProcessMap.get_section_load_base_address(addr.section)
                # a part of the file mapped alone (e.g., by mmap with an offset) has no base
                if addr.section.offset == 0 or base_address != addr.section.page_start:
                    base_start = ProcessMap.lookup(base_address)
                    gef_print("Offset (from base):    {!s} + {:#x}".format(
                        base_start, addr.value - base_start.section.page_start,
                    ))

        if addr.info:
            zone_start = ProcessMap.lookup(addr.info.zone_start)
            gef_print("Offset (from segment): {!s} ({:s}) + {:#x}".format(
                zone_start, addr.info.name, addr.value - addr.info.zone_start,
            ))

        sym = Symbol.format(address)
        if sym:
            msg = "Symbol:                {:s}".format(sym)
            gef_print(msg)

        if addr.section and addr.section.inode:
            gef_print("Inode:                 {:d}".format(addr.section.inode))

        return

    def xinfo_kernel_pagewalk(self, address):
        command = "pagewalk --vrange {:#x} --no-pager --quiet".format(address)
        maps = AddrMap.get_maps(command=command)
        entry = AddrMap.find_virtual(address, maps=maps)
        if entry is None:
            err("Not found")
            return

        gef_print(str(entry))
        offset = address - entry.vstart
        gef_print("Offset (from virt mapped):  {:#x} + {:#x}".format(entry.vstart, offset))
        if entry.pstart is not None:
            gef_print("Offset (from phys mapped):  {:#x} + {:#x}".format(entry.pstart, offset))
        return

    def xinfo_kernel_kvmmap(self, address):
        ret = gdb.execute("kvmmap {:#x} --no-pager --quiet".format(address), to_string=True)
        gef_print(ret.rstrip())
        return

    def xinfo_kernel_slab(self, address):
        ret = gdb.execute("slab-contains {:#x}".format(address), to_string=True)
        gef_print(ret.rstrip())
        return

    def xinfo_kernel_files(self, address):
        for zone in ProcessMap.get_info_files():
            if zone.name == ".tbss":
                continue
            if zone.zone_start <= address < zone.zone_end:
                gef_print("Offset (from segment): {:#x} ({:s}) + {:#x}".format(
                    zone.zone_start, zone.name, address - zone.zone_start,
                ))
                break
        else:
            err("Not found")

        sym = Symbol.format(address)
        if sym:
            msg = "Symbol:                {:s}".format(sym)
            gef_print(msg)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("kgdb",))
    @require_arch_set
    def do_invoke(self, args):
        if args.location == []:
            locations = [runtime.current_arch.pc]
        else:
            locations = args.location

        # kernel xinfo
        if is_qemu_system() or is_vmware():
            # `kvmmap` and `slab-contains` also work only on the architectures supported by `pagewalk`
            if (
                is_x86() or is_arm32() or is_arm64() or is_riscv() or is_mips() or is_ppc() or is_s390x()
                or is_loongarch64() or is_sparc32()
            ):
                for location in locations:
                    gef_print(titlify("xinfo (from pagewalk): {:#x}".format(location)))
                    self.xinfo_kernel_pagewalk(location)
                    gef_print(titlify("xinfo (from kvmmap): {:#x}".format(location)))
                    self.xinfo_kernel_kvmmap(location)
                    gef_print(titlify("xinfo (from slab-contains): {:#x}".format(location)))
                    self.xinfo_kernel_slab(location)
            else:
                for location in locations:
                    gef_print(titlify("xinfo (from xfiles): {:#x}".format(location)))
                    self.xinfo_kernel_files(location)
            return

        # userland xinfo
        for location in locations:
            try:
                gef_print(titlify("xinfo: {:#x}".format(location)))
                self.xinfo(location)
            except gdb.error as gdb_error:
                err(str(gdb_error))
        return
