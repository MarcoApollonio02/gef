"""GEF memory commands (category 03-a) extracted from the monolithic gef.py.

Memory search commands.

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""

import argparse
import bisect
import codecs
import functools
import os
import re
import struct
import sys

import gdb

from gef.commands.base import (
    ContextManager,
    BufferingOutput,
    GenericCommand,
    exclude_specific_gdb_mode,
    only_if_gdb_running,
    only_if_specific_arch,
    parse_args,
    register_command,
    require_arch_set,
)
from gef.core import runtime
from gef.core.address import Address, AddressUtil, Endian, Permission, Section
from gef.core.color import Color, err, gef_print, info, ok, titlify, warn
from gef.core.display import ProgressBar
from gef.core.kernel import AddrMap
from gef.core.config import Config
from gef.core.elf import Elf
from gef.core.instruction import Disasm, get_insn
from gef.core.memory import hexdump, is_valid_addr, read_memory
from gef.core.pagewalk import KernelAddressHeuristicFinderUtil, PageMap
from gef.core.process import (
    Path,
    ProcessMap,
    get_pagesize,
    is_alive,
    is_arc32,
    is_arc64,
    is_arm32,
    is_arm32_cortex_m,
    is_arm64,
    is_cris,
    is_csky,
    is_m68k,
    is_microblaze,
    is_nios2,
    is_or1k,
    is_riscv,
    is_s390x,
    is_sh4,
    is_in_kernel,
    is_kgdb,
    is_qemu_system,
    is_qemu_user,
    is_vmware,
    is_x86,
    is_x86_32,
)
from gef.core.qemu import read_physmem
from gef.core.strings import String
from gef.core.symbols import Symbol
from gef.core.utils import GEF_TEMP_DIR, GefUtil, align, slice_unpack, slicer

@register_command
@register_command
class ScanSectionCommand(GenericCommand):
    """Find memory addresses mapped across different regions."""

    _cmdline_ = "scan-section"
    _category_ = "03-a. Memory - Search"
    _aliases_ = ["peek-pointers", "leakfind", "p2p"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("haystack", metavar="HAYSTACK", nargs="?", default="any",
                        help="where to search for the needle. (default: %(default)s)")
    parser.add_argument("needle", metavar="NEEDLE", nargs="?", default="any",
                        help="what to search for. (default: %(default)s)")
    parser.add_argument("-s", "--stride", type=AddressUtil.parse_address,
                        help="number of bytes between pointer candidates (default: pointer size).")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} stack binary                        # scan binary address from stack",
        "{0:s} stack libc                          # scan libc address from stack",
        "{0:s} stack heap                          # scan heap address from stack",
        "{0:s} heap libc                           # scan libc address from heap",
        "{0:s} 0x555555772000-0x555555774000 libc  # support address range",
        "{0:s} any any",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "HAYSTACK and NEEDLE are `any`, `binary` (or `bin`), a region name (e.g., `heap`, `stack`, `libc`), or `START-END`.",
        "`START-END` is a range of hexadecimal addresses with 0x, excluding END.",
    ])

    def scan(self, haystack, needle, stride=None):

        def parse_range(text):
            try:
                start, end = AddressUtil.parse_string_range(text)
            except ValueError:
                start, end = None, None
            if start is None or start >= end:
                err("Invalid range: {:s}".format(text))
                return None
            return start, end

        needle_sections = []
        haystack_sections = []
        width = runtime.current_arch.ptrsize
        if stride is None:
            stride = width
        unpack = GefUtil.get_unpack(width)

        if haystack and "0x" in haystack.lower():
            haystack_range = parse_range(haystack)
            if haystack_range is None:
                return
            start, end = haystack_range
            haystack_sections.append((start, end, ""))

        if needle and "0x" in needle.lower():
            needle_range = parse_range(needle)
            if needle_range is None:
                return
            needle_sections.append(needle_range)

        # ptrace reads PROT_NONE reservations too, but scanning their zeros is very slow
        for sect in ProcessMap.get_process_maps_exclude_special_regions(allow_vdso=True):
            if sect.is_readable() and ProcessMap.is_target_region(haystack, sect.path):
                haystack_sections.append((sect.page_start, sect.page_end, os.path.basename(sect.path)))
        for sect in ProcessMap.get_process_maps():
            if ProcessMap.is_target_region(needle, sect.path):
                needle_sections.append((sect.page_start, sect.page_end))

        if not haystack_sections:
            err("Could not find the readable region of the haystack")
            return
        if not needle_sections:
            err("Could not find the region of the needle")
            return

        reader = functools.partial(read_memory, safe=True)
        for hstart, hend, hname in haystack_sections:
            tail = b""
            previous_end = None
            skipped_start = None
            skipped_end = None
            chunks = GefUtil.iter_readable_chunks(hstart, hend, 0x400 * get_pagesize(), reader)
            for chunk_addr, mem in chunks:
                if mem is None:
                    if skipped_start is None:
                        skipped_start = chunk_addr
                    skipped_end = min(chunk_addr + get_pagesize() - chunk_addr % get_pagesize(), hend)
                    tail = b""
                    previous_end = None
                    continue
                if skipped_start is not None:
                    warn("Skipped unreadable memory at {:#x}-{:#x}".format(skipped_start, skipped_end))
                    skipped_start = None
                if previous_end == chunk_addr:
                    base = chunk_addr - len(tail)
                    data = tail + mem
                else:
                    base = chunk_addr
                    data = mem
                for offset in range((hstart - base) % stride, len(data) - width + 1, stride):
                    target = unpack(data[offset:offset + width])
                    for nstart, nend in needle_sections:
                        if not (nstart <= target < nend):
                            continue
                        source = base + offset
                        deref = AddressUtil.recursive_dereference_to_string(source)
                        if hname != "":
                            name = Color.colorify(hname, "yellow")
                            gef_print("{:s}: {:s}".format(name, deref))
                        else:
                            gef_print(" {:s}".format(deref))
                        break
                if width > 1:
                    tail = data[-(width - 1):]
                previous_end = chunk_addr + len(mem)
            if skipped_start is not None:
                warn("Skipped unreadable memory at {:#x}-{:#x}".format(skipped_start, skipped_end))
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware"))
    @require_arch_set
    def do_invoke(self, args):
        haystack = args.haystack
        needle = args.needle
        if args.stride is not None and args.stride <= 0:
            err("Stride must be positive")
            return

        info("Searching for addresses in '{:s}' that point to '{:s}'".format(
            Color.yellowify(haystack), Color.yellowify(needle),
        ))

        if haystack == "any":
            haystack = None
        elif haystack in ["binary", "bin"]:
            haystack = Path.get_binary_map_path()
            if haystack is None:
                return

        if needle == "any":
            needle = None
        elif needle in ["binary", "bin"]:
            needle = Path.get_binary_map_path()
            if needle is None:
                return

        self.scan(haystack, needle, args.stride)
        return



@register_command
@register_command
class FindSyscallCommand(GenericCommand, BufferingOutput):
    """Find the syscall gadget."""

    _cmdline_ = "find-syscall"
    _category_ = "03-a. Memory - Search"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("section", metavar="SECTION_OR_START_ADDR", nargs="?",
                        help="section name or starting address of search range.")
    parser.add_argument("size", metavar="SIZE", nargs="?",
                        help="search range size. valid only when a start address is specified.")
    parser.add_argument("-b", "--nb-insns-before", type=AddressUtil.parse_address, default=0,
                        help="the number of previous instructions when printing syscall instruction.")
    parser.add_argument("-s", "--max-region-size", type=AddressUtil.parse_address, default=0x1000_0000,
                        help="maximum search region size. (default: %(default)#x; 0: infinity)")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} libc                   # search syscall from libc .text",
        "{0:s} binary                 # 'binary' means the area of the executable itself",
        "{0:s} 0x400000-0x404000      # search syscall from specific range",
        "{0:s} 0x400000 0x4000        # another valid format",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "x86 searches `int 0x80`, `syscall` and `sysenter`, ARM32 searches both ARM and Thumb `svc #0`,",
        "and SH4 searches `trapa #0x10`-`#0x1f`.",
    ])

    def print_section(self, section):
        if isinstance(section, Address):
            section = section.section
        if section is None:
            return
        title = "In "
        if section.path:
            title += "{} ".format(Color.blueify(repr(section.path)))
        title += "{:#x}-{:#x} [{}] ({:#x} bytes)".format(
            section.page_start, section.page_end,
            section.permission, section.page_end - section.page_start,
        )
        self.info_add_out(title)
        return

    def print_loc(self, loc):
        if not is_arm32():
            # a match that is not at an instruction boundary cannot be executed
            if runtime.current_arch.instruction_length:
                alignment = runtime.current_arch.instruction_length
            elif is_s390x() or is_riscv() or is_m68k() or is_csky() or is_cris():
                alignment = 2
            elif is_arc32() or is_arc64() or is_arm32_cortex_m():
                alignment = 2
            else:
                alignment = 1 # x86 and Xtensa
            if loc % alignment:
                return
            self.print_loc_by_mode(loc)
            return
        mode = self.syscall_mode
        if mode == "thumb":
            alignment = 2
        else:
            alignment = 4
        if loc % alignment:
            return
        with ContextManager.gdb_parameter("arm force-mode", mode):
            self.print_loc_by_mode(loc)
        return

    def print_loc_by_mode(self, loc):
        if is_x86():
            show_opcodes_size = Config.get("context_code.show_opcodes_size_x64_x86")
        else:
            show_opcodes_size = Config.get("context_code.show_opcodes_size")

        nb_lines = 1

        # fix loc and nb_lines
        if self.args.nb_insns_before > 0:
            kwargs = {}
            if is_arm32():
                if self.syscall_mode == "thumb":
                    kwargs["instruction_length"] = None
                else:
                    kwargs["instruction_length"] = 4
            a = Disasm.gdb_get_nth_previous_instruction_address(loc, self.args.nb_insns_before, **kwargs)
            # a fixed-length arch returns the address without reading it, so it may be unmapped
            if a is not None and read_memory(a, loc - a, safe=True) is not None:
                loc = a
                nb_lines += self.args.nb_insns_before

        # disasm
        res = Disasm.gdb_disassemble(loc, nb_lines)
        if res:
            for insn in res:
                self.out.append(insn.colored_text(show_opcodes_size))

        # add blank line
        if self.args.nb_insns_before > 0:
            self.out.append("")
        return

    def search_pattern_by_address(self, pattern, start_address, end_address):
        """Search for a pattern within a range defined by arguments."""
        step = 0x400 * get_pagesize()
        locations = []

        if is_sh4() and Endian.is_big_endian():
            # glibc uses `trapa #0x10`-`#0x16`, and the kernel accepts `trapa #0x10`-`#0x1f` as a syscall
            regex = b"\xc3[\x10-\x1f]"
        elif is_sh4():
            regex = b"[\x10-\x1f]\xc3"
        else:
            regex = re.escape(pattern)

        old_mem = b""
        skipped = False
        reader = functools.partial(read_memory, safe=True)
        chunks = GefUtil.iter_readable_chunks(start_address, end_address, step, reader, show_progress=True)
        for chunk_addr, mem in chunks:
            if mem is None:
                if not skipped:
                    self.err_add_out("skip unreadable memory at {:#x}".format(chunk_addr))
                old_mem = b""
                skipped = True
                continue
            skipped = False

            # cases where step boundaries are crossed
            if old_mem and mem:
                ofs = len(pattern) - 1
                # the previous chunk may be shorter than ofs (e.g., the first page of a range)
                tmp_base = chunk_addr - len(old_mem[-ofs:])
                tmp = old_mem[-ofs:] + mem[:ofs]
                for match in re.finditer(regex, tmp):
                    locations.append(tmp_base + match.start())

            # normal case
            for match in re.finditer(regex, mem):
                start = chunk_addr + match.start()
                locations.append(start)

            old_mem = mem
        return locations

    def process_by_address(self, pattern, title, start_address, end_address):
        self.info_add_out("Searching for {:s} in {:#x}-{:#x}".format(
            Color.yellowify(title), start_address, end_address,
        ))
        ret = self.search_pattern_by_address(pattern, start_address, end_address)
        for loc in ret:
            self.print_loc(loc)
        return

    def process_by_section(self, pattern, title, section_name=None):
        """Search for a pattern within selected (or whole) memory."""

        if section_name is None:
            self.info_add_out("Searching for {:s} in {:s}".format(Color.yellowify(title), "whole memory"))
        else:
            self.info_add_out("Searching for {:s} in {:s}".format(Color.yellowify(title), section_name))

        maps_generator = ProcessMap.get_process_maps_exclude_special_regions(allow_vdso=True)

        for section in maps_generator:
            # permission filter
            if not section.is_executable():
                continue

            # specific section name filter
            if not ProcessMap.is_target_region(section_name, section.path):
                continue

            # too big
            if self.args.max_region_size != 0:
                if section.size > self.args.max_region_size:
                    self.quiet_info_add_out(
                        "{:#x}-{:#x} is skipped due to size ({:#x}) > MAX_REGION_SIZE ({:#x})".format(
                            section.page_start, section.page_end,
                            section.size, self.args.max_region_size,
                        )
                    )
                    continue

            # search
            self.print_section(section)
            start = section.page_start
            end = section.page_end
            ret = self.search_pattern_by_address(pattern, start, end) # search
            for loc in ret:
                self.print_loc(loc)

            # check process is alive
            if not is_alive():
                self.err_add_out("The process is dead")
                break
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware"))
    @require_arch_set
    def do_invoke(self, args):
        if not runtime.current_arch.syscall_insn:
            err("Unsupported arch")
            return

        if args.max_region_size and args.max_region_size < 0x1000:
            err("Invalid max-region-size")
            return

        patterns = [(runtime.current_arch.syscall_insn, None)]
        if is_arm32():
            patterns = [
                (runtime.current_arch.get_mode_insn("syscall", False), "arm"),
                (runtime.current_arch.get_mode_insn("syscall", True), "thumb"),
            ]
        elif is_x86():
            insns = (runtime.current_arch.syscall_insn, b"\x0f\x05", b"\xcd\x80", b"\x0f\x34")
            patterns = [(pattern, None) for pattern in dict.fromkeys(insns)]
        self.out = []
        for pattern, mode in patterns:
            self.syscall_mode = mode
            if Endian.is_big_endian():
                pattern = pattern[::-1]
            # the bytes in memory order
            title = pattern.hex()
            if is_sh4():
                title = title.replace("1f", "[10-1f]") # trapa #0x10-#0x1f, see search_pattern_by_address
            if args.section and args.size:
                # the case `find-syscall 0x400000 0x4000`
                try:
                    start = AddressUtil.parse_address(args.section)
                    end = start + AddressUtil.parse_address(args.size)
                except (gdb.error, ValueError):
                    self.usage()
                    return
                if end < start:
                    err("Invalid range")
                    return
                self.process_by_address(pattern, title, start, end)

            elif args.section and re.match(r"(0x)?[0-9a-fA-F]+-(0x)?[0-9a-fA-F]+", args.section):
                # the case `find-syscall 0x400000-0x404000` etc.
                try:
                    start, end = AddressUtil.parse_string_range(args.section)
                except ValueError:
                    self.usage()
                    return
                if end < start:
                    err("Invalid range")
                    return
                self.process_by_address(pattern, title, start, end)

            elif args.section and args.section.lower().startswith(("0x", "$")):
                # the case `find-syscall 0x400000` lacks SIZE
                self.usage()
                return

            elif args.section:
                # search from specific section
                if args.section in ["binary", "bin"]:
                    section_name = Path.get_binary_map_path()
                    if section_name is None:
                        return
                else:
                    section_name = args.section
                self.process_by_section(pattern, title, section_name)

            else:
                # search whole memory
                self.process_by_section(pattern, title)

        self.print_output(check_terminal_size=True)
        return




@register_command
@register_command
class SearchPatternCommand(GenericCommand):
    """Search for a pattern in memory."""

    _cmdline_ = "search-pattern"
    _category_ = "03-a. Memory - Search"
    _aliases_ = ["xfind", "xf"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    group1 = parser.add_mutually_exclusive_group()
    group1.add_argument("--hex", action="store_true",
                       help="interpret PATTERN as hex. invalid characters are ignored.")
    group1.add_argument("--hex-regex", action="store_true",
                       help="interpret PATTERN as hex with REGEX-style. space is ignored.")
    parser.add_argument("-d", "--disable-utf16", action="store_true",
                        help="disable utf16 search if PATTERN is ascii string.")
    parser.add_argument("-b", "--big", action="store_true",
                        help="interpret PATTERN as big endian if PATTERN is 0xXXXXXXXX style.")
    parser.add_argument("-a", "--aligned", type=AddressUtil.parse_address, default=1,
                        help="alignment unit. (default: %(default)s)")
    parser.add_argument("-p", "--perm", default="r??",
                        help="the filter by permission. (default: %(default)s)")
    parser.add_argument("-i", "--interval", type=AddressUtil.parse_address,
                        help="the interval to skip searching from the last found position within the same section.")
    parser.add_argument("-l", "--limit", type=AddressUtil.parse_address,
                        help="the limit of the search result.")
    parser.add_argument("-s", "--max-region-size", type=AddressUtil.parse_address, default=0x1000_0000,
                        help="maximum search region size, also for --hex-regex ranges. (default: %(default)#x; 0: infinity)")
    parser.add_argument("--phys", action="store_true",
                        help="treat START_ADDR as a physical address (available in qemu-system, vmware and kgdb).")
    group2 = parser.add_mutually_exclusive_group()
    group2.add_argument("-k", "--kernel-only", action="store_true",
                        help="search from kernel area (available in qemu-system).")
    group2.add_argument("-u", "--user-only", action="store_true",
                        help="search from user area (available in qemu-system).")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="show the section currently being searched.")
    parser.add_argument("-q", "--quiet", action="store_true", help="suppress warnings.")
    parser.add_argument("-Q", "--quiet-region", action="store_true", help="suppress region information.")
    parser.add_argument("-S", "--quiet-symbol", action="store_true", help="do not show symbols even if they exist.")
    parser.add_argument("pattern", metavar="PATTERN",
                        help='search target value. "double-escaped string" or 0xXXXXXXXX style.')
    parser.add_argument("section", metavar="SECTION_OR_START_ADDR", nargs="?",
                        help="section name or starting address of search range.")
    parser.add_argument("size", metavar="SIZE", nargs="?",
                        help="search range size. valid only when a start address is specified.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} ABCD                        # search for 'ABCD' from whole memory",
        '{0:s} "\\\\x41\\\\x42\\\\x43\\\\x44"      # double-escaped string is also valid',
        '{0:s} --hex "41 42 43 44"         # another valid format',
        '{0:s} --hex-regex "4[0-9]424344"  # hex regex search',
        "{0:s} 0x44434241                  # search for 0x44434241 (='ABCD') from whole memory",
        "{0:s} 0x555555554000 stack        # search for 0x555555554000 (6byte) from stack",
        "{0:s} 0x0000555555554000 stack    # search for 0x0000555555554000 (8byte) from stack",
        "{0:s} AAAA binary                 # 'binary' means the area of the executable itself (usermode only)",
        "{0:s} AAAA 0x400000-0x404000      # search for 'AAAA' from specific range",
        "{0:s} AAAA 0x400000 0x4000        # another valid format",
        "{0:s} AAAA heap --aligned 16      # search for 'AAAA' with 16-byte alignment",
        "{0:s} AAAA -p r?-                 # search for 'AAAA' from r-- or rw-, but not from r-x or rwx",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "To efficiently search large memory regions, the search is usually performed internally by dividing",
        "the region into chunks. The chunk size is 0x10 pages for qemu-system, and 0x400 pages for others.",
        "",
        "However, when the --hex-regex option is enabled, this chunked search is disabled,",
        "because it is difficult to implement regular expression searches that span multiple chunks.",
    ])

    def get_acceptable_addr(self, start_addr, locations):
        """Return the lowest address from `start_addr` that a match can start at."""
        addr = start_addr

        # interval
        if self.args.interval and locations:
            addr = max(addr, locations[-1][0] + self.args.interval)

        # alignment
        return align(addr, self.args.aligned or 1)

    def check_limit(self):
        # a match over the limit is counted to tell that more matches exist, but it is not shown
        if self.args.limit is not None:
            if self.args.limit < self.found_count:
                return True
        return False

    def print_section(self, section):
        if self.args.quiet_region:
            return
        if isinstance(section, Address):
            section = section.section
        if section is None:
            return
        title = "In "
        if section.path:
            title += "{} ".format(Color.blueify(repr(section.path)))
        title += "{:#x}-{:#x} [{}] ({:#x} bytes)".format(
            section.page_start, section.page_end, section.permission,
            section.page_end - section.page_start,
        )
        ok(title)
        return

    def print_loc(self, loc):
        if self.args.aligned and loc[0] % self.args.aligned:
            return
        h = hexdump(loc[1], 0x10, base=loc[0], show_symbol=not self.args.quiet_symbol)
        gef_print("  {:s}".format(h))
        return

    def read_data(self, chunk_addr, size, end_address):
        read_size = min(size, end_address - chunk_addr)
        try:
            if self.args.phys:
                mem = read_physmem(chunk_addr, read_size)
            else:
                mem = read_memory(chunk_addr, read_size)
        except (gdb.MemoryError, MemoryError, ValueError, OverflowError):
            # MemoryError is raised by gdb when it fails to allocate the buffer for a huge range of --hex-regex
            return None
        return mem

    def find_matches(self, pattern, mem, pos, base, locations):
        # A rejected match must not consume the overlapping candidates, so the search restarts after it.
        # For hex regex, a match must start at an even position since 2 characters make a byte.
        if self.args.hex_regex:
            # lowering the pattern changes the meaning of \D, \W, \S and \B
            regex = re.compile(pattern, re.IGNORECASE)
            unit = 2
        else:
            regex = re.compile(pattern)
            unit = 1
        while pos <= len(mem):
            for match in regex.finditer(mem, pos):
                if match.start() % unit:
                    pos = match.start() + 1
                    break
                start_addr = base + match.start() // unit
                acceptable_addr = self.get_acceptable_addr(start_addr, locations)
                if start_addr < acceptable_addr:
                    pos = (acceptable_addr - base) * unit
                    break
                yield match
            else:
                break

    def search_pattern_by_address(self, pattern, start_address, end_address):
        """Search for a pattern within a range defined by arguments."""
        if start_address >= end_address:
            return []

        if isinstance(pattern, str):
            # create_patterns checks the pattern encoded as UTF-8, e.g., `café` is not Latin-1
            pattern = pattern.encode("utf-8")

        ofs = 0
        if not self.args.hex_regex:
            try:
                pattern = codecs.escape_decode(pattern)[0]
            except (ValueError, UnicodeDecodeError):
                err('Could not decode "\\xXX" encoded pattern')
                return []
            ofs = len(pattern) - 1
            pattern = re.escape(pattern)

        if self.args.hex_regex:
            step = end_address - start_address
        elif is_qemu_system():
            step = 0x10 * get_pagesize()
        else:
            step = 0x400 * get_pagesize()

        locations = []
        old_mem = b""
        last_end = start_address
        skipped = False
        reader = lambda addr, size: self.read_data(addr, size, end_address)
        chunks = GefUtil.iter_readable_chunks(
            start_address, end_address, step, reader,
            merge_adjacent=self.args.hex_regex, show_progress=self.args.verbose,
        )
        for chunk_addr, mem in chunks:
            if mem is None:
                if not skipped and not self.args.quiet:
                    warn("Skipped unreadable memory at {:#x}".format(chunk_addr))
                old_mem = b""
                skipped = True
                continue
            skipped = False

            # the converted mem of --hex-regex has 2 characters per byte
            chunk_end = chunk_addr + len(mem)

            # for regex
            if self.args.hex_regex:
                mem = mem.hex().encode()

            # cases where step boundaries are crossed
            # `ofs == 0` means the pattern matches only 1 byte, so it never crosses a boundary.
            # It must be skipped, otherwise `old_mem[-0:]` would rescan the whole previous chunk.
            if not self.args.hex_regex and old_mem and mem and ofs:
                # Considering cases where the step size boundary is crossed,
                # the check is performed within the range of -ofs to ofs size.
                """
                pattern "ABCD"
                ofs = len(pattern) - 1 = 3

                The scope of consideration is limited to this range.
                 <-- step --> <-- step -->
                | ...   xxxA | BCDxxx ... |
                | ...  xxxAB | CDxxx  ... |
                | ... xxxABC | Dxxx   ... |
                         <------->
                       -ofs     ofs
                """
                tmp_mem = old_mem[-ofs:] + mem[:ofs]
                # the previous chunk may be shorter than ofs (e.g., the first page of a range)
                tmp_base = chunk_addr - len(old_mem[-ofs:])
                pos = max(last_end - tmp_base, 0)
                m = next(self.find_matches(pattern, tmp_mem, pos, tmp_base, locations), None)
                if m:
                    r = m.start()
                    last_end = tmp_base + m.end()
                else:
                    r = -1
                if r >= 0:
                    # read dump data
                    data = (old_mem[-ofs:] + mem[:ofs + 0x10])[r:][:0x10]

                    # add
                    locations.append((tmp_base + r, data))
                    self.found_count += 1

                    # loop check
                    if self.check_limit():
                        locations.pop()
                        return locations
                # fall through

            # normal case
            if self.args.hex_regex:
                pos = 0
            else:
                pos = max(last_end - chunk_addr, 0)
            for match in self.find_matches(pattern, mem, pos, chunk_addr, locations):
                if self.args.hex_regex:
                    start_pos = match.start() // 2
                else:
                    start_pos = match.start()
                    last_end = chunk_addr + match.end()
                start = chunk_addr + start_pos

                # read dump data
                if self.args.hex_regex:
                    data = bytes.fromhex(mem[match.start():match.start() + 0x20].decode())
                else:
                    data = mem[start_pos:start_pos + 0x10]
                if len(data) < 0x10:
                    lack = self.read_data(chunk_end, 0x10 - len(data), end_address)
                    if lack:
                        data += lack

                # add
                locations.append((start, data))
                self.found_count += 1

                # loop check
                if self.check_limit():
                    locations.pop()
                    return locations

            old_mem = mem

        return locations

    def process_by_address(self, patterns, start, end):
        if self.args.phys:
            extra = " (phys)"
        else:
            extra = ""

        # --hex-regex reads the whole range at once
        if self.args.hex_regex and self.args.max_region_size != 0:
            if end - start > self.args.max_region_size:
                err("{:#x}-{:#x} is skipped due to size ({:#x}) > MAX_REGION_SIZE ({:#x})".format(
                    start, end, end - start, self.args.max_region_size,
                ))
                return

        self.found_count = 0
        for pattern in patterns:
            if not pattern:
                continue
            if self.check_limit():
                break

            info("Searching for '{:s}' in {:#x}-{:#x}{:s}".format(
                Color.yellowify(pattern), start, end, extra,
            ))

            ret = self.search_pattern_by_address(pattern, start, end)
            for found_loc in ret:
                self.print_loc(found_loc)

        if self.check_limit():
            info("Limit reached, no more matches shown")
        return

    def search_pattern_by_section(self, pattern, section_name=None):
        """Search for a pattern within selected (or whole) memory."""
        if is_qemu_system():
            maps_generator = []
            for entry in AddrMap.get_maps():
                # reading MMIO has side effects, and qemu-system-ppc64 (pseries) crashes on some of them
                if "NON-IDEMPOTENT" in entry.flags:
                    continue
                if not is_valid_addr(entry.vstart):
                    continue
                if is_x86() and not entry.accessed:
                    continue
                # user or kernel memory filter
                # use the page table flags since the address cannot tell it (e.g., s390x and 32-bit VMSPLIT_3G)
                if self.args.user_only and not entry.is_userland():
                    continue
                if self.args.kernel_only and not entry.is_kernel():
                    continue
                section = entry.to_section()
                # AddrMap.Entry.permission is the last one, which is `KERN/---` of a user page (e.g., PPC64 and s390x)
                user_perms = re.findall(r"USER/([R-][W-][X-])", entry.flags)
                if entry.is_userland() and user_perms:
                    section.permission = Permission.from_process_maps(user_perms[0].lower())
                # merge the virtually consecutive pages, otherwise a match across the pages is not found
                if maps_generator:
                    last = maps_generator[-1]
                    if last.page_end == section.page_start and last.permission == section.permission:
                        last.page_end = section.page_end
                        continue
                maps_generator.append(section)
        else:
            maps_generator = ProcessMap.get_process_maps_exclude_special_regions(allow_vdso=True)

        for section in maps_generator:
            # permission filter
            if not section.is_readable():
                continue
            if self.args.perm[1] in "wW" and not section.is_writable():
                continue
            if self.args.perm[1] in "-_" and section.is_writable():
                continue
            if self.args.perm[2] in "xX" and not section.is_executable():
                continue
            if self.args.perm[2] in "-_" and section.is_executable():
                continue

            # specific section name filter
            if not ProcessMap.is_target_region(section_name, section.path):
                continue

            # too big
            if self.args.max_region_size != 0:
                if section.size > self.args.max_region_size:
                    self.quiet_info(
                        "{:#x}-{:#x} is skipped due to size ({:#x}) > MAX_REGION_SIZE ({:#x})".format(
                            section.page_start, section.page_end,
                            section.size, self.args.max_region_size,
                        )
                    )
                    continue

            # verbose: always print section before search
            if self.args.verbose:
                self.print_section(section)
            # search
            ret = self.search_pattern_by_address(pattern, section.page_start, section.page_end)
            # default: print section if only found
            if not self.args.verbose:
                if ret:
                    self.print_section(section)

            # print
            for loc in ret:
                self.print_loc(loc)

            # loop check
            if not is_alive():
                err("The process is dead")
                break
            if self.check_limit():
                break
        return

    def process_by_section(self, patterns, section_name=None):
        if self.args.phys:
            extra = " (phys)"
        else:
            extra = ""
        self.found_count = 0
        for pattern in patterns:
            if not pattern:
                continue
            if self.check_limit():
                break

            if section_name is None:
                area = "whole memory"
            else:
                area = section_name

            gef_print(titlify(""))
            info("Searching for '{:s}' in {:s}{:s}".format(
                Color.yellowify(pattern), area, extra,
            ))
            self.search_pattern_by_section(pattern, section_name)

        if self.check_limit():
            info("Limit reached, no more matches shown")
        return

    def create_patterns(self):
        if not self.args.pattern or self.args.pattern.lower() == "0x":
            err("Search pattern must not be empty")
            return None

        if self.args.hex_regex:
            pattern = self.args.pattern.replace(" ", "")
            if not pattern:
                err("Search pattern must not be empty")
                return None
            try:
                re.compile(String.str2bytes(pattern))
            except re.error as e:
                err("Invalid pattern: {!s}".format(e))
                return None
            return (pattern,)

        # an odd number of digits is padded, e.g., 0x123 is 0x0123
        value = self.args.pattern
        if String.is_hex(value + "0"):
            value = "0x0" + value[2:]

        # create normal pattern
        if self.args.hex: # "41414141" -> "\x41\x41\x41\x41"
            pattern = re.sub(r"[^0-9a-fA-F]", "", self.args.pattern)
            if len(pattern) % 2 != 0:
                err("Hex pattern length is odd")
                return None
            pattern = "".join(["\\x" + x for x in slicer(pattern, 2)])
        elif String.is_hex(value): # "0x41414141" -> "\x41\x41\x41\x41"
            if self.args.big or Endian.is_big_endian():
                pattern = "".join(["\\x" + x for x in slicer(value[2:], 2)])
            else:
                pattern = "".join(["\\x" + x for x in slicer(value[2:], 2)[::-1]])
        else:
            pattern = self.args.pattern

        try:
            val = codecs.escape_decode(pattern)[0]
        except (ValueError, UnicodeDecodeError):
            err('Could not decode "\\xXX" encoded pattern')
            return None

        if not val:
            err("Search pattern must not be empty")
            return None

        # create utf16 pattern
        pattern_utf16 = None
        if not self.args.disable_utf16:
            if all(0x20 <= c < 0x7f for c in val) and "\\" not in pattern:
                pattern_utf16 = "".join([x + "\\x00" for x in pattern])
        return (pattern, pattern_utf16)

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        if args.kernel_only or args.user_only:
            if not is_qemu_system():
                err("Unsupported in this gdb mode (qemu-system only)")
                return
        if args.phys:
            if not is_qemu_system() and not is_vmware() and not is_kgdb():
                err("Unsupported in this gdb mode (qemu-system, vmware and kgdb only)")
                return

        # check permission
        if args.phys:
            info("Permission is ignored")
        else:
            if len(args.perm) != 3:
                err("Invalid permission length")
                return
            if args.perm[0] not in "rR":
                err("Permission needs to start with `r`")
                return
            if args.perm[1] not in "wW-_?" or args.perm[2] not in "xX-_?":
                err("Invalid permission")
                return

        # check parameters
        if args.aligned <= 0:
            err("Invalid alignment")
            return
        if args.interval and args.interval <= 0:
            err("Invalid interval value")
            return
        if args.limit is not None and args.limit <= 0:
            err("Invalid limit value")
            return
        if args.max_region_size and args.max_region_size < 0x1000:
            err("Invalid max-region-size")
            return

        # prepare pattern
        patterns = self.create_patterns()
        if patterns is None:
            return

        if args.section and args.size:
            # the case `find AAAA 0x400000 0x4000`
            try:
                start = AddressUtil.parse_address(args.section)
                end = start + AddressUtil.parse_address(args.size)
            except (gdb.error, ValueError):
                self.usage()
                return
            if end < start:
                err("Invalid range")
                return
            self.process_by_address(patterns, start, end)

        elif args.section and re.match(r"(0x)?[0-9a-fA-F]+-(0x)?[0-9a-fA-F]+", args.section):
            # the case `find AAAA 0x400000-0x404000`
            try:
                start, end = AddressUtil.parse_string_range(args.section)
            except ValueError:
                self.usage()
                return
            if end < start:
                err("Invalid range")
                return
            self.process_by_address(patterns, start, end)

        elif args.section and args.section.lower().startswith(("0x", "$")):
            # the case `find AAAA 0x400000` lacks SIZE
            self.usage()
            return

        else:
            if args.phys:
                err("--phys mode needs address information")
                return

            if args.section:
                # search from specific section
                if is_qemu_system() or is_kgdb() or is_vmware():
                    err("Unsupported")
                    return
                if args.section in ["binary", "bin"]:
                    section_name = Path.get_binary_map_path()
                    if section_name is None:
                        return
                else:
                    section_name = args.section
                self.process_by_section(patterns, section_name)

            else:
                # search whole memory
                self.process_by_section(patterns)
        return
@register_command
class ValueScanCommand(GenericCommand):
    """The base command to narrow down the addresses by the value."""

    _cmdline_ = "value-scan"
    _category_ = "03-a. Memory - Search"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    if (sys.version_info.major, sys.version_info.minor) >= (3, 7):
        subparsers = parser.add_subparsers(title="command", dest="command", required=True)
    else:
        subparsers = parser.add_subparsers(title="command")
    subparsers.add_parser("new")
    subparsers.add_parser("next")
    subparsers.add_parser("undo")
    subparsers.add_parser("list")
    subparsers.add_parser("reset")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} new 100          # search writable memory for the dword value 100",
        "{0:s} next 99          # keep only the candidates that became 99",
        "{0:s} next changed     # keep only the candidates changed since the last scan",
        "{0:s} next increased   # keep only the candidates that increased since the last scan",
        "{0:s} undo             # cancel the last `next`",
        "{0:s} list             # show the remaining candidates",
        "{0:s} reset            # discard the candidates",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "The candidates are discarded when the process exits or is restarted.",
    ])

    scan_context = None
    scan_format = None
    scan_history = [] # [(addrs, values) of `new`, (addrs, values) of the 1st `next`, ...]

    def __init__(self, *args, **kwargs):
        prefix = kwargs.get("prefix", True)
        super().__init__(prefix=prefix)
        return

    @staticmethod
    def history_context():
        from gef.commands.memory.patch import PatchCommand
        return PatchCommand.history_context()

    @staticmethod
    def get_history():
        # do not use the candidates of another process, but keep them for another inferior
        if ValueScanCommand.scan_context != ValueScanCommand.history_context():
            return []
        return ValueScanCommand.scan_history

    @staticmethod
    def pack_value(fmt, value):
        try:
            if fmt[1] in "fd":
                try:
                    value = float(value)
                except ValueError:
                    value = float(gdb.parse_and_eval(value)) # e.g., a variable
                return struct.pack(fmt, value)
            try:
                value = int(value, 0)
            except ValueError:
                # AddressUtil.parse_address truncates the value to an unsigned pointer
                value = gdb.parse_and_eval(value)
                if value.type.strip_typedefs().code == gdb.TYPE_CODE_FLT:
                    # do not truncate 100.7 to 100
                    err("Invalid value")
                    return None
                value = int(value)
            bits = struct.calcsize(fmt) * 8
            if not (-(1 << (bits - 1)) <= value < (1 << bits)):
                raise ValueError
            return struct.pack(fmt.upper(), value & ((1 << bits) - 1))
        except (gdb.error, ValueError, OverflowError):
            err("Invalid value")
            return None

    @staticmethod
    def iter_values(addrs, size):
        """Yield the index and the current value of each readable address. `addrs` must be sorted."""
        step = 0x400 * get_pagesize()
        for section in ProcessMap.get_process_maps():
            if not section.is_readable():
                continue
            i = bisect.bisect_left(addrs, section.page_start)
            end = bisect.bisect_left(addrs, section.page_end - size + 1)
            # read the values within a step at once
            while i < end:
                start = addrs[i]
                j = bisect.bisect_left(addrs, start + step, i, end)
                mem = read_memory(start, addrs[j - 1] + size - start, safe=True)
                for k in range(i, j):
                    if mem is None:
                        data = read_memory(addrs[k], size, safe=True)
                        if data is None:
                            continue
                    else:
                        data = mem[addrs[k] - start:addrs[k] - start + size]
                    yield k, data
                i = j
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        self.usage()
        return

@register_command
class ValueScanNewCommand(ValueScanCommand):
    """Search writable memory for the value to start a new scan."""

    _cmdline_ = "value-scan new"
    _category_ = "03-a. Memory - Search"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-t", "--type", choices=["byte", "word", "dword", "qword", "float", "double"], default="dword",
                        help="the type of the value. (default: %(default)s)")
    parser.add_argument("--signed", action="store_true",
                        help="treat the integer as signed for increased, decreased and display.")
    parser.add_argument("-a", "--aligned", type=AddressUtil.parse_address,
                        help="alignment unit. (default: the ABI alignment of the type)")
    parser.add_argument("-s", "--max-region-size", type=AddressUtil.parse_address, default=0x1000_0000,
                        help="maximum search region size. (default: %(default)#x; 0: infinity)")
    parser.add_argument("value", metavar="VALUE", help="the value to search for.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 100              # search for the dword value 100",
        "{0:s} -t byte -1       # search for the byte value 0xff",
        "{0:s} -t float 1.5     # search for the float value 1.5",
        "{0:s} -a 1 0x1234      # search for the dword value 0x1234 at any alignment",
        "{0:s} -t word -- -0x10 # `--` is needed for a negative value other than decimal",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "core"))
    @require_arch_set
    def do_invoke(self, args):
        codes = {"byte": "B", "word": "H", "dword": "I", "qword": "Q", "float": "f", "double": "d"}
        code = codes[args.type]
        if args.signed:
            if args.type in ("float", "double"):
                err("--signed is only valid for integer types")
                return
            code = code.lower()
        fmt = Endian.arrow_str() + code
        size = struct.calcsize(fmt)

        # the ABI may align a type to less than its size (offsetof in a struct by each cross compiler)
        if args.aligned is not None:
            aligned = args.aligned
        elif is_cris():
            aligned = 1 # all types
        elif is_m68k():
            aligned = min(size, 2) # int, long long, float and double
        elif is_x86_32() or is_arc32() or is_sh4() or is_or1k() or is_nios2() or is_microblaze() or is_csky():
            aligned = min(size, 4) # long long and double
        else:
            aligned = size
        if aligned <= 0:
            err("Invalid alignment")
            return
        if args.max_region_size and args.max_region_size < 0x1000:
            err("Invalid max-region-size")
            return

        target = ValueScanCommand.pack_value(fmt, args.value)
        if target is None:
            return

        import array

        addrs = array.array("Q")
        step = 0x400 * get_pagesize()
        reader = functools.partial(read_memory, safe=True)
        found_writable = False
        for section in ProcessMap.get_process_maps_exclude_special_regions():
            if not section.is_readable():
                continue
            if not section.is_writable():
                continue
            found_writable = True

            # too big
            if args.max_region_size != 0:
                if section.size > args.max_region_size:
                    info("{:#x}-{:#x} is skipped due to size ({:#x}) > MAX_REGION_SIZE ({:#x})".format(
                        section.page_start, section.page_end,
                        section.size, args.max_region_size,
                    ))
                    continue

            tail = b""
            for chunk_addr, mem in GefUtil.iter_readable_chunks(section.page_start, section.page_end, step, reader):
                if mem is None:
                    tail = b""
                    continue
                # a value not aligned to its size can cross the chunk boundary
                mem = tail + mem
                base = chunk_addr - len(tail)
                pos = mem.find(target)
                while pos >= 0:
                    misaligned = (base + pos) % aligned
                    if misaligned:
                        pos = mem.find(target, pos + aligned - misaligned)
                        continue
                    addrs.append(base + pos)
                    pos = mem.find(target, pos + aligned)
                tail = mem[len(mem) - size + 1:]

        # e.g., `info proc mappings` of rr on GDB 11 and earlier has no permissions
        if not found_writable:
            warn("Could not find a writable region")

        ValueScanCommand.scan_context = ValueScanCommand.history_context()
        ValueScanCommand.scan_format = fmt
        ValueScanCommand.scan_history = [(addrs, target * len(addrs))]
        info("Found {:d} candidate(s)".format(len(addrs)))
        return

@register_command
class ValueScanNextCommand(ValueScanCommand):
    """Narrow down the candidates by the current value."""

    _cmdline_ = "value-scan next"
    _category_ = "03-a. Memory - Search"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("condition", metavar="CONDITION",
                        help='the value to keep, or "changed", "unchanged", "increased" or "decreased".')
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 99           # keep only the candidates that became 99",
        "{0:s} changed      # keep only the candidates changed since the last scan",
        "{0:s} unchanged    # keep only the candidates not changed since the last scan",
        "{0:s} increased    # keep only the candidates that increased since the last scan",
        "{0:s} decreased    # keep only the candidates that decreased since the last scan",
        "{0:s} -- -0x10     # `--` is needed for a negative value other than decimal",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "core"))
    @require_arch_set
    def do_invoke(self, args):
        history = ValueScanCommand.get_history()
        if not history:
            err("No candidates; run `value-scan new` first")
            return
        old_addrs, old_values = history[-1]
        if not old_addrs:
            err("No candidates remain")
            return

        fmt = ValueScanCommand.scan_format
        target = None
        if args.condition not in ("changed", "unchanged", "increased", "decreased"):
            target = ValueScanCommand.pack_value(fmt, args.condition)
            if target is None:
                return

        import array

        size = struct.calcsize(fmt)
        addrs = array.array("Q")
        values = bytearray()
        for i, cur in ValueScanCommand.iter_values(old_addrs, size):
            old = old_values[i * size:(i + 1) * size]
            if target is not None:
                matched = cur == target
            elif args.condition == "changed":
                matched = cur != old
            elif args.condition == "unchanged":
                matched = cur == old
            elif args.condition == "increased":
                matched = struct.unpack(fmt, cur)[0] > struct.unpack(fmt, old)[0]
            else:
                matched = struct.unpack(fmt, cur)[0] < struct.unpack(fmt, old)[0]
            if matched:
                addrs.append(old_addrs[i])
                values += cur

        history.append((addrs, values))
        info("{:d} candidate(s) remain".format(len(addrs)))
        return

@register_command
class ValueScanUndoCommand(ValueScanCommand):
    """Undo the last `value-scan next`."""

    _cmdline_ = "value-scan undo"
    _category_ = "03-a. Memory - Search"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    def do_invoke(self, args):
        history = ValueScanCommand.get_history()
        if not history:
            err("No candidates; run `value-scan new` first")
            return
        if len(history) == 1:
            err("Nothing to undo")
            return
        history.pop()
        addrs, _ = history[-1]
        info("Restored {:d} candidate(s)".format(len(addrs)))
        return

@register_command
class ValueScanListCommand(ValueScanCommand, BufferingOutput):
    """Display the remaining candidates."""

    _cmdline_ = "value-scan list"
    _category_ = "03-a. Memory - Search"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-l", "--limit", type=AddressUtil.parse_address, default=0x40,
                        help="the limit of the displayed candidates. (default: %(default)#x; 0: infinity)")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}         # show the first 0x40 candidates",
        "{0:s} -l 0    # show all candidates",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware"))
    @require_arch_set
    def do_invoke(self, args):
        if args.limit < 0:
            err("Invalid limit value")
            return

        history = ValueScanCommand.get_history()
        if not history:
            err("No candidates; run `value-scan new` first")
            return
        addrs, _ = history[-1]
        if args.limit == 0:
            shown = addrs
        else:
            shown = addrs[:args.limit]

        fmt = ValueScanCommand.scan_format
        size = struct.calcsize(fmt)
        current = dict(ValueScanCommand.iter_values(shown, size))
        if fmt[1] in "fd":
            spec = "{!s}"
        else:
            spec = "{:#x}"

        self.out = []
        self.info_add_out("{:d} candidate(s)".format(len(addrs)))
        for i, addr in enumerate(shown):
            if i in current:
                cur = spec.format(struct.unpack(fmt, current[i])[0])
            else:
                cur = "unreadable"
            # the values recorded by `new` and each `next`
            records = []
            for level_addrs, level_values in history:
                j = bisect.bisect_left(level_addrs, addr)
                records.append(spec.format(struct.unpack(fmt, level_values[j * size:(j + 1) * size])[0]))
            line = "{:s}: {:s} (history: {:s})".format(Symbol.format(addr, show_address=True), cur, " -> ".join(records))
            self.out.append(line)
        if len(shown) < len(addrs):
            self.out.append("...")
        self.print_output(check_terminal_size=True)
        return

@register_command
class ValueScanResetCommand(ValueScanCommand):
    """Discard the candidates."""

    _cmdline_ = "value-scan reset"
    _category_ = "03-a. Memory - Search"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    def do_invoke(self, args):
        ValueScanCommand.scan_history = []
        ok("Value scan candidates cleared")
        return






@register_command
@register_command
class SearchCfiGadgetsCommand(GenericCommand, BufferingOutput):
    """Search for CFI-valid, controllable gadgets in the executable area."""

    _cmdline_ = "search-cfi-gadgets"
    _category_ = "03-a. Memory - Search"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cache.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-s", "--start", type=AddressUtil.parse_address, help="start address of the search.")
    parser.add_argument("-l", "--length", type=AddressUtil.parse_address, help="length of the search.")
    parser.add_argument("-m", "--max-scan-size", type=AddressUtil.parse_address, default=0,
                        help="maximum number of bytes to scan (0: unlimited).")
    _syntax_ = parser.format_help()

    def find_endbr(self, start, end):
        if is_x86_32():
            endbr = b"\xf3\x0f\x1e\xfb" # endbr32
        else:
            endbr = b"\xf3\x0f\x1e\xfa" # endbr64

        data = read_memory(start, end - start)

        pos = -1
        addrs = []
        while True:
            pos = data.find(endbr, pos + 1)
            if pos == -1:
                break
            addrs.append(start + pos)
        return addrs

    def filter_gadgets(self, endbr_addrs, end):
        filtered_gadgets = []

        for addr in endbr_addrs:
            insns = []
            valid = True

            while addr < end:
                try:
                    # the checks below expect the gdb syntax, so do not follow context_code.use_capstone
                    insn = next(Disasm.gdb_disassemble(addr, nb_insn=1), None)
                except (gdb.MemoryError, gdb.error, MemoryError):
                    valid = False
                    break
                if insn is None:
                    valid = False
                    break
                insns.append(insn)
                length = len(insn.opcodes)
                if not length or addr + length > end:
                    valid = False
                    break
                addr += length

                # skip prefixes such as bnd and notrack
                mnemo, operands = X86.get_mnemonic_operands(insn)

                # these always raise an exception in user space
                if not insn.is_valid() or mnemo in ("ud0", "ud1", "ud2", "hlt", "int1", "int3"):
                    valid = False
                    break

                if runtime.current_arch.is_ret(insn):
                    break

                if runtime.current_arch.is_call(insn) or runtime.current_arch.is_jump(insn):
                    if not operands or operands.startswith("0x"):
                        valid = False
                    else:
                        # A fixed pointer in read-only memory cannot redirect an indirect branch.
                        pointer = re.search(r"(?:#\s*|\bds:)(0x[0-9a-fA-F]+)", operands)
                        if pointer:
                            section = ProcessMap.lookup(int(pointer.group(1), 16)).section
                            if section is None or not section.is_writable():
                                valid = False
                    break

                if "XMMWORD" in operands:
                    valid = False
                    break

            else:
                valid = False

            if valid:
                filtered_gadgets.append(insns)
        return filtered_gadgets

    def disasm_addrs(self, gadgets):
        # print the instructions used for the checks, since another disassembler may decode them differently
        for insns in gadgets:
            for insn in insns:
                self.out.append("    {:s}".format(insn.colored_text(10, use_regs=False)))
            self.out.append("")
        return

    def exec_search(self, maps):
        for entry, start, end in maps:
            info("Search from {!r}".format(entry.path))
            self.out.append(titlify(repr(entry.path)))
            addrs = self.find_endbr(start, end)
            # a gadget starting in the range may end beyond it
            filtered_gadgets = self.filter_gadgets(addrs, entry.page_end)
            self.disasm_addrs(filtered_gadgets)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @only_if_specific_arch(arch=("x86_32", "x86_64"))
    def do_invoke(self, args):
        if args.length is not None and (args.start is None or args.length <= 0):
            err("A positive length requires a start address")
            return
        if args.max_scan_size < 0:
            err("Maximum scan size must not be negative")
            return

        # get map entry
        all_maps = ProcessMap.get_process_maps()
        if all_maps is None:
            err("Failed to get maps")
            return
        maps = []
        scanned = 0
        for entry in all_maps:
            if not entry.is_executable() or entry.path == "[vsyscall]":
                continue
            start = entry.page_start
            if args.start is not None:
                start = max(start, args.start)
            end = entry.page_end
            if args.length is not None:
                end = min(end, args.start + args.length)
            if start >= end:
                continue
            if args.max_scan_size:
                end = min(end, start + args.max_scan_size - scanned)
            if start < end:
                maps.append((entry, start, end))
                scanned += end - start
            if args.max_scan_size and scanned >= args.max_scan_size:
                break

        # get saved filename (for caching)
        filepath = Path.get_filepath()
        if filepath is None:
            output_path = ""
        else:
            # the output holds runtime addresses of all searched maps, so key the cache by their layout and contents
            h = hashlib.sha256()
            for entry in all_maps:
                h.update(String.str2bytes("{:#x}-{:#x} {:d}\n".format(
                    entry.page_start, entry.page_end, entry.permission.value,
                )))
            for entry, start, end in maps:
                h.update(String.str2bytes("{:#x}-{:#x} {:s}\n".format(start, end, entry.path)))
                data = read_memory(start, end - start, safe=True)
                if data is not None:
                    h.update(data)
            output_file = "cfi_{:s}-{:s}.txt".format(os.path.basename(filepath), h.hexdigest()[-16:])
            output_path = os.path.join(GEF_TEMP_DIR, output_file)

        if os.path.exists(output_path) and not args.rescan:
            # read previous output
            info("A previously used file found, will be reused")
            with open(output_path) as fdw:
                self.out = fdw.read().splitlines()
        else:
            # doit
            self.out = []
            self.exec_search(maps)
            # save
            if output_path:
                with open(output_path, "w") as fdw:
                    fdw.write("\n".join(self.out).rstrip())

        # output
        self.print_output()
        return



@register_command
@register_command
class StringsCommand(GenericCommand, BufferingOutput):
    """Search ASCII strings recursively from a location or all userland regions."""

    _cmdline_ = "strings"
    _category_ = "03-a. Memory - Search"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address, nargs="?",
                        help="the start location to search for. (default: all userland regions)")
    parser.add_argument("end_location", metavar="END_LOCATION", type=AddressUtil.parse_address, nargs="?",
                        help="the end location to search for. (default: end of region or LOCATION+pagesize)")
    parser.add_argument("-f", "--filter", action="append", type=re.compile, default=[], help="REGEXP include filter.")
    parser.add_argument("-e", "--exclude", action="append", type=re.compile, default=[], help="REGEXP exclude filter.")
    parser.add_argument("-d", "--depth", type=int, default=0, help="recursive depth. (default: %(default)s)")
    parser.add_argument("-r", "--range", type=AddressUtil.parse_address, default=0x40,
                        help="search range for the recursive search. (default: %(default)s)")
    parser.add_argument("-s", "--skip-save", action="store_true", help="do not save the output.")
    parser.add_argument("-m", "--minlen", type=int, default=7, help="minimum string length. (default: %(default)s)")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="disable the progress bar.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}                                                   # search all userland regions",
        "{0:s} 0x00007ffffffde000 0x00007ffffffff000             # exact specification",
        "{0:s} 0x00007ffffffde000                                # guess the search end location",
        "{0:s} -m 10 0x00007ffffffde000 0x00007ffffffff000       # filter by length",
        "{0:s} -d 1 0x00007ffffffde000 0x00007ffffffff000        # if an address is found, it will be followed up",
        '{0:s} -f "GLIBC" 0x00007ffffffde000 0x00007ffffffff000  # filter by keywords (-f, -e). need double-escape',
    ]).format(_cmdline_)

    def strings(self, data, len_threshold):
        strings_result = []
        for m in re.finditer(b"[\x20-\x7E]+\x00", data):
            s = m.group(0).rstrip(b"\0")
            if len(s) >= len_threshold:
                strings_result.append((m.span(0)[0], String.bytes2str(s)))
        return strings_result

    def search_ascii(self, queue):
        seen_addr = set()
        seen_cstr = []

        show_progress = len(queue) > 1
        if show_progress:
            queue_iter = ProgressBar(queue, total=len(queue), disable=self.args.quiet)
        else:
            queue_iter = queue

        for location, search_range, depth in queue_iter:
            # get data
            data = bytearray()
            try:
                # read range
                data += read_memory(location, search_range)
                # read extra
                while data and data[-1] in range(0x20, 0x7f):
                    data += read_memory(location + len(data), 1)
            except gdb.MemoryError:
                pass

            # search for string
            for offset, cstr in self.strings(data, self.args.minlen):
                address = location + offset

                seen = False
                for seen_addr_start, seen_addr_end in seen_cstr:
                    if seen_addr_start <= address < seen_addr_end:
                        seen = True
                        break
                if seen:
                    continue

                if GefUtil.matches_regex(cstr, self.args.filter, self.args.exclude):
                    self.out.append("{!s}: {:s}".format(ProcessMap.lookup(address), cstr))
                seen_cstr.append((address, address + len(cstr) + 1))

            if depth == 0:
                continue

            # search for the pointer for recursive
            aligned_data = data[(-location) % runtime.current_arch.ptrsize:]
            if len(aligned_data) % runtime.current_arch.ptrsize:
                aligned_data = aligned_data[:-(len(aligned_data) % runtime.current_arch.ptrsize)]
            for addr in slice_unpack(aligned_data, runtime.current_arch.ptrsize):
                if addr in seen_addr:
                    continue
                if is_valid_addr(addr):
                    queue.append((addr, self.args.range, depth - 1))
                    seen_addr.add(addr)
                    if show_progress:
                        queue_iter.total = len(queue)
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        if args.depth < 0:
            err("Invalid depth")
            return
        if args.location is None:
            if is_qemu_system() or is_kgdb() or is_in_kernel():
                err("Searching all regions is only supported in userland")
                return
            maps = ProcessMap.get_process_maps_exclude_special_regions()
            queue = [(m.page_start, m.size, args.depth) for m in maps]
        else:
            if args.end_location is not None:
                if args.end_location < args.location:
                    err("Invalid END_LOCATION")
                    return
                first_range = args.end_location - args.location
            else:
                loc = ProcessMap.lookup(args.location)
                # the section is None without vmmap (e.g., qemu-system, KGDB and a core file without mappings)
                if loc.valid and loc.section:
                    first_range = loc.section.page_end - args.location
                else:
                    first_range = get_pagesize()
            queue = [(args.location, first_range, args.depth)]

        self.out = []
        self.search_ascii(queue)

        if not args.skip_save and self.out:
            tmp_fd, tmp_path = GefUtil.mkstemp(prefix="strings", suffix=".txt")
            os.fdopen(tmp_fd, "w").write(Color.remove_color("\n".join(self.out)))
            info("The output is saved to {:s}".format(tmp_path))

        self.print_output()
        return



@register_command
@register_command
class XRefTelescopeCommand(SearchPatternCommand, BufferingOutput):
    """Recursively search for cross-references to a pattern in memory."""

    _cmdline_ = "xref-telescope"
    _category_ = "03-a. Memory - Search"
    _repeat_ = False # re-overwrite
    _aliases_ = [] # re-overwrite

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("pattern", metavar="PATTERN", help="search pattern.")
    parser.add_argument("depth", metavar="DEPTH", nargs="?", type=int, default=1,
                        help="max recursive depth. (default: %(default)s)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="shows the section currently being searched.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} AAAA 2                    # search string with depth level 2",
        '{0:s} "\\\\x41\\\\x41\\\\x41\\\\x41" 2  # use double-escape string',
        "{0:s} 0x555555554000 2          # search value",
    ]).format(_cmdline_)

    def xref_telescope(self, pattern, depth, history):
        """Recursively search for a pattern within the whole userland memory."""
        if depth <= 0:
            # print history
            for i, h in enumerate(history):
                if i == 0:
                    prefix = ""
                else:
                    prefix = "  " * i + " -> "
                if isinstance(h, int):
                    addr = ProcessMap.lookup(h)
                    path = addr.section.path
                    perm = addr.section.permission
                    self.out.append("{:s}{!s} {:s} [{!s}]".format(prefix, addr, path, perm))
                else:
                    self.out.append("{:s}{:s}".format(prefix, h))
            return

        if String.is_hex(pattern):
            if Endian.get_endian() == Elf.BIG_ENDIAN:
                pattern = "".join(["\\x" + pattern[i:i + 2] for i in range(2, len(pattern), 2)])
            else:
                pattern = "".join(["\\x" + pattern[i:i + 2] for i in range(len(pattern) - 2, 0, -2)])

        locs = []
        for section in ProcessMap.get_process_maps_exclude_special_regions(allow_vdso=True):
            if not section.permission & Permission.READ:
                continue
            locs += self.search_pattern_by_address(pattern, section.page_start, section.page_end)

        for loc, _ustr in locs:
            self.xref_telescope(AddressUtil.format_address(loc), depth - 1, [loc] + history)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware"))
    def do_invoke(self, args):
        if not args.pattern or args.pattern.lower() == "0x":
            err("Search pattern must not be empty")
            return

        self.found_count = 0

        # Since it inherits SearchPatternCommand, set the values to be used there.
        args.aligned = False
        args.interval = False
        args.limit = None
        args.phys = False
        args.hex_regex = False

        self.out = []
        self.out.append("Recursively searching for '{:s}' in memory (depth: {:d})".format(
            Color.yellowify(args.pattern), args.depth,
        ))
        self.xref_telescope(args.pattern, args.depth, [args.pattern])

        self.print_output(check_terminal_size=True)
        return



@register_command
@register_command
class XrefToStringCommand(GenericCommand):
    """Find xref to specified string (shortcut for `xref-telescope STRING 2`)."""

    _cmdline_ = "xref-to-string"
    _category_ = "03-a. Memory - Search"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("string", metavar="STRING", help="search string.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        info("Redirect to `xref-telescope STRING 2`")

        if args.no_pager:
            no_pager = "--no-pager"
        else:
            no_pager = ""
        gdb.execute("xref-telescope {:s} -- {:s} 2".format(no_pager, GefUtil.quote_gdb_argument(args.string)))
        return
