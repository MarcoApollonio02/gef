"""GEF misc Generation commands (category 07-c) extracted from the
monolithic gef.py.

Payload/pattern generation: print-format, pattern, pattern-create,
pattern-search, bytearray.

NOTE: this filename is PINNED. gef/commands/memory/patch.py lazy-imports
PatternCreateCommand from gef.commands.misc.generation.
Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""
import argparse
import itertools
import os
import re
import sys

import gdb

from gef.commands.base import (
    GenericCommand,
    only_if_gdb_running,
    parse_args,
    register_command,
)
from gef.core import runtime
from gef.core.address import AddressUtil, Endian
from gef.core.color import err, gef_print, info, ok, titlify, warn
from gef.core.config import Config
from gef.core.memory import read_memory
from gef.core.process import (
    is_alive,
    is_arm32,
    is_arm32_cortex_m,
    is_arm64,
    is_ppc,
    is_riscv,
)
from gef.core.registers import get_register
from gef.core.strings import String
from gef.core.utils import GEF_TEMP_DIR, GefUtil, slice_unpack, slicer


@register_command
class PrintFormatCommand(GenericCommand):
    """Print memory as hex or as data literals for Python, C, JavaScript, or assembly."""

    _cmdline_ = "print-format"
    _category_ = "07-c. Misc - Generation"
    _aliases_ = ["pf", "gethex"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-f", dest="format", default="hex",
                        choices=["py", "c", "js", "asm", "hex", "hexn", "hexs", "hexsn"],
                        help="the output format. (default: %(default)s)")
    parser.add_argument("-b", dest="bitlen", type=int, default=8, choices=[8, 16, 32, 64],
                        help="the bit width of each element. (default: %(default)s)")
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument("-l", dest="length", type=lambda x: AddressUtil.parse_address(x, signed=True), default=256,
                        help="the number of elements. (default: %(default)s)")
    group.add_argument("-t", dest="to_addr", type=AddressUtil.parse_address,
                        help="the end address (exclusive) instead of the length.")
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address,
                        help="the address of data to dump.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -f py -b 8 -l 256 $rsp",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        '"hexn" means hex with new-line.',
        '"hexs" means hex with separator.',
        "JavaScript uses BigInt for 64-bit values.",
        "Assembly output uses NASM directives (db/dw/dd/dq).",
        "On big-endian targets, use -f asm -b 8 to preserve the original byte order.",
    ])

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    def extract_memory(self):
        unit_size = self.args.bitlen // 8
        if self.args.to_addr is not None:
            end_addr = self.args.to_addr
        else:
            end_addr = self.args.location + self.args.length * unit_size

        size = end_addr - self.args.location
        if size < 0:
            err("Invalid range")
            return None
        if size % unit_size:
            err("Range size must be a multiple of {:d}".format(unit_size))
            return None

        # read at once, since reading each element up to the end of a huge range takes a long time
        mem = read_memory(self.args.location, size, safe=True)
        if mem is None:
            err("Memory read error")
            return None
        data = slice_unpack(mem, unit_size)
        return data

    def parse_data(self, data):
        if self.args.format in ["hexs", "hexsn"]:
            separator = " "
        else:
            separator = ""

        sdata = ""
        if self.args.format in ["hexn", "hexsn"]:
            for i, x in enumerate(data):
                sdata += "{:02x}{:s}".format(x, separator)
                if (i % 16) == 15:
                    sdata += "\n"
        elif self.args.format in ["hex", "hexs"]:
            for x in data:
                sdata += "{:02x}{:s}".format(x, separator)
        else:
            if self.args.format == "js" and self.args.bitlen == 64:
                suffix = "n"
            else:
                suffix = ""
            for i, x in enumerate(data):
                if (i % 8) == 0:
                    sdata += "    "
                sdata += "{:#0{}x}{:s}, ".format(x, self.args.bitlen // 4 + 2, suffix)
                if (i % 8) == 7:
                    sdata += "\n"
        sdata = sdata.rstrip()
        return sdata

    def make_format(self, sdata):
        if self.args.format == "py":
            out = "buf = [\n{:s}\n]".format(sdata)
        elif self.args.format == "c":
            c_type = {8: "char", 16: "short", 32: "int", 64: "long long"}
            out = "unsigned {:s} buf[] = {{\n{:s}\n}};".format(c_type[self.args.bitlen], sdata)
        elif self.args.format == "js":
            out = "var buf = [\n{:s}\n];".format(sdata)
        elif self.args.format == "asm":
            asm_type = {8: "db", 16: "dw", 32: "dd", 64: "dq"}
            sdata = "\n".join(
                "    {:s} {:s}".format(asm_type[self.args.bitlen], line.strip().rstrip(","))
                for line in sdata.splitlines()
            )
            out = "buf:\n{:s}".format(sdata)
        elif self.args.format in ["hex", "hexn", "hexs", "hexsn"]:
            out = sdata
        return out

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        if args.format in ["hex", "hexn", "hexs", "hexsn"] and args.bitlen != 8:
            err("-f {:s} requires -b 8".format(args.format))
            return

        data = self.extract_memory()
        if data is None:
            return
        sdata = self.parse_data(data)
        out = self.make_format(sdata)
        gef_print(out)
        return



@register_command
class PatternCommand(GenericCommand):
    """The base command to create or search for a de Bruijn cyclic pattern (compatible with pwntools)."""

    _cmdline_ = "pattern"
    _category_ = "07-c. Misc - Generation"
    _aliases_ = ["cyclic"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    if (sys.version_info.major, sys.version_info.minor) >= (3, 7):
        subparsers = parser.add_subparsers(title="command", dest="command", required=True)
    else:
        subparsers = parser.add_subparsers(title="command")
    subparsers.add_parser("create")
    subparsers.add_parser("search")
    _syntax_ = parser.format_help()

    def __init__(self, *args, **kwargs):
        super().__init__(prefix=True)
        self.add_setting("length", 1024, "Initial length of a cyclic buffer to generate")
        return

    @parse_args
    def do_invoke(self, args):
        self.usage()
        return



@register_command
class PatternCreateCommand(GenericCommand):
    """Generate a de Bruijn cyclic pattern."""

    _cmdline_ = "pattern create"
    _category_ = "07-c. Misc - Generation"
    _aliases_ = ["pattc"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-c", "--charset", help="the charset of pattern. (default: abc..z)")
    parser.add_argument("-n", "--period", type=int,
                        help="the length of each unique subsequence. (default: target pointer size)")
    parser.add_argument("size", metavar="SIZE", type=AddressUtil.parse_address, nargs="?",
                        help="the size of pattern. (default: pattern.length, up to the maximum)")
    _syntax_ = parser.format_help()

    @staticmethod
    def de_bruijn(alphabet, n):
        """De Bruijn sequence for alphabet and subsequences of length n (for compat. w/ pwnlib)."""
        k = len(alphabet)
        a = [0] * (k * n + 1)

        def db(t, p):
            if t > n:
                if n % p == 0:
                    for j in range(1, p + 1):
                        yield alphabet[a[j]]
            else:
                a[t] = a[t - p]
                yield from db(t + 1, p)

                for j in range(a[t - p] + 1, k):
                    a[t] = j
                    yield from db(t + 1, t)

        return db(1, 1)

    @staticmethod
    def generate_cyclic_pattern(length, charset=None, period=None, truncate=False):
        """Create a `length` byte bytearray of a de Bruijn cyclic pattern."""
        if charset is None:
            charset = bytearray(b"abcdefghijklmnopqrstuvwxyz")
        elif isinstance(charset, str):
            charset = String.str2bytes(charset)

        if period is None:
            period = AddressUtil.get_memory_alignment()
        if length < 0:
            raise ValueError("Pattern length must not be negative")
        if period <= 0:
            raise ValueError("Period must be positive")
        if not charset or len(set(charset)) != len(charset):
            raise ValueError("Charset must contain distinct bytes and must not be empty")
        maximum = len(charset) ** period
        if truncate:
            # the default length may not fit (e.g., the period 2 of x86_16 or a short charset)
            length = min(length, maximum)
        if length > maximum:
            raise ValueError("Pattern length exceeds the maximum of {:d} bytes for this charset and period".format(maximum))
        return bytes(itertools.islice(PatternCreateCommand.de_bruijn(charset, period), length))

    @parse_args
    def do_invoke(self, args):
        if args.size is None:
            size = Config.get("pattern.length")
        else:
            size = args.size

        try:
            pattern_str = PatternCreateCommand.generate_cyclic_pattern(
                size, args.charset, period=args.period, truncate=args.size is None,
            )
        except ValueError as e:
            err(e)
            return
        info("Generating a pattern of {:d} bytes".format(len(pattern_str)))
        gef_print(pattern_str)

        # a value larger than `max-value-size` (64KB by default) is refused, and a string has the trailing NUL
        limit = gdb.parameter("max-value-size")
        if 0 <= limit <= len(pattern_str):
            warn("Not saved as a convenience variable, since it exceeds max-value-size ({:d} bytes)".format(limit))
            return
        conv_var = GefUtil.gef_convenience(String.bytes2str(pattern_str))
        ok("Saved as '{:s}'".format(conv_var))
        return


@register_command
class PatternSearchCommand(GenericCommand):
    """Search for the cyclic de Bruijn pattern generated by `pattern create`."""

    _cmdline_ = "pattern search"
    _category_ = "07-c. Misc - Generation"
    _aliases_ = ["patto"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-c", "--charset", help="the charset of pattern. (default: abc..z)")
    parser.add_argument("-n", "--period", type=int,
                        help="the length of each unique subsequence. (default: target pointer size)")
    parser.add_argument("-w", "--width", type=int, choices=(1, 2, 4, 8),
                        help="the integer search width in bytes. (default: target pointer size, or PERIOD if shorter)")
    parser.add_argument("-d", "--detect", action="store_true", help="detect patterns in registers and their targets.")
    parser.add_argument("pattern", metavar="PATTERN", nargs="?", help="the pattern to offset search.")
    parser.add_argument("size", metavar="SIZE", type=AddressUtil.parse_address, nargs="?",
                        help="the size of pattern, which comes first with --detect. "
                             "(default: pattern.length * 64, up to the maximum)")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} $pc",
        "{0:s} 0x61616164                # on 32-bit",
        "{0:s} 0x6161616161616164        # on 64-bit",
        "{0:s} -n 4 0x61616164           # on 64-bit, with `pattern create -n 4`",
        "{0:s} aaab",
    ]).format(_cmdline_)

    def search(self, tag, cyclic_pattern, pattern, only_matches=False, reverse=False):
        if only_matches and pattern not in cyclic_pattern:
            return
        gef_print(titlify(tag))

        def search_pattern(pattern):
            info("Searching for {}".format(pattern))
            found = 0
            off = 0
            while found < 10:
                off = cyclic_pattern.find(pattern, off)
                if off == -1:
                    break
                ok("Found at offset {:d} ({:#x})".format(off, off))
                found += 1
                off += 1

            if found == 0:
                err("Not found")

            # only if the 11th one exists
            if found == 10 and cyclic_pattern.find(pattern, off) != -1:
                ok("...")
            return

        search_pattern(pattern)

        # a string may be written in the reverse order (e.g., read from the value of a register)
        inv_pattern = pattern[::-1]
        if reverse and pattern != inv_pattern:
            search_pattern(inv_pattern)
        return

    @parse_args
    def do_invoke(self, args):
        if args.detect and not is_alive():
            err("No debugging session active")
            return
        if args.detect and args.size is not None:
            err("PATTERN cannot be used with --detect")
            return
        if not args.detect and not args.pattern:
            err("Empty pattern")
            return

        if args.detect and args.pattern is not None:
            # PATTERN is not used with --detect, so the only positional argument is SIZE
            try:
                args.size = AddressUtil.parse_address(args.pattern)
            except (gdb.error, ValueError):
                err("PATTERN cannot be used with --detect")
                return

        if args.size is None:
            size = Config.get("pattern.length") * 64
        else:
            size = args.size

        try:
            cyclic_pattern = PatternCreateCommand.generate_cyclic_pattern(
                size, args.charset, period=args.period, truncate=args.size is None,
            )
        except ValueError as e:
            err(e)
            return
        width = args.width or AddressUtil.get_memory_alignment()
        if args.width is None and args.period is not None:
            # a window as long as the period is unique (e.g., a 32-bit value with `-n 4` on 64-bit)
            width = min(width, args.period)
        mask = (1 << (width * 8)) - 1

        def pack(value):
            return (value & mask).to_bytes(width, Endian.endian_str())

        # a branch drops the low bits of the target on some architectures, so $pc may lack them
        # (e.g., `ret` of RISC-V, `blr` of PPC, and `pop {pc}` of ARM, which takes bit 0 as the Thumb bit)
        if is_arm32() or is_arm32_cortex_m() or is_riscv():
            pc_low_mask = 0b1
        elif is_ppc():
            pc_low_mask = 0b11
        else:
            pc_low_mask = 0

        if args.detect:
            for regname in runtime.current_arch.all_registers:
                regvalue = get_register(regname)
                if regvalue is None:
                    continue
                value = pack(regvalue)
                self.search("As value (without dereference): {}".format(regname), cyclic_pattern, value, only_matches=True)
                if regname == "$pc":
                    for low in range(1, pc_low_mask + 1):
                        tag = "As value (without dereference): $pc | {:#x} (low bits dropped by branch)".format(low)
                        self.search(tag, cyclic_pattern, pack(regvalue | low), only_matches=True)
                target = read_memory(regvalue, width, safe=True)
                if target is not None:
                    self.search("As symbol (with dereference): {}".format(regname), cyclic_pattern, target, only_matches=True)
            return

        # 1. check if it's a symbol (like "$sp")
        if is_alive():
            try:
                address = AddressUtil.parse_address(args.pattern)
                # the bytes in memory are already in the order of the pattern
                self.search("As symbol (with dereference)", cyclic_pattern, read_memory(address, width))
            except gdb.error:
                pass

        # 2. check if it's a not symbol, but value (like "0x1337")
        try:
            value = AddressUtil.parse_address(args.pattern)
        except (gdb.error, ValueError):
            value = None
        if value is not None:
            self.search("As value (without dereference)", cyclic_pattern, pack(value))
            if is_alive() and args.pattern == "$pc":
                for low in range(1, pc_low_mask + 1):
                    tag = "As value (without dereference): $pc | {:#x} (low bits dropped by branch)".format(low)
                    self.search(tag, cyclic_pattern, pack(value | low))
                # the branch of AArch64 also clears the top byte by TBI, which cannot be restored
                if is_arm64() and value >> 56 == 0 and (value >> 48) & 0xff:
                    warn("The top byte of $pc may be dropped by the branch, so search the value before it (e.g., $x30)")

        # 3. plain text
        if value is None and not is_alive() and args.pattern.startswith("$"):
            # e.g., `$pc` before running
            err("No debugging session active")
            return
        pattern = String.str2bytes(args.pattern)
        # a value (like "0x1337") is searched as a string only if all the characters are in the pattern
        if value is None or set(pattern) - set(cyclic_pattern) == set():
            self.search("As string", cyclic_pattern, pattern, reverse=True)
        return



@register_command
class BytearrayCommand(GenericCommand):
    """Generate a bytearray to be compared with possible badchars (ported from mona.py)."""

    _cmdline_ = "bytearray"
    _category_ = "07-c. Misc - Generation"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-b", dest="badchars", default=[], action="append", help="characters to exclude.")
    parser.add_argument("-d", dest="dump", action="store_true", help="dump to /tmp/gef/bytearray.{txt,bin}.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -b 414243 -b 51-53 -b 61..63",
    ]).format(_cmdline_)

    def expand_hex(self, x):
        """4142..45 -> 4142434445"""
        if ".." not in x:
            return x

        if len(x) < 6:
            return False

        if "..." in x:
            return False

        while ".." in x:
            pos = x.find("..")
            if pos % 2 != 0:
                return False

            if pos < 2 or len(x) - 4 < pos:
                return False

            if not re.fullmatch(r"[0-9a-f]{2}", x[pos - 2:pos]):
                return False
            if not re.fullmatch(r"[0-9a-f]{2}", x[pos + 2:pos + 4]):
                return False
            xa, xb = int(x[pos - 2:pos], 16), int(x[pos + 2:pos + 4], 16)
            if xa >= xb:
                return False
            middle = "".join("{:02x}".format(c) for c in range(xa, xb))
            x = x[:pos - 2] + middle + x[pos + 2:]
        return x

    @parse_args
    def do_invoke(self, args):
        excluded = set()
        for b in args.badchars:
            b = b.lower().replace("-", "..")

            if not re.fullmatch(r"[0-9a-f]+(?:\.\.[0-9a-f]+)*", b):
                err("{:s} is not valid hex (expected hex bytes or ranges)".format(b))
                return

            if (len(b) % 2) != 0:
                err("{:s} is not valid hex (odd length)".format(b))
                return

            eb = self.expand_hex(b)
            if eb is False:
                err("{:s} is not valid hex (failed to expand `..`)".format(b))
                return

            excluded |= {int(c, 16) for c in slicer(eb, 2)}

        info("Generating table, excluding {:d} bad chars...".format(len(excluded)))

        included = sorted(set(range(0, 256)) - excluded)

        if len(included) == 0:
            info("Nothing to dump")
            return

        info("Dumping table")
        outt_arr = []
        outb_arr = []
        for c in included:
            outt_arr.append("\\x{:02x}".format(c))
            outb_arr.append(bytes([c]))

        bytesperline = 32
        outt = ""
        for s in slicer(outt_arr, bytesperline):
            outt += '"{:s}"\n'.format("".join(s))
        outb = b"".join(outb_arr)

        gef_print(outt.rstrip())

        if args.dump:
            arrayfile = os.path.join(GEF_TEMP_DIR, "bytearray.txt")
            open(arrayfile, "w").write(outt)
            info("Done, wrote {:d} bytes to file {:s}".format(len(outt_arr), arrayfile))
            binfilename = os.path.join(GEF_TEMP_DIR, "bytearray.bin")
            open(binfilename, "wb").write(outb)
            info("Binary output saved in {:s}".format(binfilename))
        return
