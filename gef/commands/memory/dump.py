"""GEF memory commands (category 03-f) extracted from the monolithic gef.py.

Memory dump / load commands.

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""

import argparse
import contextlib
import os
import re
import tempfile

import gdb

from gef.commands.base import (
    GenericCommand,
    exclude_specific_arch,
    exclude_specific_gdb_mode,
    only_if_gdb_running,
    parse_args,
    register_command,
    require_arch_set,
)
from gef.core import runtime
from gef.core.address import AddressUtil
from gef.core.auxv import Auxv
from gef.core.color import Color, err, gef_print, info, warn
from gef.core.kernel import AddrMap, Kernel
from gef.core.memory import read_memory, write_memory
from gef.core.process import ProcessMap, get_pagesize, get_pagesize_mask_high, is_qemu_system
from gef.core.utils import GEF_TEMP_DIR, GefUtil, align_to_pagesize

@register_command
class SmartMemoryDumpCommand(GenericCommand):
    """Dump the memory of the entire process smartly."""

    _cmdline_ = "smart-memory-dump"
    _category_ = "03-f. Memory - Dump/Load"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-p", "--prefix", default="",
                        help="use this name for the dump destination file prefix. (default: '')")
    parser.add_argument("-s", "--suffix", default="",
                        help="use this name for the dump destination file suffix. (default: '')")
    parser.add_argument("-f", "--filter", action="append", type=re.compile, default=[],
                        help="REGEXP include filter.")
    parser.add_argument("-e", "--exclude", action="append", type=re.compile, default=[],
                        help="REGEXP exclude filter.")
    parser.add_argument("-c", "--commit", action="store_true", help="actually perform the dump.")
    parser.add_argument("-m", "--max-region-size", type=AddressUtil.parse_address, default=0x1000_0000,
                        help="maximum size of dump region. (default: %(default)#x; 0: infinity)")
    _syntax_ = parser.format_help()

    def do_dump(self, filepath, start, size):
        if self.args.max_region_size and self.args.max_region_size < size:
            warn("Too large, so skip: {!r}".format(filepath))
            return 0

        size_str = GefUtil.get_size_str(size)

        if self.args.commit:
            # read
            data = read_memory(start, size, safe=True)
            if data is None:
                warn("Memory read error; skipped: {!r} ({:s})".format(filepath, size_str))
                return 0

            # write
            try:
                with open(filepath, "wb") as fdw:
                    saved_size = fdw.write(data)
            except OSError as e:
                warn("Failed to save {!r}: {!s}".format(filepath, e))
                with contextlib.suppress(OSError):
                    os.unlink(filepath)
                return 0
            info("Saved to {!r} ({:s})".format(filepath, GefUtil.get_size_str(saved_size)))
            return saved_size
        else:
            info("It will be saved to {!r} ({:s})".format(filepath, size_str))
        return size

    def smart_memory_dump(self, maps, prefix, suffix):
        dt = GefUtil.now_str()
        if self.args.commit:
            # unique even within the same second
            try:
                dirpath = tempfile.mkdtemp(dir=GEF_TEMP_DIR, prefix="mem-dump-{:s}-".format(dt))
            except OSError as e:
                err("Failed to create dump directory in {:s}: {!s}".format(GEF_TEMP_DIR, e))
                return
        else:
            dirpath = os.path.join(GEF_TEMP_DIR, "mem-dump-{:s}-XXXXXXXX".format(dt))
        width = runtime.current_arch.ptrsize * 2
        name_limit = os.pathconf(GEF_TEMP_DIR, "PC_NAME_MAX")
        total_size = 0

        for entry in maps:
            if isinstance(entry, AddrMap.Entry):
                start = entry.vstart
                end = entry.vend
                size = entry.vsize
                perm = str(entry.permission)
                path = ""
            else:
                start = entry.page_start
                end = entry.page_end
                size = end - start
                perm = str(entry.permission)
                path = GefUtil.mapping_path_to_filename(entry.path)

            name_start = "{:s}{:0{:d}x}-{:0{:d}x}_{:s}_".format(prefix, start, width, end, width, perm)
            name_end = "{:s}.raw".format(suffix)
            available = name_limit - len(os.fsencode(name_start + name_end))
            if available < 0:
                warn("Prefix and suffix are too long; skipped: {!r}".format(name_start + name_end))
                continue
            while len(os.fsencode(path)) > available:
                path = path[:-1]
            dumpfile_name = name_start + path + name_end
            filepath = os.path.join(dirpath, dumpfile_name)

            # filtering
            if not GefUtil.matches_regex(dumpfile_name, self.args.filter, self.args.exclude):
                continue

            # dump
            total_size += self.do_dump(filepath, start, size)

        info("Total size: {:s}".format(GefUtil.get_size_str(total_size)))

        if self.args.commit and not os.listdir(dirpath):
            os.rmdir(dirpath)

        if not self.args.commit:
            info("The directory name is replaced with the latest timestamp")
            warn('This dry run mode skips dumping; add "--commit" to proceed')
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("kgdb", "vmware"))
    @require_arch_set
    def do_invoke(self, args):
        if args.max_region_size < 0:
            err("Maximum region size must not be negative")
            return
        for name in ("prefix", "suffix"):
            value = getattr(args, name)
            if os.path.sep in value or "\0" in value:
                err("Invalid {:s}".format(name))
                return
        if is_qemu_system():
            maps = AddrMap.get_maps(scope="kernel")
        else:
            maps = ProcessMap.get_process_maps_exclude_special_regions(allow_vdso=True)
        if not maps:
            err("Failed to get maps")
            return

        prefix = self.args.prefix
        if prefix:
            prefix = prefix + "_"

        suffix = self.args.suffix
        if suffix:
            suffix = "_" + suffix

        self.smart_memory_dump(maps, prefix, suffix)
        return


@register_command
class LoadFileCommand(GenericCommand):
    """Load the file into memory."""

    _cmdline_ = "load-file"
    _category_ = "03-f. Memory - Dump/Load"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address,
                        help="the memory address to load into.")
    parser.add_argument("file_path", metavar="FILE_PATH", help="the filepath to load.")
    parser.add_argument("file_offset", metavar="FILE_OFFSET", nargs="?", type=AddressUtil.parse_address, default=0,
                        help="the offset of the file to load.")
    parser.add_argument("load_size", metavar="LOAD_SIZE", nargs="?", type=AddressUtil.parse_address,
                        help="the size of the data to load.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "+-memory------+",
        "|             |             +-file_start--+",
        "|             |             | ^           |",
        "|             |             | |           |",
        "|             |             | v           |",
        "| LOCATION <----------------- FILE_OFFSET |",
        "| ...         | ^           | ...         |",
        "|             | | LOAD_SIZE |             |",
        "| ...         | v           | ...         |",
        "| end <---------------------- end         |",
        "|             |             |             |",
        "|             |             |             |",
        "|             |             +-file_end----+",
        "|             |",
        "+-------------+",
        "If there is not enough space, the load will fail halfway.",
    ])

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        data_size = self.get_load_size(args)
        if data_size is None:
            return
        self.load_file(args, data_size)
        return

    @staticmethod
    def get_load_size(args):
        if not os.path.isfile(args.file_path):
            err("Could not find {:s}".format(args.file_path))
            return None
        # check before load-file-mmap maps the memory
        if not os.access(args.file_path, os.R_OK):
            err("Could not read {:s}".format(args.file_path))
            return None
        if args.file_offset < 0:
            err("Invalid FILE_OFFSET")
            return None
        file_size = os.path.getsize(args.file_path)
        if args.file_offset >= file_size:
            err("FILE_OFFSET is out of the file (size: {:#x})".format(file_size))
            return None
        if args.load_size is not None and args.load_size < 0:
            err("Invalid LOAD_SIZE")
            return None
        if args.load_size is not None:
            return args.load_size
        return file_size - args.file_offset

    @staticmethod
    def load_file(args, data_size):
        written = 0
        page_size = get_pagesize()
        try:
            with open(args.file_path, "rb") as fd:
                fd.seek(args.file_offset)
                while written < data_size:
                    address = args.location + written
                    chunk_size = min(0x1000, data_size - written, page_size - address % page_size)
                    data = fd.read(chunk_size)
                    if not data:
                        warn("EOF after {:d} of {:d} bytes".format(written, data_size))
                        break
                    try:
                        write_memory(address, data)
                    except Exception as exception:
                        err("Load failed at {:#x}: {!s}".format(address, exception))
                        info("Loaded at least {:d} of {:d} bytes at {:#x} (failed write may be partial)".format(
                            written, data_size, args.location,
                        ))
                        return
                    written += len(data)
        except OSError as exception:
            err("Failed to read {:s}: {!s}".format(args.file_path, exception))
        info("Loaded {:d} of {:d} bytes at {:#x}".format(written, data_size, args.location))
        return



@register_command
class LoadFileMmapCommand(GenericCommand):
    """Load the file into memory that is allocated by `mmap`."""

    _cmdline_ = "load-file-mmap"
    _category_ = "03-f. Memory - Dump/Load"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address,
                        help="the memory address to load into.")
    parser.add_argument("file_path", metavar="FILE_PATH", help="the filepath to load.")
    parser.add_argument("file_offset", metavar="FILE_OFFSET", nargs="?", type=AddressUtil.parse_address, default=0,
                        help="the offset of the file to load.")
    parser.add_argument("load_size", metavar="LOAD_SIZE", nargs="?", type=AddressUtil.parse_address,
                        help="the size of the data to load.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "+-mmap_start--+",
        "|             |             +-file_start--+",
        "|             |             | ^           |",
        "|             |             | |           |",
        "|             |             | v           |",
        "| LOCATION <----------------- FILE_OFFSET |",
        "| ...         | ^           | ...         |",
        "|             | | LOAD_SIZE |             |",
        "| ...         | v           | ...         |",
        "| end <---------------------- end         |",
        "|             |             |             |",
        "|             |             |             |",
        "|             |             +-file_end----+",
        "|             |",
        "+-mmap_end----+",
    ])

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "rr", "wine", "core"))
    @exclude_specific_arch(arch=("CRIS", "x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        data_size = LoadFileCommand.get_load_size(args)
        if data_size is None:
            return
        if data_size == 0:
            err("Unsupported zero size mapping")
            return

        # mmap needs AT_PAGESZ to map at LOCATION, and its message suggests omitting LOCATION, which this command cannot
        auxval = Auxv.get_auxiliary_values()
        if not auxval or "AT_PAGESZ" not in auxval:
            err("Could not get the page size from auxv")
            return

        # +-mmap_start--+               ^             ^
        # |             |               |             |
        # |             |               |             | page_size
        # | data_start  | ^             |             |
        # | ...         | |             |             |
        # +-------------+ | data_size   | mmap_size   v
        # | ...         | |             |
        # | data_end    | v             |
        # |             |               |
        # |             |               |
        # +-mmap_end----+               v

        mmap_start = args.location & get_pagesize_mask_high()
        data_start = args.location
        data_end = data_start + data_size
        mmap_end = align_to_pagesize(data_end)
        mmap_size = mmap_end - mmap_start

        # mmap takes 0 as no LOCATION, and maps without MAP_FIXED at the address chosen by the kernel
        if mmap_start == 0:
            err("Invalid LOCATION")
            return

        # mmap
        res = gdb.execute("mmap {:#x} {:#x}".format(mmap_start, mmap_size), to_string=True)
        if "[!]" in res:
            # show the reason (e.g., the existing mapping that overlaps)
            for line in res.splitlines():
                if "[!]" in line:
                    gef_print(line)
            err("Failed to mmap")
            return

        output_lines = Color.remove_color(res).splitlines()
        if output_lines:
            match = re.fullmatch(r"\S+ = (0x[0-9a-fA-F]+)(?: \((.*)\))?", output_lines[-1])
        else:
            match = None
        if match is None:
            err("Failed to mmap")
            return
        ret = int(match.group(1), 16)

        # call-syscall tells the errno of each arch (e.g., MIPS returns the positive errno and sets $a3)
        if match.group(2):
            err("Failed to mmap at {:#x} ({:s})".format(mmap_start, match.group(2)))
            return
        ret = AddressUtil.normalize_address(ret)
        if ret != mmap_start:
            err("Failed to mmap at {:#x} (returned {:#x})".format(mmap_start, ret))
            return

        LoadFileCommand.load_file(args, data_size)
        return
