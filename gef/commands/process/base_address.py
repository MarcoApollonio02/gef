"""GEF process-info commands (category 02-b) extracted from the monolithic gef.py.

Base address commands.

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""
import argparse
import hashlib
import os
import re

import gdb

from gef.commands.base import (
    ContextManager,
    BufferingOutput,
    GenericCommand,
    exclude_specific_arch,
    exclude_specific_gdb_mode,
    only_if_gdb_running,
    only_if_specific_arch,
    parse_args,
    register_command,
    require_arch_set,
)
from gef.core import runtime
from gef.core.address import AddressUtil
from gef.core.auxv import Auxv
from gef.core.cache import Cache
from gef.core.color import err, gef_print, info, titlify, warn
from gef.core.elf import Elf
from gef.core.memory import is_valid_addr, read_int_from_memory
from gef.core.process import (
    Path,
    ProcessMap,
    get_pagesize,
    is_container_attach,
    is_ppc32,
    is_qemu_user,
    is_remote_debug,
    is_riscv32,
    is_s390x,
    is_sparc,
    is_sparc64,
    is_x86,
    is_x86_32,
)
from gef.core.strings import String
from gef.core.symbols import Symbol
from gef.core.types import GlibcHeap
from gef.core.utils import GefUtil, get_libc_version

@register_command
class CodeBaseCommand(GenericCommand):
    """Display various base addresses."""

    _cmdline_ = "codebase"
    _category_ = "02-b. Process Information - Base Address"
    _aliases_ = ["base"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-s", "--set", metavar="ADDR", type=AddressUtil.parse_address,
                        help="set a user-specified base address.")
    parser.add_argument("-r", "--reset", action="store_true", help="reset the user-specified base address.")
    parser.add_argument("-q", "--quiet", action="store_true", help="quiet execution.")
    _syntax_ = parser.format_help()

    def define_section_variable(self, elf, code_base, section_name):
        sec = elf.get_shdr(section_name)
        if not sec:
            self.quiet_warn("Could not find the {:s} section".format(section_name))
            return

        if elf.is_pie():
            addr = sec.sh_addr + code_base
        else:
            addr = sec.sh_addr

        self.quiet_print(titlify(section_name))
        var_name = section_name.lstrip(".")
        self.quiet_print("${:s} = {:#x}".format(var_name, addr))
        gdb.set_convenience_variable(var_name, addr)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware"))
    def do_invoke(self, args):
        # user-specified
        if args.reset:
            GefUtil.set_user_base("codebase", None)
        elif args.set is not None:
            if not is_valid_addr(args.set):
                self.quiet_err("Invalid code base address: {:#x}".format(args.set))
                return
            GefUtil.set_user_base("codebase", args.set)

        code_base = GefUtil.get_user_base("codebase")

        # do not leave the values of the previous run if the following fails
        for var_name in ("codebase", "text", "rodata", "data", "bss"):
            gdb.set_convenience_variable(var_name, None)

        # auto estimation
        if not is_valid_addr(code_base):
            # The codebase may be heuristically determined from the memory map.
            code_base = ProcessMap.get_codebase()
            if code_base is None:
                self.quiet_err("Could not find the binary base")
                return

        # print
        self.quiet_print(titlify("code base"))
        gdb.set_convenience_variable("codebase", code_base)
        self.quiet_print(f"$codebase = {code_base:#x}")

        # Any other area should use a section header.
        remote = is_remote_debug() and Path.get_filepath() is None
        with ContextManager.local_elf(remote=remote, prefix=self._cmdline_, error=self.quiet_err) as (filepath, _):
            if filepath is None:
                return
            elf = Elf.get_elf(filepath)
            if elf is None or not elf.is_valid():
                self.quiet_err("Failed to load an ELF")
                return
            self.define_section_variable(elf, code_base, ".text")
            self.define_section_variable(elf, code_base, ".rodata")
            self.define_section_variable(elf, code_base, ".data")
            self.define_section_variable(elf, code_base, ".bss")
        return


@register_command
class HeapBaseCommand(GenericCommand):
    """Display heap base address."""

    _cmdline_ = "heapbase"
    _category_ = "02-b. Process Information - Base Address"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-s", "--set", metavar="ADDR", type=AddressUtil.parse_address,
                        help="set a user-specified base address.")
    parser.add_argument("-r", "--reset", action="store_true", help="reset the user-specified base address.")
    parser.add_argument("-q", "--quiet", action="store_true", help="quiet execution.")
    _syntax_ = parser.format_help()

    @staticmethod
    def heap_base_from_symbol(force_heuristic=False):
        # The value of mp_->sbrk_base is correct in x86 or x64.
        # However, for architectures that have TLS in the bss area (such as ARM or ARM64),
        # the start position of the heap seems to shift by the amount of the area used as the TLS variable.
        # This method should not be used on ARM or ARM64, as there seems to be no way to predetermine the TLS size.
        if not is_x86():
            return None
        if force_heuristic:
            return None
        try:
            # symbol and type are defined
            return AddressUtil.parse_address("mp_->sbrk_base")
        except gdb.error:
            return None

    @staticmethod
    def heap_base_from_noncontiguous_main_arena():
        # If brk fails (e.g., memory tagging on ARM64, some qemu-user runs), glibc allocates the main heap
        # with mmap and sets NONCONTIGUOUS_BIT. Then the heap is not in `[heap]`, so use mp_.sbrk_base or the mapping of top.
        if get_libc_version(silent=True) is None:
            return None

        # brk can also fail after the heap starts in `[heap]` (e.g., the next page is mapped), and the bit is set.
        # Then top moves to a mmapped region, but the heap still starts in `[heap]`, which the other ways find.
        if ProcessMap.get_section_base_address("[heap]") is not None:
            return None

        try:
            main_arena_addr = GlibcHeap.search_for_main_arena()
        except OSError:
            return None
        if main_arena_addr is None:
            return None

        main_arena = GlibcHeap.MallocStateStruct(main_arena_addr)
        if (main_arena.flags & 2) == 0: # NONCONTIGUOUS_BIT
            return None

        # top is in the latest mmapped region, which may be merged with the adjacent ones,
        # while mp_.sbrk_base is the start of the first one
        mp = Symbol.resolve_address("mp_")
        if mp is not None:
            return int(GlibcHeap.MallocPar(mp).sbrk_base)
        heap_base = HeapBaseCommand.heap_base_from_mp() # mp_ is just before main_arena in a static binary
        if heap_base is not None:
            return heap_base

        # mp_ of libc.so is not just before main_arena (e.g., 0x940 before in Ubuntu glibc 2.43),
        # so search for it by the values of its members
        current = main_arena_addr - GlibcHeap.MallocPar(0).sizeof
        for _ in range(500):
            if not is_valid_addr(current):
                break
            mp = GlibcHeap.MallocPar(current)
            current -= runtime.current_arch.ptrsize
            # brk fails from the start, so sbrk_base is the start of the first mmapped region
            sbrk_base = int(mp.sbrk_base)
            if sbrk_base == 0 or sbrk_base % get_pagesize() != 0:
                continue
            sect = ProcessMap.process_lookup_address(sbrk_base)
            if sect is None or not sect.is_writable():
                continue
            # the peaks are never less than the current values
            if int(mp.max_n_mmaps) < int(mp.n_mmaps):
                continue
            if int(mp.max_mmapped_mem) < int(mp.mmapped_mem):
                continue
            # no_dyn_threshold is a flag (0 or 1)
            if int(mp.no_dyn_threshold) > 1:
                continue
            return sbrk_base

        sect = ProcessMap.process_lookup_address(main_arena.top)
        if sect is None or sect.path == "[heap]":
            return None
        return sect.page_start

    @staticmethod
    def heap_base_from_info_proc_map(force_heuristic=False):
        # For non-static binaries, this is mostly sufficient.
        if force_heuristic:
            return None

        # `[heap]` cannot be found without the maps either (e.g., context.disable_vmmap)
        codebase = ProcessMap.get_codebase()
        if codebase is None:
            return None
        elf = Elf.get_elf(codebase)
        if elf is None or not elf.is_valid():
            return None

        # In the case of dynamic linking
        if not elf.is_static():
            return ProcessMap.get_section_base_address("[heap]")

        # In the case of static or static-PIE
        ld_targets = (
            "ld-2.", "ld-linux-", "ld-linux.", # glibc
            "ld64-uClibc-", "ld-uClibc-", "ld64-uClibc.", "ld-uClibc.", # uClibc
        )
        ld = ProcessMap.get_section_base_address_by_list(ld_targets)
        if ld and codebase == ld:
            # When a binary is launched through the dynamic linker, the linker itself is treated as
            # the target and is always detected as static (because linker has no .interp always).
            # This result is not meaningful because the actual loaded binary should be checked instead.
            # In practice, binaries launched this way are almost always dynamically linked,
            # so using info proc to determine the heap base is appropriate for this case.
            return ProcessMap.get_section_base_address("[heap]")

        return None

    @staticmethod
    def heap_base_from_tcache():
        # If glibc has tcache, there is tcache_perthread_struct* in TLS.
        # This structure is always allocated in the first chunk,
        # and can be used to find the starting address of the heap.
        # This path is useful for old qemu-user emulation, etc.

        libc_version = get_libc_version(silent=True)
        if libc_version is None or libc_version < (2, 26):
            return None

        # In 2.42 and later, tcache_perthread_struct is not necessarily the first chunk,
        # so this detection method does not work.
        # However, glibc 2.42 is used in an Ubuntu 25.10 environment, and in this environment qemu-user is 10.1.
        # This version of qemu-user can obtain the exact heap base address via `info proc map`,
        # so the heuristic method should not be necessary.
        if libc_version >= (2, 42):
            return None

        if not runtime.current_arch.tls_supported:
            return None

        try:
            main_arena_addr = GlibcHeap.search_for_main_arena()
        except OSError:
            return None
        if main_arena_addr is None:
            return None

        tcache_perthread_struct = GlibcHeap.search_for_tcache_from_tls(main_arena_addr)
        if tcache_perthread_struct is None:
            return None

        if runtime.current_arch.ptrsize == 4 and GlibcHeap.HeapInfo.MALLOC_ALIGNMENT() == 0x10:
            chunk_offset = 0x10
        else:
            chunk_offset = runtime.current_arch.ptrsize * 2
        heap_base = tcache_perthread_struct - chunk_offset
        return heap_base

    @staticmethod
    def heap_base_from_mp():
        # However, in the case of qemu-user runs static binary, the heapbase cannot be obtained even with
        # `info proc map`, and this way may be necessary.
        if get_libc_version(silent=True) is None:
            return None

        try:
            main_arena_addr = GlibcHeap.search_for_main_arena()
        except OSError:
            return None
        if main_arena_addr is None:
            return None

        # Elf.get_elf(None) uses the local file, since the codebase is unknown without the maps
        codebase = ProcessMap.get_codebase()
        elf = Elf.get_elf(codebase)
        if elf is None or not elf.is_valid():
            return None

        if not elf.is_static():
            return None

        """
        0x0000004dd160|+0x0000|+000: trim_threshold         : 0x0000000000020000
        0x0000004dd168|+0x0008|+001: top_pad                : 0x0000000000020000
        0x0000004dd170|+0x0010|+002: mmap_threshold         : 0x0000000000020000
        0x0000004dd178|+0x0018|+003: arena_test             : 0x0000000000000008
        0x0000004dd180|+0x0020|+004: arena_max              : 0x0000000000000000
        0x0000004dd188|+0x0028|+005: thp_pagesize           : 0x0000000000000000
        0x0000004dd190|+0x0030|+006: hp_pagesize            : 0x0000000000000000
        0x0000004dd198|+0x0038|+007: n_mmaps+hp_flags       : 0x0000000000000000
        0x0000004dd1a0|+0x0040|+008: max_n_mmaps+n_mmaps_max: 0x0000000000010000
        0x0000004dd1a8|+0x0048|+009: no_dyn_threshold       : 0x0000000000000000
        0x0000004dd1b0|+0x0050|+010: mmaped_mem             : 0x0000000000000000
        0x0000004dd1b8|+0x0058|+011: max_mmaped_mem         : 0x0000000000000000
        0x0000004dd1c0|+0x0060|+012: sbrk_base              : 0x00000000004e5d40 <----- here
        0x0000004dd1c8|+0x0068|+013: tcache_small_bins      : 0x0000000000000040
        0x0000004dd1d0|+0x0070|+014: tcache_max_bytes       : 0x0000000000000411
        0x0000004dd1d8|+0x0078|+015: tcache_count           : 0x0000000000000007
        0x0000004dd1e0|+0x0080|+016: tcache_unsorted_limit  : 0x0000000000000000
        0x0000004dd1e8|+0x0088|+017:                        : 0x0000000000000000
        0x0000004dd1f0|+0x0090|+018:                        : 0x0000000000000000
        0x0000004dd1f8|+0x0098|+019:                        : 0x0000000000000000
        0x0000004dd200|+0x00a0|+020: main_arena             : 0x0000000000000000
        0x0000004dd208|+0x00a8|+021:                        : 0x0000000000000001
        0x0000004dd210|+0x00b0|+022:                        : 0x00000000005165e0
        0x0000004dd218|+0x00b8|+023:                        : 0x0000000000000000
        0x0000004dd220|+0x00c0|+024:                        : 0x0000000000000000
        0x0000004dd228|+0x00c8|+025:                        : 0x0000000000000000
        """
        for i in range(1, 20):
            x = main_arena_addr - runtime.current_arch.ptrsize * i
            if not is_valid_addr(x):
                break
            y = read_int_from_memory(x)
            if not is_valid_addr(y):
                continue
            # qemu-hppa maps the gateway page (--x) at 0, so 0 and small values such as tcache_count are also valid.
            sect = ProcessMap.process_lookup_address(y)
            if sect is not None and not sect.is_writable():
                continue
            return y
        return None

    @staticmethod
    @Cache.cache_this_session(cache_None=False, per_inferior=True, until_new_objfile=True)
    def heap_base(force_heuristic=False):
        heap_base = GefUtil.get_user_base("heapbase")
        if is_valid_addr(heap_base):
            return heap_base

        heap_base = HeapBaseCommand.heap_base_from_symbol(force_heuristic)
        if is_valid_addr(heap_base):
            return heap_base

        heap_base = HeapBaseCommand.heap_base_from_noncontiguous_main_arena()
        if is_valid_addr(heap_base):
            return heap_base

        heap_base = HeapBaseCommand.heap_base_from_info_proc_map(force_heuristic)
        if is_valid_addr(heap_base):
            return heap_base

        heap_base = HeapBaseCommand.heap_base_from_tcache()
        if is_valid_addr(heap_base):
            return heap_base

        heap_base = HeapBaseCommand.heap_base_from_mp()
        if is_valid_addr(heap_base):
            return heap_base

        return None

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        # user-specified
        if args.set is not None:
            if not is_valid_addr(args.set):
                err("Invalid heap base address: {:#x}".format(args.set))
                return
            GefUtil.set_user_base("heapbase", args.set)
            Cache.reset_gef_caches(all=True)

        if args.reset:
            GefUtil.set_user_base("heapbase", None)
            Cache.reset_gef_caches(all=True)

        # auto estimation
        heap_base = HeapBaseCommand.heap_base()
        if heap_base is None:
            gdb.set_convenience_variable("heapbase", None)
            err("Could not find the heap")
            # musl and uClibc have no glibc version to specify
            if GefUtil.get_libc() == "musl" or Symbol.resolve_address("__uClibc_main") is not None:
                return
            if is_remote_debug() and get_libc_version(silent=True) is None:
                filepath = Path.get_filepath()
                if filepath is not None:
                    elf = Elf.get_elf(filepath)
                    if elf is not None and elf.is_valid() and elf.is_static():
                        err(
                            "For a static remote glibc binary, specify its version, "
                            "e.g. `gef config libc.assume_version (2,39)`"
                        )
            return

        # print
        self.quiet_print(titlify("Heap base"))
        gdb.set_convenience_variable("heapbase", heap_base)
        self.quiet_print(f"$heapbase = {heap_base:#x}")
        return



@register_command
class LibcBaseCommand(GenericCommand):
    """Display libc base address."""

    _cmdline_ = "libc"
    _category_ = "02-b. Process Information - Base Address"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-s", "--set", metavar="ADDR", type=AddressUtil.parse_address,
                        help="set a user-specified base address.")
    parser.add_argument("-r", "--reset", action="store_true", help="reset the user-specified base address.")
    parser.add_argument("-q", "--quiet", action="store_true", help="quiet execution.")
    _syntax_ = parser.format_help()

    def __init__(self, *args, **kwargs):
        super().__init__()
        self.add_setting("assume_version", "()", "The default libc version")
        return

    def libc_calc_hash(self, libc_base):
        libc = ProcessMap.process_lookup_address(libc_base)
        # the maps may be unavailable (e.g., context.disable_vmmap, or `remote get` fails)
        if libc is None:
            return
        data, real_libc_path = GefUtil.read_mapped_file(libc)
        if not data:
            return

        if is_remote_debug():
            gef_print("path:\t{:s}{:s}".format(libc.path, " (remote)"))
        else:
            gef_print("path:\t{:s}{:s}".format(libc.path, ""))
        if real_libc_path != libc.path:
            gef_print("path:\t{:s} (real)".format(real_libc_path))
        gef_print("sha512:\t{:s}".format(hashlib.sha512(data).hexdigest()))
        gef_print("sha256:\t{:s}".format(hashlib.sha256(data).hexdigest()))
        gef_print("sha1:\t{:s}".format(hashlib.sha1(data).hexdigest()))
        gef_print("md5:\t{:s}".format(hashlib.md5(data).hexdigest()))

        pos = re.search(b"(GNU C Library|uClibc-ng release) [\x20-\x7e]*", data)
        if pos:
            gef_print("ver:\t{:s}".format(String.bytes2str(pos.group(0))))
        return

    def show_libc_assume_version(self, libc_base=None):
        self.quiet_print(titlify("GEF libc info"))
        # get_libc_version falls back to the host glibc if the found libc has no glibc version (e.g., musl, uClibc).
        # The remote target has no fallback, and its libc may be just unreadable.
        if libc_base is not None and not is_remote_debug():
            if get_libc_version(silent=True, use_system=False) is None:
                gef_print("GEF recognized: None (not glibc)")
                return
        try:
            v = get_libc_version(verbose=True)
            gef_print("GEF recognized: {}".format(v))
        except Exception:
            gef_print("GEF recognized: None")
        info("If version detection is failing, you can fix it with: `gef config libc.assume_version (2,39)`")
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        # user-specified
        if args.set is not None:
            if not is_valid_addr(args.set):
                err("Invalid libc base address: {:#x}".format(args.set))
                return
            GefUtil.set_user_base("libc", args.set)

        if args.reset:
            GefUtil.set_user_base("libc", None)

        libc_base = GefUtil.get_user_base("libc")

        # auto estimation
        if not is_valid_addr(libc_base):
            Cache.reset_gef_caches(all=True) # get_process_maps may be caching old information

            libc_targets = "|".join([
                r"libc-2\.\d+\.so", r"libc\.so\.6(\.1)?", # glibc (libc.so.6.1 is for Alpha)
                r"libuClibc-[\d.]+\.so", r"libc\.so\.0", # uClibc
                r"libc\.so", r"ld-musl-[-\w]+\.so\.1", # musl (Alpine maps only ld-musl, which libc.musl links to)
            ])
            libc_base = ProcessMap.get_section_base_address_by_basename(libc_targets)
            if libc_base is None:
                gdb.set_convenience_variable("libc", None)
                err("Could not find the libc")
                if not args.quiet:
                    self.show_libc_assume_version()
                return

        # print
        self.quiet_print(titlify("libc info"))
        gdb.set_convenience_variable("libc", libc_base)
        self.quiet_print(f"$libc = {libc_base:#x}")

        if not args.quiet:
            self.libc_calc_hash(libc_base)
            self.show_libc_assume_version(libc_base)
        return


@register_command
class LdBaseCommand(GenericCommand):
    """Display ld base address."""

    _cmdline_ = "ld"
    _category_ = "02-b. Process Information - Base Address"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-s", "--set", metavar="ADDR", type=AddressUtil.parse_address,
                        help="set a user-specified base address.")
    parser.add_argument("-r", "--reset", action="store_true", help="reset the user-specified base address.")
    parser.add_argument("-q", "--quiet", action="store_true", help="quiet execution.")
    _syntax_ = parser.format_help()

    def ld_calc_hash(self, ld_base):
        ld = ProcessMap.process_lookup_address(ld_base)
        # the maps may be unavailable (e.g., context.disable_vmmap, or `remote get` fails)
        if ld is None:
            return
        data, real_ld_path = GefUtil.read_mapped_file(ld)
        if not data:
            return

        if is_remote_debug():
            gef_print("path:\t{:s}{:s}".format(ld.path, " (remote)"))
        else:
            gef_print("path:\t{:s}{:s}".format(ld.path, ""))
        if real_ld_path != ld.path:
            gef_print("path:\t{:s} (real)".format(real_ld_path))
        gef_print("sha512:\t{:s}".format(hashlib.sha512(data).hexdigest()))
        gef_print("sha256:\t{:s}".format(hashlib.sha256(data).hexdigest()))
        gef_print("sha1:\t{:s}".format(hashlib.sha1(data).hexdigest()))
        gef_print("md5:\t{:s}".format(hashlib.md5(data).hexdigest()))

        pos = re.search(b"ld.so [\x20-\x7e]+ version [\x20-\x7e]*", data)
        if pos:
            gef_print("ver:\t{:s}".format(String.bytes2str(pos.group(0))))
        return

    @staticmethod
    def get_ld_base():
        ld_targets = "|".join([
            r"ld-2\.\d+\.so", r"ld-linux[-.\w]*\.so\.\d+", # glibc
            r"ld(64)?-uClibc(-[\d.]+\.so|\.so\.\d+)", # uClibc
            r"ld-musl-[-\w]+\.so\.1", # musl
        ])
        ld_base = ProcessMap.get_section_base_address_by_basename(ld_targets)
        if ld_base is None:
            auxv = Auxv.get_auxiliary_values()
            if auxv and auxv.get("AT_BASE"):
                section = ProcessMap.process_lookup_address(auxv["AT_BASE"])
                # AT_BASE is the interpreter of any name (e.g., ld.so.1 of MIPS/PPC32, ld64.so.2 of PPC64, linker64,
                # and libc.so of musl), and 0 for static binaries
                if section and section.path:
                    ld_base = section.page_start
        return ld_base

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        # user-specified
        if args.set is not None:
            if not is_valid_addr(args.set):
                err("Invalid ld base address: {:#x}".format(args.set))
                return
            GefUtil.set_user_base("ld", args.set)

        if args.reset:
            GefUtil.set_user_base("ld", None)

        ld_base = GefUtil.get_user_base("ld")

        # auto estimation
        if not is_valid_addr(ld_base):
            Cache.reset_gef_caches(all=True) # get_process_maps may be caching old information
            ld_base = LdBaseCommand.get_ld_base()
            if ld_base is None:
                gdb.set_convenience_variable("ld", None)
                err("Could not find the ld")
                return

        # print
        self.quiet_print(titlify("ld info"))
        gdb.set_convenience_variable("ld", ld_base)
        self.quiet_print(f"$ld = {ld_base:#x}")

        if not args.quiet:
            self.ld_calc_hash(ld_base)
        return


@register_command
class TlsCommand(GenericCommand, BufferingOutput):
    """Display TLS base address. Requires glibc."""

    _cmdline_ = "tls"
    _category_ = "02-b. Process Information - Base Address"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", "--all", action="store_true", help="show all TLS address.")
    parser.add_argument("-i", "--thread-id", type=AddressUtil.parse_address, help="show specific TLS address.")
    parser.add_argument("-s", "--symbol-hint", action="store_true", help="show hints if symbol is available (x64/x86 only).")
    parser.add_argument("-v", "--verbose", action="count", default=1, help="show more entries (+16).")
    parser.add_argument("-V", "--more-verbose", action="count", default=0, help="show more entries (+256).")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -vvv  # repeat `-v` to display more lines",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Under qemu-user, multi-threaded mips/mipsn32/mips64/m68k targets may produce unreliable TLS/heap results",
        "because ExecAsm/ExecSyscall can fail after thread switches.",
    ])

    @staticmethod
    def get_direction():
        if is_x86() or is_sparc() or is_s390x():
            direction = -1
        else:
            direction = 1
        return direction

    def get_specific_tls(self, thread):
        with ContextManager.selected_thread():
            try:
                thread.switch()
                tls = runtime.current_arch.get_tls()
            except Exception:
                tls = None
        return tls

    def print_all_tls(self):
        threads = gdb.selected_inferior().threads()
        threads = sorted(threads, key=lambda th: th.num)

        if not threads:
            err("No thread is detected")
            return

        with ContextManager.selected_thread():
            for thread in threads:
                msg = "Thread Id:{:d}".format(thread.num)
                try:
                    thread.switch()
                except (gdb.error, RuntimeError):
                    msg += " - Failed to switch to this thread"
                    gef_print(msg)
                    continue
                try:
                    tls = runtime.current_arch.get_tls()
                except Exception:
                    tls = None
                if tls is None:
                    msg += " - Failed to get TLS address"
                else:
                    msg += " - {:#x}".format(tls)
                gef_print(msg)
        return

    def get_varnames(self):
        tp = GefUtil.cached_lookup_type("tcbhead_t")
        if tp is None:
            return ""

        aligned_members = []
        for name, field in tp.items():
            if field.bitpos % 8:
                continue
            if (field.bitpos // 8) % runtime.current_arch.ptrsize:
                continue
            aligned_members.append([(field.bitpos // 8) // runtime.current_arch.ptrsize, name])

        args_string = " ".join(["-t {:d} {:s}".format(i, n) for i, n in aligned_members])
        return args_string

    def dump_tls(self, tls):
        self.out.append("$tls = {:#x}".format(tls))
        gdb.execute("p $tls = {:#x}".format(tls), to_string=True)

        n_entries = (16 * self.args.verbose) + (256 * self.args.more_verbose)

        self.out.append(titlify("TLS-{:#x}".format(runtime.current_arch.ptrsize * n_entries)))
        r = gdb.execute("dereference $tls-{:#x} {:d} --no-pager".format(
            runtime.current_arch.ptrsize * n_entries, n_entries,
        ), to_string=True)
        self.out.extend(r.rstrip().splitlines())

        self.out.append(titlify("TLS"))
        if self.args.symbol_hint and is_x86():
            args_string = self.get_varnames()
            r = gdb.execute("dereference $tls {:d} --no-pager {}".format(n_entries, args_string), to_string=True)
        else:
            r = gdb.execute("dereference $tls {:d} --no-pager".format(n_entries), to_string=True)
        self.out.extend(r.rstrip().splitlines())
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        if not runtime.current_arch.tls_supported:
            warn("This command is not supported on this architecture")
            return

        if args.all:
            self.print_all_tls()
            return

        if args.thread_id is not None:
            threads = gdb.selected_inferior().threads()
            threads = [th for th in threads if th.num == args.thread_id]
            if len(threads) != 1:
                err("Could not find the target thread")
                return
            tls = self.get_specific_tls(threads[0])
        else:
            # e.g., ExecAsm cannot run on a core file
            try:
                tls = runtime.current_arch.get_tls()
            except Exception:
                tls = None
        if tls is None:
            err("Failed to get TLS address")
            return

        if not is_valid_addr(tls):
            err("Cannot access memory at address {:#x}".format(tls))
            return

        self.out = []
        self.dump_tls(tls)
        self.print_output(check_terminal_size=True)
        return



@register_command
class FsbaseCommand(GenericCommand):
    """Display fsbase address."""

    _cmdline_ = "fsbase"
    _category_ = "02-b. Process Information - Base Address"
    _aliases_ = ["fs"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        'This command overwrites original "fs (=tui focus)" command.',
    ])

    @parse_args
    @only_if_gdb_running
    @only_if_specific_arch(arch=("x86_32", "x86_64"))
    @exclude_specific_gdb_mode(mode=("qiling", "kgdb"))
    def do_invoke(self, args):
        fsbase = runtime.current_arch.get_fs()
        if fsbase is not None:
            gef_print("$fs_base: {:#x}".format(fsbase))
        else:
            err("Failed to get FS base address from this target")
        return


@register_command
class GsbaseCommand(GenericCommand):
    """Display gsbase address."""

    _cmdline_ = "gsbase"
    _category_ = "02-b. Process Information - Base Address"
    _aliases_ = ["gs"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qiling", "kgdb"))
    @only_if_specific_arch(arch=("x86_32", "x86_64"))
    def do_invoke(self, args):
        gsbase = runtime.current_arch.get_gs()
        if gsbase is not None:
            gef_print("$gs_base: {:#x}".format(gsbase))
        else:
            err("Failed to get GS base address from this target")
        return
