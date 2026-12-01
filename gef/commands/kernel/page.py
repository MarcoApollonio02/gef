"""Kernel page, address translation, and page-cache commands."""
import argparse
import contextlib
import os
import re
import sys

import gdb

from gef.commands.base import (
    BufferingOutput,
    GenericCommand,
    only_if_gdb_running,
    only_if_in_kernel,
    only_if_in_kernel_or_kpti_disabled,
    only_if_specific_arch,
    only_if_specific_gdb_mode,
    parse_args,
    register_command,
)
from gef.core import runtime
from gef.core.address import AddressUtil
from gef.core.cache import Cache
from gef.core.color import Color, err, gef_print, info, titlify, warn
from gef.core.config import Config
from gef.core.display import ProgressBar
from gef.core.instruction import Disasm
from gef.core.kernel import (
    AddrMap,
    Kernel,
    KernelListHead,
    KernelPage,
    KernelRadixTree,
    KernelXArray,
    Ksym,
    SecureMemory,
)
from gef.core.memory import (
    hexdump,
    is_valid_addr,
    read_int8_from_memory,
    read_int16_from_memory,
    read_int32_from_memory,
    read_int64_from_memory,
    read_int_from_memory,
    read_memory,
)
from gef.core.pagewalk import KernelAddressHeuristicFinder, KernelAddressHeuristicFinderUtil
from gef.core.process import (
    get_pagesize,
    get_pagesize_mask_low,
    is_64bit,
    is_arm,
    is_arm32,
    is_arm64,
    is_kdb,
    is_kgdb,
    is_qemu_system,
    is_s390x,
    is_x86,
    is_x86_32,
    is_x86_64,
)
from gef.core.qemu import read_physmem
from gef.core.registers import get_register
from gef.core.symbols import ModuleLoader
from gef.core.utils import GefUtil, align, align_to_ptrsize


@register_command
class XphysAddrCommand(GenericCommand):
    """Dump physical memory taking into account ROM mapping."""

    _cmdline_ = "xp"
    _category_ = "06-d. Qemu-system/KGDB Cooperation - Virt/Phys/Page"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("format", metavar="/FMT", help="specified output format.")
    parser.add_argument("location", metavar="ADDRESS", type=AddressUtil.parse_address, help="dump target address.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} /16xg 0x11223344",
    ]).format(_cmdline_)

    @staticmethod
    @ModuleLoader.load_capstone
    def print_fmt_i(target, data, count):
        if count <= 0 or not data:
            return ""
        # e.g., LoongArch needs capstone v6.x~
        if not runtime.current_arch.capstone_support:
            err("capstone does not support {:s}".format(runtime.current_arch.arch))
            return ""

        kwargs = {}
        kwargs["code"] = data.hex()
        if is_x86_32():
            kwargs["arch"] = "X86"
            kwargs["mode"] = "32"
        elif is_x86_64():
            kwargs["arch"] = "X86"
            kwargs["mode"] = "64"
        elif is_arm32():
            kwargs["arch"] = "ARM"
            if target & 1:
                kwargs["mode"] = "THUMB"
                target -= 1
            else:
                kwargs["mode"] = "ARM"
        elif is_arm64():
            kwargs["arch"] = "ARM64"
            kwargs["mode"] = "ARM"
        if is_x86() and is_qemu_system():
            cr0 = get_register("$cr0", use_monitor=True)
            if cr0 is not None and cr0 & 1 == 0:
                kwargs["mode"] = "16"

        out = []
        try:
            for insn in Disasm.capstone_disassemble(target, count, **kwargs):
                if not insn.opcodes:
                    break
                msg = "    {:s}".format(insn.colored_text(12, highlight=False))
                out.append(msg)
        except gdb.error:
            pass
        out = "\n".join(out)
        return out

    @staticmethod
    def parse_type_unit_count(fmt):
        m = re.fullmatch(r"/(\d*)([xibhwg]*)", fmt)
        if not m:
            return None

        dump_type = "x"
        dump_unit = runtime.current_arch.ptrsize
        dump_count = 1

        if m.group(1):
            dump_count = int(m.group(1))

        for c in m.group(2):
            if c in ["x", "i"]:
                dump_type = c
            elif c in ["b", "h", "w", "g"]:
                dump_unit = {"b": 1, "h": 2, "w": 4, "g": 8}[c]
            else:
                err("Unsupported format: {}".format(c))
                return None
        return dump_type, dump_unit, dump_count

    @staticmethod
    def fix_size_and_target(dump_type, dump_unit, dump_count, target):
        if dump_type == "x":
            dump_size = dump_count * dump_unit
            return dump_size, target

        if dump_type == "i":
            if is_x86():
                dump_size = dump_count * 15
                return dump_size, target

            if target & 1: # fix thumb2
                if is_arm32():
                    target -= 1
                else:
                    err("Unsupported odd address: {:#x}".format(target))
                    return None
            # s390x opcode is at most 6byte
            if is_s390x():
                dump_size = dump_count * 6
                return dump_size, target
            # ARM opcode is at most 4byte
            dump_size = dump_count * 4
            return dump_size, target

        return None

    @staticmethod
    def read_instruction_memory(target, size):
        if size == 0:
            return b""

        data = bytearray()
        while len(data) < size:
            address = target + len(data)
            read_size = min(size - len(data), get_pagesize() - (address & get_pagesize_mask_low()))
            while read_size:
                chunk = read_physmem(address, read_size)
                if chunk:
                    break
                read_size //= 2
            if not read_size:
                break
            data += chunk
        if data:
            return bytes(data)
        return None

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    def do_invoke(self, args):
        # arg parse
        ret = XphysAddrCommand.parse_type_unit_count(args.format)
        if ret is None:
            self.usage()
            return
        dump_type, dump_unit, dump_count = ret

        # fix for size and target (when thumb2)
        ret = XphysAddrCommand.fix_size_and_target(dump_type, dump_unit, dump_count, args.location)
        if ret is None:
            return
        dump_size, target = ret

        # the physical read of qemu-system silently answers 0 at the secure memory, which only xsm can read
        if is_qemu_system() and (is_arm32() or is_arm64()):
            if SecureMemory.contains(args.location):
                info("Redirect to xsm command")
                gdb.execute("xsm {:s} --phys {:#x}".format(args.format, args.location))
                return

        # read
        if dump_type == "i":
            data = XphysAddrCommand.read_instruction_memory(target, dump_size)
        else:
            data = read_physmem(target, dump_size)
        if data is None:
            err("Memory read error")
            return

        # print
        if dump_type == "x":
            out = hexdump(data, show_symbol=False, base=args.location, unit=dump_unit)
        elif dump_type == "i":
            out = XphysAddrCommand.print_fmt_i(args.location, data, dump_count)
        gef_print(out)
        return


@register_command
class Virt2PhysCommand(GenericCommand):
    """Translate from virtual address to physical address."""

    _cmdline_ = "v2p"
    _category_ = "06-d. Qemu-system/KGDB Cooperation - Virt/Phys/Page"
    _aliases_ = ["virt2phys"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-S", dest="force_secure", action="store_true",
                       help="ARMv7: use TTBRn_ELm_S to parse start. ARMv8: heuristic search the memory of qemu-system.")
    group.add_argument("-s", dest="force_normal", action="store_true",
                       help="ARMv7/v8: use TTBRn_ELm to parse start.")
    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the address of data to translate.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0xffffffff855041e0",
    ]).format(_cmdline_)

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    def do_invoke(self, args):
        # pagewalk supports KGDB only on x86 and ARM64, and x86_32 reads the physical memory through the given physmap
        # (or `mdp` of KDB)
        if is_kgdb():
            if is_x86_64() or is_arm64():
                pass
            elif is_x86_32():
                if not is_kdb() and not Config.get("gef.physmap_base_for_read_physmem_kgdb_work_around"):
                    err("Set gef.physmap_base_for_read_physmem_kgdb_work_around to read the physical memory")
                    return
            else:
                err("KGDB mode is supported only on x86 and ARM64")
                return

        force_secure = None
        if is_arm():
            if args.force_normal:
                force_secure = False
            elif args.force_secure:
                force_secure = True

        paddr = AddrMap.v2p(args.address, force_secure=force_secure)
        if paddr is None:
            err("Not mapped")
            return
        gef_print("Virt: {:#x} -> Phys: {:#x}".format(args.address, paddr))
        return


@register_command
class Phys2VirtCommand(GenericCommand):
    """Translate from physical address to virtual address."""

    _cmdline_ = "p2v"
    _category_ = "06-d. Qemu-system/KGDB Cooperation - Virt/Phys/Page"
    _aliases_ = ["phys2virt"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-S", dest="force_secure", action="store_true",
                       help="ARMv7: use TTBRn_ELm_S to parse start. ARMv8: heuristic search the memory of qemu-system.")
    group.add_argument("-s", dest="force_normal", action="store_true",
                       help="ARMv7/v8: use TTBRn_ELm to parse start.")
    # a physical address may exceed the width of a virtual address (e.g., PAE), so do not mask it
    parser.add_argument("address", metavar="ADDRESS", type=lambda x: AddressUtil.parse_address(x, signed=True),
                        help="the address of data to translate.")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="verbose output and a full alias walk in KGDB.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0x55041e0",
    ]).format(_cmdline_)

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    def do_invoke(self, args):
        # pagewalk supports KGDB only on x86 and ARM64, and x86_32 reads the physical memory through the given physmap
        # (or `mdp` of KDB)
        if is_kgdb():
            if is_x86_64() or is_arm64():
                pass
            elif is_x86_32():
                if not is_kdb() and not Config.get("gef.physmap_base_for_read_physmem_kgdb_work_around"):
                    err("Set gef.physmap_base_for_read_physmem_kgdb_work_around to read the physical memory")
                    return
            else:
                err("KGDB mode is supported only on x86 and ARM64")
                return

        force_secure = None
        if is_arm():
            if args.force_normal:
                force_secure = False
            elif args.force_secure:
                force_secure = True

        mappings = AddrMap.p2v_mappings(args.address, force_secure=force_secure, verbose=args.verbose)

        if args.verbose:
            for result in mappings:
                info("p2v: {:#x} -> {:#x}".format(args.address, result[0]))

        if mappings and mappings[0][1].flags.startswith("KGDB "):
            info("KGDB: showing the kernel image and linear-map aliases")
        if args.verbose:
            loop_max = len(mappings)
        else:
            loop_max = min(len(mappings), 10)

        if loop_max == 0:
            gef_print("Not mapped as virt")
        else:
            for i in range(loop_max):
                vaddr, entry = mappings[i]
                permission = entry.permission
                if entry.flags.startswith("KGDB "):
                    permission = "???"
                gef_print("Phys: {:#x} -> Virt: {:#x} [{!s}]".format(args.address, vaddr, permission))
            gef_print("Total {:d} results are found".format(len(mappings)))
        return


@register_command
class PageCommand(GenericCommand):
    """The base command to convert between virtual addresses, physical addresses, and page addresses."""

    _cmdline_ = "page"
    _category_ = "06-d. Qemu-system/KGDB Cooperation - Virt/Phys/Page"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    if (sys.version_info.major, sys.version_info.minor) >= (3, 7):
        subparsers = parser.add_subparsers(title="command", required=False)
    else:
        subparsers = parser.add_subparsers(title="command")
    subparsers.add_parser("to_virt")
    subparsers.add_parser("to_phys")
    subparsers.add_parser("from_virt")
    subparsers.add_parser("from_phys")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "These conversions do not verify RAM presence or the memory hotplug state.",
        "",
        "Simplified page structure:",
        "",
        "[x86_64 / CONFIG_SPARSEMEM_VMEMMAP]",
        "VMEMMAP_START--------->+-struct page[]-+",
        "                       | pfn#0 page    | --> physmem 0x0",
        "                       +---------------+",
        "                       | pfn#1 page    | --> physmem 0x1000",
        "                       +---------------+",
        "                       | ...           |",
        "                       +---------------+",
        "                       | pfn#N page    | --> ...",
        "                       +---------------+",
        "",
        "",
        "[arm64 / CONFIG_SPARSEMEM_VMEMMAP]",
        "* This pattern uses `VMEMMAP_START`, but it needs `memstart_pfn` adjustment.",
        "vmemmap--------------->+-struct page[]-----------+",
        "                       | pfn#0 page              | --> physmem 0x0",
        "                       +-------------------------+",
        "                       | ...                     | --> ...",
        "VMEMMAP_START--------->+-------------------------+",
        "                       | pfn#memstart_pfn   page | --> physmem memstart_addr",
        "                       +-------------------------+",
        "                       | pfn#memstart_pfn+1 page | --> physmem memstart_addr+0x1000",
        "                       +-------------------------+",
        "                       | ...                     |",
        "                       +-------------------------+",
        "                       | pfn#memstart_pfn+N page | --> ...",
        "                       +-------------------------+",
        "",
        "",
        "[x86_32 / CONFIG_FLATMEM]",
        "mem_map--------------->+-struct page[]-+",
        "                       | pfn#0 page    | --> physmem 0x0",
        "                       +---------------+",
        "                       | pfn#1 page    | --> physmem 0x1000",
        "                       +---------------+",
        "                       | ...           |",
        "                       +---------------+",
        "                       | pfn#N page    | --> ...",
        "                       +---------------+",
        "",
        "",
        "[arm32 / CONFIG_FLATMEM]",
        "* `mem_map` starts at pfn#PHYS_PFN_OFFSET, not pfn#0.",
        "mem_map--------------->+-struct page[]--------------+",
        "                       | pfn#PHYS_PFN_OFFSET   page | --> physmem PHYS_OFFSET",
        "                       +----------------------------+",
        "                       | pfn#PHYS_PFN_OFFSET+1 page | --> physmem PHYS_OFFSET+0x1000",
        "                       +----------------------------+",
        "                       | ...                        |",
        "                       +----------------------------+",
        "                       | pfn#PHYS_PFN_OFFSET+N page | --> ...",
        "                       +----------------------------+",
        "",
        "",
        "[x86_32 / arm32 / arm64 / CONFIG_SPARSEMEM]",
        "* This pattern uses `mem_section[]`, i.e. multiple section-specific mem_maps.",
        "* `section_id` can be obtained from `page->flags`.",
        "* `section_mem_map` is encoded and used to locate the page descriptor array.",
        "+-------------------------------------------------------------------------------------------+",
        "|                                                                                           |",
        "|  +-struct mem_section[]-+                                                                 |",
        "|  | section_mem_map      |     +-->+-struct page[]----------------+                        |",
        "|  +----------------------+     |   | pfn#section_start_pfn   page | --> physmem ...        |",
        "+->| section_mem_map      |-----+   |  flags                       | --> section_id (=idx)--+",
        "   +----------------------+         +------------------------------+",
        "   | ...                  |         | pfn#section_start_pfn+1 page | --> physmem ...",
        "   +----------------------+         |  flags                       |",
        "   | section_mem_map      |         +------------------------------+",
        "   +----------------------+         | ...                          |",
        "                                    +------------------------------+",
        "                                    | pfn#section_start_pfn+N page | --> ...",
        "                                    |  flags                       |",
        "                                    +------------------------------+",
        "",
        "* CONFIG_SPARSEMEM_EXTREME is supported on arm64.",
    ])

    def __init__(self, *args, **kwargs):
        prefix = kwargs.get("prefix", True)
        complete = kwargs.get("complete", gdb.COMPLETE_NONE)
        super().__init__(prefix=prefix, complete=complete)
        return

    def prepare(self, rescan):
        # the page array is resolved from the constants (e.g., vmemmap_base) and the slab pages cached for the session
        if rescan:
            Cache.reset_gef_caches(all=True)
        resolver = Kernel.page()
        info("Wait for memory scan")
        if not resolver.initialize():
            for printer, line in Kernel.export_meta(self, resolver.meta):
                printer(line)
            err("Failed to initialize")
            return None
        return resolver

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_64", "x86_32", "ARM64", "ARM32", "RISCV64", "RISCV32", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel
    def do_invoke(self, args):
        self.usage(simple=True)
        return


@register_command
class PageToVirtCommand(PageCommand, BufferingOutput):
    """Resolve virtual addresses mapped to the page."""

    _cmdline_ = "page to_virt"
    _category_ = "06-d. Qemu-system/KGDB Cooperation - Virt/Phys/Page"
    _aliases_ = ["page2virt"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("page", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the page address to translate.")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cache.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "One page may correspond to multiple virtual addresses.",
        "In x86_64/AArch64 KGDB, known linear-map and kernel-image aliases are preferred. Use p2v -v for a full walk.",
    ])

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_64", "x86_32", "ARM64", "ARM32", "RISCV64", "RISCV32", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel
    def do_invoke(self, args):
        resolver = self.prepare(args.rescan)
        if resolver is None:
            return

        self.out = ["Page descriptor validity (RAM holes and hotplug state) is not verified."]

        paddr = resolver.page2phys(args.page)
        if paddr is None:
            err("Failed to resolve phys")
            return
        # A page may be associated with multiple virtual addresses.
        vaddrs = resolver.page2virt(args.page)
        if not vaddrs:
            err("Failed to resolve virt")
            return
        for vaddr in vaddrs:
            self.out.append("Page: {:#x} -> Virt: {:#x}".format(args.page, vaddr))

        self.print_output(check_terminal_size=True)
        return


@register_command
class PageFromVirtCommand(PageCommand, BufferingOutput):
    """Resolve the struct page for a virtual address."""

    _cmdline_ = "page from_virt"
    _category_ = "06-d. Qemu-system/KGDB Cooperation - Virt/Phys/Page"
    _aliases_ = ["virt2page"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("virt", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the virtual address to translate.")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cache.")
    _syntax_ = parser.format_help()

    _note_ = None

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_64", "x86_32", "ARM64", "ARM32", "RISCV64", "RISCV32", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel
    def do_invoke(self, args):
        resolver = self.prepare(args.rescan)
        if resolver is None:
            return

        self.out = ["Page descriptor validity (RAM holes and hotplug state) is not verified."]

        vaddr = args.virt
        if vaddr & ((1 << resolver.PAGE_SHIFT) - 1):
            warn("The address must be page aligned, round down and then calculate")
            vaddr &= -(1 << resolver.PAGE_SHIFT)

        paddr = AddrMap.v2p(vaddr)
        if paddr is None:
            err("Failed to resolve phys")
            return
        page = resolver.virt2page(vaddr)
        if page is None:
            err("Failed to resolve page")
            return
        self.out.append("Virt: {:#x} -> Page: {:#x}".format(vaddr, page))

        self.print_output(check_terminal_size=True)
        return


@register_command
class PageToPhysCommand(PageCommand, BufferingOutput):
    """Resolve the physical address for a struct page."""

    _cmdline_ = "page to_phys"
    _category_ = "06-d. Qemu-system/KGDB Cooperation - Virt/Phys/Page"
    _aliases_ = ["page2phys"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("page", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the page address to translate.")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cache.")
    _syntax_ = parser.format_help()

    _note_ = None

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_64", "x86_32", "ARM64", "ARM32", "RISCV64", "RISCV32", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel
    def do_invoke(self, args):
        resolver = self.prepare(args.rescan)
        if resolver is None:
            return

        self.out = ["Page descriptor validity (RAM holes and hotplug state) is not verified."]

        paddr = resolver.page2phys(args.page)
        if paddr is None:
            err("Failed to resolve phys")
            return
        self.out.append("Page: {:#x} -> Phys: {:#x}".format(args.page, paddr))

        self.print_output(check_terminal_size=True)
        return


@register_command
class PhysToPageCommand(PageCommand, BufferingOutput):
    """Resolve the struct page for a physical address."""

    _cmdline_ = "page from_phys"
    _category_ = "06-d. Qemu-system/KGDB Cooperation - Virt/Phys/Page"
    _aliases_ = ["phys2page"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    # a physical address may exceed the width of a virtual address (e.g., PAE), so do not mask it
    parser.add_argument("phys", metavar="ADDRESS", type=lambda x: AddressUtil.parse_address(x, signed=True),
                        help="the physical address to translate.")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cache.")
    _syntax_ = parser.format_help()

    _note_ = None

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_64", "x86_32", "ARM64", "ARM32", "RISCV64", "RISCV32", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel
    def do_invoke(self, args):
        resolver = self.prepare(args.rescan)
        if resolver is None:
            return

        self.out = ["Page descriptor validity (RAM holes and hotplug state) is not verified."]

        paddr = args.phys
        if paddr & ((1 << resolver.PAGE_SHIFT) - 1):
            warn("The address must be page aligned, round down and then calculate")
            paddr &= -(1 << resolver.PAGE_SHIFT)

        page = resolver.phys2page(paddr)
        if page is None:
            err("Failed to resolve page")
            return
        self.out.append("Phys: {:#x} -> Page: {:#x}".format(paddr, page))

        self.print_output(check_terminal_size=True)
        return


@register_command
class SlabVirtualCommand(GenericCommand):
    """Convert between slab-virtual addresses and page addresses."""

    _cmdline_ = "slab-virtual"
    _category_ = "06-d. Qemu-system/KGDB Cooperation - Virt/Phys/Page"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    modes = ["to_virt", "to_page", "from_virt", "from_page"]
    parser.add_argument("mode", choices=modes, nargs="?", help="conversion mode.")
    parser.add_argument("address", metavar="ADDRESS", nargs="?", type=AddressUtil.parse_address,
                        help="the address to convert.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cache.")
    parser.add_argument("-q", "--quiet", action="store_true", help="quiet execution.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "This command works only in CONFIG_SLAB_VIRTUAL=y (implemented at https://github.com/thejh/linux).",
        "Used in the Google Kernel CTF mitigation instance.",
        "",
        "CONFIG_SLAB_VIRTUAL=n (normal kernel):",
        "  Both `struct slab` and `struct page` directly manage physmap area.",
        "",
        "  [physmap area]",
        "                     +------------+",
        "                     | virt       | <-- size: 0x1000",
        "                     +------------+",
        "                     | ...        |",
        "                     +------------+",
        "  [vmemmap area]",
        "                     +------------+",
        "                     | page/slab  | <-- size: sizeof(page) or sizeof(slab)",
        "                     +------------+",
        "                     | ...        |",
        "                     +------------+",
        "",
        "CONFIG_SLAB_VIRTUAL=y (mitigated kernel):",
        "  `struct slab` no longer manages physmap area. Instead, `struct slab` manages the slab_data area.",
        "",
        "  [physmap area]",
        "                     +------------+",
        "                     | virt       | <-- size: 0x1000",
        "                     +------------+",
        "                     | ...        |",
        "                     +------------+",
        "  [vmemmap area]",
        "                     +------------+",
        "                     | page       | <-- size: sizeof(page)",
        "                     +------------+",
        "                     | ...        |",
        "                     +------------+",
        "  [slab_meta area]",
        "           ^         +------------+ SLAB_BASE_ADDR (=0xfffffe8000000000)",
        "           |         | slab       |",
        "           |         +------------+",
        "    SLAB_META_SIZE   | slab       | <-- meta entry size: STRUCT_SLAB_SIZE               # v6.1~v6.1.55",
        "           |         +------------+                      or sizeof(struct slab)         # v6.1.56~v6.5, v6.12~",
        "           |         | ...        |                      or sizeof(struct virtual_slab) # v6.6~v6.11",
        "           v         +------------+ ",
        "  [slab_data area]",
        "                     +------------+ SLAB_DATA_BASE_ADDR (=0xfffffe8800000000, or 0xfffffe8600000000 on v6.1~v6.1.55)",
        "                     | virt       | <-- the index of v6.1~v6.1.55 is counted from SLAB_BASE_ADDR",
        "                     +------------+",
        "                     | virt       | <-- size: 0x1000",
        "                     +------------+",
        "                     | ...        |",
        "                     +------------+ SLAB_END_ADDR (=0xffffff0000000000)",
    ])

    def print_messages(self, messages):
        # the errors and warnings of the conversion are shown even with --quiet
        for level, message in messages:
            if level == "err":
                err(message)
            elif level == "warn":
                warn(message)
            else:
                self.quiet_info(message)
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system",))
    @only_if_specific_arch(arch=("x86_64",))
    @only_if_in_kernel
    def do_invoke(self, args):
        if not args.meta and (args.mode is None or args.address is None):
            err("mode and ADDRESS are needed")
            return

        kversion = Kernel.version()
        if kversion is None:
            err("Could not find Linux kernel")
            return False
        if kversion < "6.1":
            err("Unsupported before v6.1")
            return False

        # detect CONFIG_SLAB_VIRTUAL=y without `slub-dump`
        if KernelAddressHeuristicFinder.get_slub_tlbflush_queue() is None:
            err("CONFIG_SLAB_VIRTUAL=n is NOT supported")
            return

        self.kslabv = Kernel.slab_virtual()
        if args.rescan:
            Cache.clear_cache_for(self.kslabv.initialize)

        ret = self.kslabv.initialize()
        if args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kslabv.meta):
                func(line)
        if not ret:
            err("Failed to initialize")
            return

        if ret and not args.meta:
            self.quiet_info("layout: " + self.kslabv.layout_source)

        if args.meta:
            return

        out = []
        if args.mode == "to_virt":
            data, messages = self.kslabv.slab_to_virt(args.address)
            self.print_messages(messages)
            if data is None:
                err("Failed to resolve")
                return
            out.append("Slab: {:#x} -> Virt: {:#x}".format(args.address, data))
        elif args.mode == "to_page":
            page, messages = self.kslabv.slab_to_page(args.address)
            self.print_messages(messages)
            if page is None:
                err("Failed to resolve")
                return
            out.append("Slab: {:#x} -> Page: {:#x}".format(args.address, page))
        elif args.mode == "from_virt":
            slab, messages = self.kslabv.virt_to_slab(args.address)
            self.print_messages(messages)
            if slab is None:
                err("Failed to resolve")
                return
            out.append("Virt: {:#x} -> Slab: {:#x}".format(args.address, slab))
        elif args.mode == "from_page":
            slab, messages = self.kslabv.page_to_slab(
                args.address, progress=lambda slabs: ProgressBar(slabs, disable=self.args.quiet),
            )
            self.print_messages(messages)
            if slab is None:
                err("Failed to resolve")
                return
            out.append("Page: {:#x} -> Slab: {:#x}".format(args.address, slab))
        gef_print("\n".join(out))
        return


@register_command
class PageInfoCommand(GenericCommand):
    """Dump struct page flags and page_type."""

    _cmdline_ = "pageinfo"
    _category_ = "06-d. Qemu-system/KGDB Cooperation - Virt/Phys/Page"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-p", "--page", type=AddressUtil.parse_address, help="page address to dump.")
    group.add_argument("virt", metavar="VIRT", nargs="?", type=AddressUtil.parse_address, help="virtual address to dump.")
    _syntax_ = parser.format_help()

    def dump_page_info(self, page_addr, virt_addr, user_virt_addr):
        page_info = KernelPage.get_page_info(page_addr)
        if page_info is None:
            err("Failed to resolve compound head page")
            return
        info_page_addr = page_info["head_page"]
        is_tailpage = page_info["is_tailpage"]
        flags = page_info["flags"]
        slot6_raw = page_info["slot6_raw"]
        slot6_kind = page_info["slot6_kind"]
        mapcount_raw = page_info["mapcount_raw"]
        entire_mapcount = page_info["entire_mapcount"]
        userspace_mapcount = page_info["userspace_mapcount"]
        refcount = page_info["refcount"]
        buddy_free = page_info["in_buddy_list"]

        if user_virt_addr is not None:
            gef_print("Virt            : {:s}".format(
                Color.boldify(AddressUtil.format_address(user_virt_addr)),
            ))
        gef_print("Page            : {:s}".format(AddressUtil.format_address(page_addr)))
        if virt_addr is None:
            gef_print("Direct-map virt : unresolved")
        elif virt_addr is False:
            gef_print("Direct-map virt : none (e.g., HighMem)")
        else:
            gef_print("Direct-map virt : {:s}".format(
                Color.boldify(AddressUtil.format_address(virt_addr)),
            ))

        gef_print("flags           : {:s} ({:s})".format(
            AddressUtil.format_address(flags), KernelPage.get_flags_str(flags),
        ))
        gef_print("is_tailpage     : {}".format(is_tailpage))
        if is_tailpage:
            gef_print("head_page       : {:s}".format(AddressUtil.format_address(info_page_addr)))

        gef_print("slot6_kind      : {:s}".format(slot6_kind))
        if slot6_kind == "type":
            gef_print("  page_type          : {:#x} ({:s})".format(
                slot6_raw & 0xffffffff,
                KernelPage.get_pagetype_str(slot6_raw),
            ))
        elif slot6_kind == "mapcount":
            gef_print("  mapcountraw        : {:#x}".format(mapcount_raw & 0xffffffff))
        if userspace_mapcount is None:
            gef_print("  userspace_mapped   : N/A")
            gef_print("  userspace_mapcount : N/A")
        else:
            if entire_mapcount is not None:
                gef_print("  entire_mapcount    : {:#x}".format(entire_mapcount))
            gef_print("  userspace_mapped   : {}".format(userspace_mapcount > 0))
            gef_print("  userspace_mapcount : {:#x}".format(userspace_mapcount))

        gef_print("in_buddy_list   : {}".format(buddy_free))
        if not buddy_free:
            gef_print("  free_status        : unknown (PCP free pages are not checked)")
        gef_print("refcount        : {:#x}".format(refcount))
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system",))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel
    def do_invoke(self, args):
        if KernelPage.get_page_layout() is None:
            err("Could not find Linux kernel")
            return

        resolver = Kernel.page()
        if not resolver.initialize():
            for printer, line in Kernel.export_meta(self, resolver.meta):
                printer(line)
            err("Failed to initialize")
            return

        if args.virt is not None:
            # auxv tells no page size in the kernel (e.g., 16KB of LoongArch)
            user_virt_addr = args.virt & -(1 << resolver.PAGE_SHIFT)
            page_addr = Kernel.virt2page(user_virt_addr)
            if page_addr is None:
                err("Invalid virt address")
                return
        else:
            user_virt_addr = None
            page_addr = args.page

        if not is_valid_addr(page_addr):
            err("Invalid page address")
            return

        # the descriptor is still worth dumping without its virtual address (e.g., HighMem, incomplete dumps)
        phys = resolver.page2phys(page_addr)
        page_offset = KernelAddressHeuristicFinder.get_PAGE_OFFSET()
        page_offset_end = KernelAddressHeuristicFinder.get_PAGE_OFFSET_END()
        if phys is None or page_offset is None or page_offset_end is None:
            virt_addr = Kernel.page2virt(page_addr)
        else:
            # the direct map is in [PAGE_OFFSET, PAGE_OFFSET_END), unlike vmalloc, pkmap, modules or kimage aliases
            virt_addr = False
            for virt in AddrMap.p2v(phys):
                if page_offset <= virt < page_offset_end:
                    virt_addr = virt
                    break
        self.dump_page_info(page_addr, virt_addr, user_virt_addr)
        return


@register_command
class HighMemDumpCommand(GenericCommand, BufferingOutput):
    """Dump HighMem mappings made by kmap()."""

    _cmdline_ = "highmem-dump"
    _category_ = "06-d. Qemu-system/KGDB Cooperation - Virt/Phys/Page"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-s", "--sort-by-virt", action="store_true", help="sort by virtual address.")
    group.add_argument("-S", "--sort-by-page", action="store_true", help="sort by page address.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "This command dumps page_address_htable, which exists only if CONFIG_HIGHMEM=y.",
        "It has the mappings made by kmap(), but not the ones made by kmap_atomic(), kmap_local_page() and vmap().",
    ])

    PA_HASH_ORDER = 7

    def dump_entry(self, page, virt):
        heap_page_address_color = Config.get("theme.heap_page_address")
        virt_str = Color.colorify_hex(virt, heap_page_address_color)
        self.out.append("page:{:#010x}  virt:{:s}".format(page, virt_str))
        return

    def parse_slot(self, index, page_slot):
        # struct page_address_map {
        #     struct page *page;
        #     void *virtual;
        #     struct list_head list;
        # };
        entries = []
        if read_int_from_memory(page_slot, safe=True) is None:
            return entries, "slot[{:d}] @ {:#x} is unreadable".format(index, page_slot)
        lh = KernelListHead(page_slot, runtime.current_arch.ptrsize * 2)
        for current in lh.iter_entries():
            page = read_int_from_memory(current, safe=True)
            virt = read_int_from_memory(current + runtime.current_arch.ptrsize, safe=True)
            if page is None or virt is None:
                return entries, "slot[{:d}]: page_address_map {:#x} is unreadable".format(index, current)
            entries.append((page, virt))
        if lh.broken:
            return entries, "slot[{:d}]: the list is broken at {:#x} ({:s})".format(index, lh.broken_at, lh.broken_reason)
        return entries, None

    def dump_table(self, page_address_htable, sizeof_page_address_slot):
        slots = []
        for i in range(2 ** self.PA_HASH_ORDER):
            page_slot = page_address_htable + sizeof_page_address_slot * i
            entries, error = self.parse_slot(i, page_slot)
            if entries or error:
                slots.append((i, page_slot, entries, error))

        if self.args.sort_by_page or self.args.sort_by_virt:
            entries = [entry for _i, _page_slot, slot_entries, _error in slots for entry in slot_entries]
            if self.args.sort_by_virt:
                entries = sorted(entries, key=lambda x: x[1])
            else:
                entries = sorted(entries)
            for page, virt in entries:
                self.dump_entry(page, virt)
            for _i, _page_slot, _entries, error in slots:
                if error:
                    self.warn_add_out("Incomplete: {:s}".format(error))
        else:
            for i, page_slot, entries, error in slots:
                self.quiet_add_out(titlify("slot[{:d}] @ {:#x}".format(i, page_slot)))
                for page, virt in entries:
                    self.dump_entry(page, virt)
                if error:
                    self.warn_add_out("Incomplete: {:s}".format(error))

        if not slots:
            self.info_add_out("No kmap() mappings were found (kmap_atomic() and kmap_local_page() ones are not in this table)")
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system",))
    @only_if_specific_arch(arch=("x86_32", "ARM32"))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        self.quiet_info("Wait for memory scan")

        page_address_htable = KernelAddressHeuristicFinder.get_page_address_htable()
        if page_address_htable is None:
            consts = KernelAddressHeuristicFinder.consts()
            if consts and Ksym.get_kallsyms() and not consts.CONFIG_HIGHMEM:
                info("CONFIG_HIGHMEM is not set, so there is no page_address_htable")
            else:
                err("Could not find page_address_htable")
            return
        self.quiet_info("page_address_htable: {:#x}".format(page_address_htable))

        # it depends on CONFIG_SMP, the L1 cache line size and the lock debugging
        sizeof_page_address_slot = GefUtil.sizeof("page_address_slot")
        if sizeof_page_address_slot is None:
            sizeof_page_address_slot = KernelAddressHeuristicFinderUtil.get_list_head_array_stride(
                page_address_htable, 2 ** self.PA_HASH_ORDER,
            )
            if sizeof_page_address_slot is None:
                err("Could not determine sizeof(page_address_slot)")
                return
        self.quiet_info("sizeof(page_address_slot): {:#x}".format(sizeof_page_address_slot))

        self.out = []
        self.dump_table(page_address_htable, sizeof_page_address_slot)
        self.print_output(check_terminal_size=True)
        return


@register_command
class KernelPageCacheCommand(GenericCommand, BufferingOutput):
    """Dump the cached contents of a file from its inode."""

    _cmdline_ = "kpagecache"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("inode", metavar="INODE", type=AddressUtil.parse_address, help="the address of struct inode.")
    parser.add_argument("-o", "--output", metavar="FILE", help="save cached bytes to this file on the GDB host.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-d", "--dump", action="store_true", help="also show the cached bytes as an xxd dump.")
    group.add_argument("-t", "--text", action="store_true", help="show the cached bytes as UTF-8 text.")
    parser.add_argument("-s", "--size", type=AddressUtil.parse_address, help="override inode->i_size.")
    parser.add_argument("--head-offset", type=AddressUtil.parse_address,
                        help="offsetof(address_space, i_pages.xa_head, i_pages.rnode or page_tree.rnode).")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0xffff888003b0a000",
        "{0:s} 0xffff888003b0a000 -d",
        "{0:s} 0xffff888003b0a000 -t",
        "{0:s} 0xffff888003b0a000 -o /tmp/cached-file.bin",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "Without debug information, automatic i_size resolution requires v3.10 or later; otherwise pass --size.",
        "Only resident, uptodate pages are read. Shadow, swap and DAX entries are skipped.",
        "Uncached or unreadable ranges are reported and left as holes (read as zero) in the output file.",
        "A hole in the output does not prove that the original file contains zeros there.",
        "The output keeps file offsets and is truncated to i_size. No guest code or disk reads are performed.",
        "",
        "Simplified page cache structure:",
        "",
        "+-inode-----+     +-address_space----------+",
        "| ...       |  +->| host                   |--->inode",
        "| i_mapping |--+  | i_pages (v4.20~)       |",
        "| i_size    |     |   xa_head              |--+",
        "| ...       |     | page_tree / i_pages    |  |",
        "+-----------+     |   rnode                |--+",
        "                  | ...                    |  |",
        "                  +------------------------+  |",
        "                                              v",
        "                         xarray / radix_tree entries",
        "                                              |",
        "                                              v",
        "                                       +-page / folio-+",
        "                                       | flags        |",
        "                                       | mapping      |--->address_space",
        "                                       | index        |--->file offset / PAGE_SIZE",
        "                                       | ...          |",
        "                                       +--------------+",
    ])

    def initialize(self):
        self.meta = []
        self.kversion = Kernel.version()
        if self.kversion is None:
            self.meta.append((err, "Could not find Linux kernel"))
            return
        if self.kversion < "3.0":
            self.meta.append((err, "Unsupported before v3.0"))
            return

        inode = self.args.inode
        ptrsize = runtime.current_arch.ptrsize
        if not is_valid_addr(inode) or inode & (ptrsize - 1):
            self.meta.append((err, "Invalid inode address"))
            return
        kpath = Kernel.path()
        mode = read_int16_from_memory(inode + kpath.get_offset_i_mode())
        if mode & 0o170000 != 0o100000:
            self.meta.append((err, "The inode is not a regular file"))
            return

        offset_mapping = GefUtil.offsetof("inode", "i_mapping")
        if offset_mapping is None:
            if self.kversion >= "3.1":
                offset_sb = kpath.get_offset_i_sb(inode)
                if offset_sb is not None:
                    offset_mapping = offset_sb + ptrsize
            else:
                # Old inodes keep i_mapping near i_data, whose host points back to this inode.
                for offset in range(0, 0x800, ptrsize):
                    mapping = read_int_from_memory(inode + offset, safe=True)
                    if mapping is None:
                        break
                    if inode + offset < mapping <= inode + 0x1000:
                        if read_int_from_memory(mapping, safe=True) == inode:
                            offset_mapping = offset
                            break
        if offset_mapping is None:
            self.meta.append((err, "Could not find inode->i_mapping"))
            return
        mapping = read_int_from_memory(inode + offset_mapping)
        if not is_valid_addr(mapping):
            self.meta.append((err, "Invalid inode->i_mapping"))
            return

        # hugetlbfs indexes the page cache by the huge page until v6.7, which indexes it by PAGE_SIZE
        self.huge_index = False
        offset_sb = None
        if self.kversion < "6.7":
            offset_sb = kpath.get_offset_i_sb(inode)
        if offset_sb is not None:
            kfs = Kernel.file_system()
            if kfs.offset_s_type is None:
                kfs.initialize()
            super_block = read_int_from_memory(inode + offset_sb)
            self.huge_index = kfs.get_fstype_name(super_block) == "hugetlbfs"

        offset_size = GefUtil.offsetof("inode", "i_size")
        if offset_size is None and self.kversion >= "3.10":
            offset_ino = kpath.get_offset_i_ino(inode)
            if offset_ino is not None:
                size_ino = GefUtil.member_type_size("inode", "i_ino")
                if size_ino is None:
                    size_ino = ptrsize
                    if self.kversion >= "7.1":
                        size_ino = 8
                align_u64 = 8
                if is_x86_32():
                    align_u64 = 4
                # i_ino is followed by i_nlink (u32), i_rdev (u32), then i_size (loff_t).
                offset_size = align(offset_ino + size_ino + 8, align_u64)
        size = self.args.size
        if size is None and offset_size is not None:
            size = read_int64_from_memory(inode + offset_size, safe=True)
        if size is None:
            self.meta.append((err, "Could not find inode->i_size; pass --size"))
            return
        if not 0 <= size < 1 << 63:
            self.meta.append((err, "Invalid file size"))
            return

        if self.kversion >= "4.20":
            member = "i_pages"
            head_member = "i_pages.xa_head"
        else:
            member = "page_tree"
            if self.kversion >= "4.17":
                member = "i_pages"
            head_member = member + ".rnode"
        offset_tree = GefUtil.offsetof("address_space", member)
        if offset_tree is None:
            offset_tree = ptrsize # host, then the page tree
        offset_head = self.args.head_offset
        if offset_head is None:
            offset_head = GefUtil.offsetof("address_space", head_member)
        if offset_head is not None and (offset_head < offset_tree or offset_head % ptrsize):
            self.meta.append((err, "Invalid head offset"))
            return

        layout = KernelPage.get_page_layout()
        offset_page_mapping = GefUtil.offsetof("page", "mapping")
        if offset_page_mapping is None:
            offset_page_mapping = layout["mapping"]
        offset_page_index = GefUtil.offsetof("page", "index")
        if offset_page_index is None:
            offset_page_index = offset_page_mapping + ptrsize

        if self.kversion >= "4.20":
            tree = KernelXArray(mapping + offset_tree)
            if offset_head is None:
                head = tree.find_head_offset(ptrsize * 32)
                if head is not None:
                    offset_head = offset_tree + head
            if offset_head is None:
                # Empty/single-entry arrays have no xa_node backlink. Locate the mapping's xa_flags instead.
                # The low byte is LOCK_IRQ, optionally ACCOUNT; the upper bits hold the three marks.
                for offset in range(0, ptrsize * 32, 4):
                    flags = read_int32_from_memory(mapping + offset_tree + offset, safe=True)
                    if flags is None:
                        break
                    if flags & 0xff not in (1, 0x21) or flags & 0x007fff00:
                        continue
                    candidate = offset_tree + align_to_ptrsize(offset + 4)
                    page = read_int_from_memory(mapping + candidate, safe=True)
                    if page is None:
                        continue
                    if page and page & 3 == 0:
                        if read_int_from_memory(page + offset_page_mapping, safe=True) != mapping:
                            continue
                        if read_int_from_memory(page + offset_page_index, safe=True) != 0:
                            continue
                    elif page and not page & 1:
                        continue
                    offset_head = candidate
                    break
            if offset_head is None:
                self.meta.append((err, "Could not find address_space->i_pages.xa_head; pass --head-offset"))
                return
            tree.head_offset = offset_head - offset_tree
        else:
            tree = KernelRadixTree(mapping + offset_tree)
            if offset_head is None:
                head = tree.find_rnode_offset(ptrsize * 32)
                if head is None:
                    # A single page has no node; its mapping and index identify the direct root entry.
                    for offset in range(0, ptrsize * 32, ptrsize):
                        page = read_int_from_memory(mapping + offset_tree + offset, safe=True)
                        if not page or page & 3:
                            continue
                        if read_int_from_memory(page + offset_page_mapping, safe=True) != mapping:
                            continue
                        if read_int_from_memory(page + offset_page_index, safe=True) == 0:
                            head = offset
                            break
                if head is None:
                    head = KernelRadixTree.default_rnode_offset()
                offset_head = offset_tree + head
            tree.rnode_offset = offset_head - offset_tree

        self.meta.append((info, "offsetof(inode, i_mapping): {:#x}".format(offset_mapping)))
        if offset_size is not None:
            self.meta.append((info, "offsetof(inode, i_size): {:#x}".format(offset_size)))
        self.meta.append((info, "offsetof(address_space, {:s}): {:#x}".format(head_member, offset_head)))
        self.meta.append((info, "offsetof(page, mapping): {:#x}".format(offset_page_mapping)))
        self.meta.append((info, "offsetof(page, index): {:#x}".format(offset_page_index)))

        self.mapping = mapping
        self.size = size
        self.tree = tree
        self.page_layout = layout
        self.offset_page_mapping = offset_page_mapping
        self.offset_page_index = offset_page_index
        return True

    def get_page_info(self, index, page):
        if read_int_from_memory(page + self.offset_page_mapping, safe=True) != self.mapping:
            return {"error": "Invalid page mapping: {:#x}".format(page)}
        flags = read_int_from_memory(page)
        order = 0
        if KernelPage.has_flag(flags, "PG_head"):
            second_page = page + self.kpage.sizeof_struct_page
            if self.kversion >= "6.6":
                order = KernelPage.get_folio_order(page, self.kpage.sizeof_struct_page)
            elif self.kversion >= "4.18":
                # unsigned char compound_dtor, compound_order;
                order = read_int8_from_memory(second_page + self.page_layout["compound_dtor"] + 1)
            elif self.kversion >= "4.4":
                # unsigned int (64-bit) or unsigned short (32-bit) compound_dtor, compound_order;
                if is_64bit():
                    order = read_int32_from_memory(second_page + self.page_layout["compound_dtor"] + 4)
                else:
                    order = read_int16_from_memory(second_page + self.page_layout["compound_dtor"] + 2)
            else:
                # page[1].lru.prev
                order = read_int_from_memory(second_page + self.page_layout["lru"] + runtime.current_arch.ptrsize)
        if order >= runtime.current_arch.ptrsize * 8 - self.kpage.PAGE_SHIFT:
            return {"error": "Invalid compound order: {:#x}".format(page)}
        first = read_int_from_memory(page + self.offset_page_index)
        # hugetlbfs indexes the page cache by the huge page until v6.7
        if self.huge_index:
            first <<= order
            index <<= order
        if not first <= index < first + (1 << order):
            return {"error": "Invalid page index: {:#x}".format(page)}
        start = first * self.page_size
        end = min(self.size, start + (self.page_size << order))
        if start >= end:
            return None
        return {"page": page, "flags": flags, "start": start, "end": end, "phys": self.kpage.page2phys(page)}

    def read_page(self, info, offset, length):
        if not KernelPage.has_flag(info["flags"], "PG_uptodate"):
            return None, "not uptodate"
        data = None
        if info["phys"] is not None:
            data = read_physmem(info["phys"] + offset - info["start"], length)
        if data is None or len(data) != length:
            virt = Kernel.page2virt(info["page"])
            if virt is not None:
                data = read_memory(virt + offset - info["start"], length, safe=True)
        if data is None or len(data) != length:
            return None, "unreadable"
        return data, "cached"

    def dump_text(self):
        if self.text:
            self.out.extend(self.text.decode("utf-8", errors="backslashreplace").splitlines())
            self.text.clear()
        return

    def dump_page(self, offset, length, page, phys, status, data=None):
        if self.args.text and status == "cached":
            self.text.extend(data)
            return
        if self.args.text:
            self.dump_text()
        page_str = phys_str = "-"
        if page is not None:
            page_str = hex(page)
        if phys is not None:
            phys_str = hex(phys)
        self.out.append(self.row_format.format(hex(offset), page_str, phys_str, hex(length), status))
        if self.args.dump and data is not None:
            lines = hexdump(data, base=offset, show_symbol=False, unit=1).splitlines()
            from gef.commands.memory.view import HexdumpCommand
            self.out.extend(HexdumpCommand.merge_lines(lines))
        return

    def dump_pages(self, entries, output):
        self.text = bytearray()
        seen = set()
        cursor = copied = 0
        for index, page in entries:
            page = KernelPage.get_head_page(page)
            if page is None or page in seen:
                continue
            seen.add(page)
            info = self.get_page_info(index, page)
            if info is None:
                continue
            if "error" in info:
                self.warn_add_out(info["error"])
                continue
            start = info["start"]
            if start < cursor:
                continue
            if cursor < start:
                self.dump_page(cursor, start - cursor, None, None, "not cached")
            while start < info["end"]:
                length = min(self.page_size, info["end"] - start)
                data, status = self.read_page(info, start, length)
                if status == "cached":
                    copied += length
                    if output is not None:
                        output.seek(start)
                        output.write(data)
                phys = None
                if info["phys"] is not None:
                    phys = info["phys"] + start - info["start"]
                self.dump_page(start, length, page, phys, status, data)
                start += length
            cursor = info["end"]
        if self.args.text:
            self.dump_text()
        if cursor < self.size:
            self.dump_page(cursor, self.size - cursor, None, None, "not cached")
        return copied

    def dump_pagecache(self):
        self.kpage = Kernel.page()
        if not self.kpage.initialize():
            for func, line in Kernel.export_meta(self, self.kpage.meta):
                func(line)
            return
        self.page_size = 1 << self.kpage.PAGE_SHIFT
        try:
            entries = self.tree.parse_indexed()
        except gdb.MemoryError:
            err("Memory error while walking the page cache")
            return

        self.quiet_info_add_out("inode: {:#x}, address_space: {:#x}, i_size: {:#x}".format(
            self.args.inode, self.mapping, self.size,
        ))
        self.row_format = "{:18s} {:18s} {:18s} {:12s} {:s}"
        if not self.args.text:
            self.quiet_add_out(GefUtil.make_legend(self.row_format.format("offset", "page", "phys", "size", "status")))
        try:
            with contextlib.ExitStack() as stack:
                output = None
                if self.args.output:
                    output = stack.enter_context(open(os.path.expanduser(self.args.output), "wb"))
                copied = self.dump_pages(sorted(entries), output)
                if output is not None:
                    output.truncate(self.size)
        except (gdb.MemoryError, OSError, ValueError, OverflowError) as exception:
            err("Could not dump the page cache: {}".format(exception))
            return

        for node, reason in self.tree.broken.items():
            self.warn_add_out("Broken page tree at {:#x}: {:s}".format(node, reason))
        self.quiet_info_add_out("Cached bytes: {:#x}/{:#x}".format(copied, self.size))
        if copied < self.size:
            self.warn_add_out("{:#x} byte(s) could not be recovered; output holes read as zero".format(self.size - copied))
        if self.args.output:
            self.quiet_info_add_out("Saved to {:s}".format(os.path.expanduser(self.args.output)))
        return True

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        ret = self.initialize()
        if args.meta or not ret:
            for func, line in self.meta:
                func(line)
        if not ret:
            return

        if args.meta:
            return

        self.out = []
        if not self.dump_pagecache():
            return
        self.print_output(check_terminal_size=True)
        return
