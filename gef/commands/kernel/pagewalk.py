"""GEF kernel commands (category 06-a) extracted from the monolithic gef.py.

Qemu-system/KGDB Cooperation - Memory Map: the `pagewalk` command family
(`PagewalkCommand` plus its per-architecture sub-commands) and
`KernelVMMapCommand`. The Pagewalk family lives in one file because the
architecture variants subclass `PagewalkCommand`.

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""
import argparse
import collections
import re
import shlex

import gdb

from gef.commands.base import (
    BufferingOutput,
    GenericCommand,
    only_if_gdb_running,
    only_if_in_kernel_or_kpti_disabled,
    only_if_specific_arch,
    only_if_specific_gdb_mode,
    parse_args,
    register_command,
)
from gef.core import runtime
from gef.core.address import AddressUtil, Permission
from gef.core.cache import Cache
from gef.core.color import Color, err, gef_print, titlify
from gef.core.config import Config
from gef.core.display import ProgressBar
from gef.core.kernel import (AddrMap, Kernel, KernelSlab, KernelSlob, KernelSlub, KernelSlubTiny, KernelTask, Ksym)
from gef.core.memory import is_valid_addr, read_int_from_memory, read_memory
from gef.core.pagewalk import (KernelAddressHeuristicFinder, PageTableArm32, PageTableArm64, PageTableLoongarch,
                               PageTableMips, PageTablePpc, PageTableRiscv, PageTableS390x, PageTableSparc32,
                               PageTableX64)
from gef.core.process import (
    is_alive,
    is_arm,
    is_arm32,
    is_arm64,
    is_in_kernel,
    is_loongarch64,
    is_mips,
    is_ppc,
    is_qemu_system,
    is_riscv,
    is_s390x,
    is_sparc32,
    is_x86,
    is_x86_16,
    is_x86_32,
    is_x86_64,
)
from gef.core.qemu import QemuMonitor
from gef.core.registers import get_register
from gef.core.strings import String
from gef.core.symbols import Symbol
from gef.core.utils import GefUtil, align


@register_command
@register_command
class PagewalkCommand(GenericCommand, BufferingOutput):
    """The base command to dump page tables."""

    _cmdline_ = "pagewalk"
    _category_ = "06-a. Qemu-system/KGDB Cooperation - Memory Map"
    _aliases_ = ["ptdump", "pt"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    subparsers = parser.add_subparsers(title="command")
    subparsers.add_parser("x64")
    subparsers.add_parser("x86")
    subparsers.add_parser("arm")
    subparsers.add_parser("arm64")
    subparsers.add_parser("riscv")
    subparsers.add_parser("mips")
    subparsers.add_parser("ppc")
    subparsers.add_parser("s390x")
    subparsers.add_parser("loongarch")
    subparsers.add_parser("sparc")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=type(self) is PagewalkCommand)
        return

    # Need not @parse_args because argparse can't stop interpreting options for pagewalk sub-command.
    def do_invoke(self, argv):
        if not is_alive() and ("-h" in argv or "--help" in argv):
            self.usage()
            return
        self.invoke_subcommand(argv)
        return

    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(
        arch=(
            "x86_32", "x86_64", "x86_16", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64", "S390X",
            "LOONGARCH64", "SPARC32",
        ),
    )
    def invoke_subcommand(self, argv):
        arguments = " ".join(shlex.quote(arg) for arg in argv)
        if is_x86_32() or is_x86_16():
            gdb.execute("pagewalk x86 {}".format(arguments))
        elif is_x86_64():
            gdb.execute("pagewalk x64 {}".format(arguments))
        elif is_arm32():
            gdb.execute("pagewalk arm {}".format(arguments))
        elif is_arm64():
            gdb.execute("pagewalk arm64 {}".format(arguments))
        elif is_riscv():
            gdb.execute("pagewalk riscv {}".format(arguments))
        elif is_mips():
            gdb.execute("pagewalk mips {}".format(arguments))
        elif is_ppc():
            gdb.execute("pagewalk ppc {}".format(arguments))
        elif is_s390x():
            gdb.execute("pagewalk s390x {}".format(arguments))
        elif is_loongarch64():
            gdb.execute("pagewalk loongarch {}".format(arguments))
        elif is_sparc32():
            gdb.execute("pagewalk sparc {}".format(arguments))
        return


@register_command
class PagewalkRiscvCommand(PagewalkCommand):
    """Dump page tables for RISC-V 32/64."""

    _cmdline_ = "pagewalk riscv"
    _category_ = "06-a. Qemu-system/KGDB Cooperation - Memory Map"
    _aliases_ = ["pagewalk riscv32", "pagewalk riscv64"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-L", "--print-each-level", action="store_true", help="show all level pagetables.")
    parser.add_argument("-N", "--no-merge", action="store_true",
                        help="do not merge similar/consecutive address.")
    parser.add_argument("-P", "--sort-by-phys", action="store_true",
                        help="sort by physical address.")
    parser.add_argument("-Q", "--simple", action="store_true",
                        help="merge with ignoring physical address consecutivness.")
    parser.add_argument("-f", "--filter", metavar="REGEX", action="append", type=re.compile, default=[],
                        help="filter by REGEX pattern.")
    parser.add_argument("-v", "--vrange", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified virtual address.")
    parser.add_argument("-p", "--prange", metavar="PADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified physical address.")
    parser.add_argument("-t", "--trace", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="show all level pagetables only associated specified address.")
    parser.add_argument("--satp", dest="user_specified_satp", type=AddressUtil.parse_address,
                        help="use specified value as satp.")
    parser.add_argument("-D", "--disable-color", action="store_true", help="disable RWX colored output")
    parser.add_argument("-c", "--use-cache", action="store_true", help="use previous result.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system",))
    @only_if_specific_arch(arch=("RISCV32", "RISCV64"))
    def do_invoke(self, args):
        self.page_table = PageTableRiscv()

        with self.page_table:  # context manager for temporary physical-memory mode
            self.page_table.pagewalk(args)
        self.out = self.page_table.out
        self.print_output()
        return


@register_command
class PagewalkMipsCommand(PagewalkCommand):
    """Dump Linux page tables for MIPS 32/64, whose layout is read from the TLB refill handler."""

    _cmdline_ = "pagewalk mips"
    _category_ = "06-a. Qemu-system/KGDB Cooperation - Memory Map"
    _aliases_ = ["pagewalk mips32", "pagewalk mips64"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-L", "--print-each-level", action="store_true", help="show all level pagetables.")
    parser.add_argument("-N", "--no-merge", action="store_true",
                        help="do not merge similar/consecutive address.")
    parser.add_argument("-P", "--sort-by-phys", action="store_true",
                        help="sort by physical address.")
    parser.add_argument("-Q", "--simple", action="store_true",
                        help="merge with ignoring physical address consecutivness.")
    parser.add_argument("-f", "--filter", metavar="REGEX", action="append", type=re.compile, default=[],
                        help="filter by REGEX pattern.")
    parser.add_argument("-v", "--vrange", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified virtual address.")
    parser.add_argument("-p", "--prange", metavar="PADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified physical address.")
    parser.add_argument("-t", "--trace", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="show all level pagetables only associated specified address.")
    parser.add_argument("--pgd", dest="user_specified_pgd", type=AddressUtil.parse_address,
                        help="use specified physical address as PGD.")
    parser.add_argument("-D", "--disable-color", action="store_true", help="disable RWX colored output")
    parser.add_argument("-c", "--use-cache", action="store_true", help="use previous result.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system",))
    @only_if_specific_arch(arch=("MIPS32", "MIPS64"))
    def do_invoke(self, args):
        self.page_table = PageTableMips()
        self.page_table.parse_refill_handler()

        with self.page_table:  # context manager for temporary physical-memory mode
            self.page_table.pagewalk(args)
        self.out = self.page_table.out
        self.print_output()
        return


@register_command
class PagewalkPpcCommand(PagewalkCommand):
    """Dump page tables for PowerPC 32/64."""

    _cmdline_ = "pagewalk ppc"
    _category_ = "06-a. Qemu-system/KGDB Cooperation - Memory Map"
    _aliases_ = ["pagewalk ppc32", "pagewalk ppc64"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-L", "--print-each-level", action="store_true", help="show all level pagetables.")
    parser.add_argument("-N", "--no-merge", action="store_true",
                        help="do not merge similar/consecutive address.")
    parser.add_argument("-P", "--sort-by-phys", action="store_true",
                        help="sort by physical address.")
    parser.add_argument("-Q", "--simple", action="store_true",
                        help="merge with ignoring physical address consecutivness.")
    parser.add_argument("-f", "--filter", metavar="REGEX", action="append", type=re.compile, default=[],
                        help="filter by REGEX pattern.")
    parser.add_argument("-v", "--vrange", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified virtual address.")
    parser.add_argument("-p", "--prange", metavar="PADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified physical address.")
    parser.add_argument("-t", "--trace", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="show all level pagetables only associated specified address.")
    parser.add_argument("--pgd", dest="user_specified_pgd", type=AddressUtil.parse_address,
                        help="use specified physical address as PGD of Linux (the root table of the user).")
    parser.add_argument("-D", "--disable-color", action="store_true", help="disable RWX colored output")
    parser.add_argument("-c", "--use-cache", action="store_true", help="use previous result.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system",))
    @only_if_specific_arch(arch=("PPC32", "PPC64"))
    def do_invoke(self, args):
        self.page_table = PageTablePpc()
        self.page_table.read_book3s32_registers()

        with self.page_table:  # context manager for temporary physical-memory mode
            self.page_table.pagewalk(args)
        self.out = self.page_table.out
        self.print_output()
        return


@register_command
class PagewalkS390xCommand(PagewalkCommand):
    """Dump page tables for s390x."""

    _cmdline_ = "pagewalk s390x"
    _category_ = "06-a. Qemu-system/KGDB Cooperation - Memory Map"
    _aliases_ = ["pagewalk s390"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-L", "--print-each-level", action="store_true", help="show all level pagetables.")
    parser.add_argument("-N", "--no-merge", action="store_true",
                        help="do not merge similar/consecutive address.")
    parser.add_argument("-P", "--sort-by-phys", action="store_true",
                        help="sort by physical address.")
    parser.add_argument("-Q", "--simple", action="store_true",
                        help="merge with ignoring physical address consecutivness.")
    parser.add_argument("-f", "--filter", metavar="REGEX", action="append", type=re.compile, default=[],
                        help="filter by REGEX pattern.")
    parser.add_argument("-v", "--vrange", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified virtual address.")
    parser.add_argument("-p", "--prange", metavar="PADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified physical address.")
    parser.add_argument("-t", "--trace", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="show all level pagetables only associated specified address.")
    parser.add_argument("--asce", dest="user_specified_asce", type=AddressUtil.parse_address,
                        help="walk only the specified ASCE as the user space.")
    parser.add_argument("-D", "--disable-color", action="store_true", help="disable RWX colored output")
    parser.add_argument("-c", "--use-cache", action="store_true", help="use previous result.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system",))
    @only_if_specific_arch(arch=("S390X",))
    def do_invoke(self, args):
        self.page_table = PageTableS390x()

        with self.page_table:  # context manager for temporary physical-memory mode
            self.page_table.pagewalk(args)
        self.out = self.page_table.out
        self.print_output()
        return


@register_command
class PagewalkLoongarchCommand(PagewalkCommand):
    """Dump page tables for LoongArch 64."""

    _cmdline_ = "pagewalk loongarch"
    _category_ = "06-a. Qemu-system/KGDB Cooperation - Memory Map"
    _aliases_ = ["pagewalk loongarch64"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-L", "--print-each-level", action="store_true", help="show all level pagetables.")
    parser.add_argument("-N", "--no-merge", action="store_true",
                        help="do not merge similar/consecutive address.")
    parser.add_argument("-P", "--sort-by-phys", action="store_true",
                        help="sort by physical address.")
    parser.add_argument("-Q", "--simple", action="store_true",
                        help="merge with ignoring physical address consecutivness.")
    parser.add_argument("-f", "--filter", metavar="REGEX", action="append", type=re.compile, default=[],
                        help="filter by REGEX pattern.")
    parser.add_argument("-v", "--vrange", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified virtual address.")
    parser.add_argument("-p", "--prange", metavar="PADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified physical address.")
    parser.add_argument("-t", "--trace", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="show all level pagetables only associated specified address.")
    parser.add_argument("--pgdl", dest="user_specified_pgdl", type=AddressUtil.parse_address,
                        help="use specified value as PGDL.")
    parser.add_argument("-i", "--include-aliased-pages", action="store_true",
                        help="include aliased pages such as KASAN shadow (heavy memory use).")
    parser.add_argument("-D", "--disable-color", action="store_true", help="disable RWX colored output")
    parser.add_argument("-c", "--use-cache", action="store_true", help="use previous result.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system",))
    @only_if_specific_arch(arch=("LOONGARCH64",))
    def do_invoke(self, args):
        self.page_table = PageTableLoongarch()

        with self.page_table:  # context manager for temporary physical-memory mode
            self.page_table.pagewalk(args)
        self.out = self.page_table.out
        self.print_output()
        return


@register_command
class PagewalkSparc32Command(PagewalkCommand):
    """Dump page tables for SPARC 32 (SPARC Reference MMU)."""

    _cmdline_ = "pagewalk sparc"
    _category_ = "06-a. Qemu-system/KGDB Cooperation - Memory Map"
    _aliases_ = ["pagewalk sparc32"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-L", "--print-each-level", action="store_true", help="show all level pagetables.")
    parser.add_argument("-N", "--no-merge", action="store_true",
                        help="do not merge similar/consecutive address.")
    parser.add_argument("-P", "--sort-by-phys", action="store_true",
                        help="sort by physical address.")
    parser.add_argument("-Q", "--simple", action="store_true",
                        help="merge with ignoring physical address consecutivness.")
    parser.add_argument("-f", "--filter", metavar="REGEX", action="append", type=re.compile, default=[],
                        help="filter by REGEX pattern.")
    parser.add_argument("-v", "--vrange", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified virtual address.")
    parser.add_argument("-p", "--prange", metavar="PADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified physical address.")
    parser.add_argument("-t", "--trace", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="show all level pagetables only associated specified address.")
    parser.add_argument("--pgd", dest="user_specified_pgd", type=AddressUtil.parse_address,
                        help="use specified physical address as PGD (the level 3 table) instead of the current context.")
    parser.add_argument("-D", "--disable-color", action="store_true", help="disable RWX colored output")
    parser.add_argument("-c", "--use-cache", action="store_true", help="use previous result.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system",))
    @only_if_specific_arch(arch=("SPARC32",))
    def do_invoke(self, args):
        self.page_table = PageTableSparc32()
        self.page_table.read_mmu_registers()

        with self.page_table:  # context manager for temporary physical-memory mode
            self.page_table.pagewalk(args)
        self.out = self.page_table.out
        self.print_output()
        return


@register_command
class PagewalkX64Command(PagewalkCommand):
    """Dump page tables for x86/64."""

    _cmdline_ = "pagewalk x64"
    _category_ = "06-a. Qemu-system/KGDB Cooperation - Memory Map"
    _aliases_ = ["pagewalk x86"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-L", "--print-each-level", action="store_true", help="show all level pagetables.")
    parser.add_argument("-N", "--no-merge", action="store_true",
                        help="do not merge similar/consecutive address.")
    parser.add_argument("-P", "--sort-by-phys", action="store_true",
                        help="sort by physical address.")
    parser.add_argument("-Q", "--simple", action="store_true",
                        help="merge with ignoring physical address consecutivness.")
    parser.add_argument("-f", "--filter", metavar="REGEX", action="append", type=re.compile, default=[],
                        help="filter by REGEX pattern.")
    parser.add_argument("-v", "--vrange", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified virtual address.")
    parser.add_argument("-p", "--prange", metavar="PADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified physical address.")
    parser.add_argument("-t", "--trace", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="show all level pagetables only associated specified address.")
    parser.add_argument("-i", "--include-aliased-pages", action="store_true",
                        help="include aliased pages such as espfix stacks and KASAN shadow (heavy memory use; x64 only).")
    parser.add_argument("-U", "--user-pt", action="store_true",
                        help="print userland pagetables (for KPTI, x64 only, in kernel context).")
    parser.add_argument("--cr3", dest="user_specified_cr3", type=AddressUtil.parse_address,
                        help="use specified value as cr3.")
    parser.add_argument("--cr4", dest="user_specified_cr4", type=AddressUtil.parse_address,
                        help="use specified value as cr4.")
    parser.add_argument("--ept", action="store_true", help="parse cr3 as EPT (Extended Page Table).")
    parser.add_argument("--ept-levels", type=int, choices=(4, 5), default=4,
                        help="EPT walk length, independent of CR4.LA57 (default: 4).")
    parser.add_argument("-D", "--disable-color", action="store_true", help="disable RWX colored output")
    parser.add_argument("-c", "--use-cache", action="store_true", help="use previous result.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=("x86_32", "x86_64", "x86_16"))
    def do_invoke(self, args):
        # x86_32 reads the physical memory through the given physmap (or `mdp` of KDB)
        if is_kgdb() and is_x86_32():
            if not is_kdb() and not Config.get("gef.physmap_base_for_read_physmem_kgdb_work_around"):
                err("Set gef.physmap_base_for_read_physmem_kgdb_work_around to read the physical memory")
                return

        self.page_table = PageTableX64()
        if args.include_aliased_pages and not is_x86_64():
            err("Unsupported --include-aliased-pages option in this arch")
            return

        # the KPTI user page table next to the current cr3 is used only in the kernel, but --cr3 is not the current one
        if args.user_specified_cr3 is None:
            if not is_x86_64() or not is_in_kernel():
                args.user_pt = False
        if args.ept and args.user_specified_cr3 is None:
            err("Unsupported --ept option without --cr3 option")
            return

        with self.page_table:  # context manager for temporary physical-memory mode
            self.page_table.pagewalk(args)
        self.out = self.page_table.out
        self.print_output()
        return


@register_command
class PagewalkArmCommand(PagewalkCommand):
    """Dump page tables for ARM32 Cortex-A PL1 or PL2."""

    _cmdline_ = "pagewalk arm"
    _category_ = "06-a. Qemu-system/KGDB Cooperation - Memory Map"
    _aliases_ = ["pagewalk arm32"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("target_pl", metavar="TARGET_PL", nargs="?", type=int, choices=(1, 2),
                        help="target privilege level (default: current PL)")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-S", dest="force_prefix_s", action="store_const", const=True,
                       help="use TTBRn_ELm_S to parse start.")
    group.add_argument("-s", dest="force_prefix_s", action="store_const", const=False,
                       help="use TTBRn_ELm to parse start.")
    parser.add_argument("-L", "--print-each-level", action="store_true", help="show all level pagetables.")
    parser.add_argument("-N", "--no-merge", action="store_true", help="do not merge similar/consecutive address.")
    parser.add_argument("-P", "--sort-by-phys", action="store_true", help="sort by physical address.")
    parser.add_argument("-Q", "--simple", action="store_true", help="merge with ignoring physical address consecutivness.")
    parser.add_argument("-f", "--filter", metavar="REGEX", action="append", type=re.compile, default=[],
                        help="filter by REGEX pattern.")
    parser.add_argument("-v", "--vrange", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified virtual address.")
    parser.add_argument("-p", "--prange", metavar="PADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified physical address.")
    parser.add_argument("-t", "--trace", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="show all level pagetables only associated specified address.")
    parser.add_argument("--optee", action="store_true", help="show the secure world memory maps if used OP-TEE.")
    parser.add_argument("--ttbr0", dest="user_specified_ttbr0", type=AddressUtil.parse_address,
                        help="use specified value as TTBR0.")
    parser.add_argument("--ttbcr", dest="user_specified_ttbcr", type=AddressUtil.parse_address,
                        help="use specified value as TTBCR.")
    parser.add_argument("-D", "--disable-color", action="store_true", help="disable RWX colored output")
    parser.add_argument("-c", "--use-cache", action="store_true", help="use previous result.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system",))
    @only_if_specific_arch(arch=("ARM32",))
    def do_invoke(self, args):
        self.page_table = PageTableArm32()
        if args.target_pl == 2 and args.force_prefix_s is not None:
            err("Unsupported -S and -s options for PL2")
            return
        if args.optee and is_qemu_system():
            if args.target_pl == 2:
                err("Unsupported --optee option for PL2")
                return
            self.page_table.arm32_optee_exact_pagewalk(args)
            return

        with self.page_table:  # context manager for temporary physical-memory mode
            self.page_table.pagewalk(args)
        self.out = self.page_table.out
        self.print_output()
        return


@register_command
class PagewalkArm64Command(PagewalkCommand):
    """Dump page tables for ARM64 Cortex-A (ARM v8.7 base)."""

    _cmdline_ = "pagewalk arm64"
    _category_ = "06-a. Qemu-system/KGDB Cooperation - Memory Map"
    _aliases_ = ["pagewalk aarch64"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("target_el", metavar="TARGET_EL", nargs="?", type=int, choices=range(4),
                        help="target Exception Level. (default: current EL, or EL1 (EL2 of a VHE host) for EL0)")
    parser.add_argument("-L", "--print-each-level", action="store_true", help="show all level pagetables.")
    parser.add_argument("-N", "--no-merge", action="store_true", help="do not merge similar/consecutive address.")
    parser.add_argument("-P", "--sort-by-phys", action="store_true", help="sort by physical address.")
    parser.add_argument("-Q", "--simple", action="store_true", help="merge with ignoring physical address consecutivness.")
    parser.add_argument("-f", "--filter", metavar="REGEX", action="append", type=re.compile, default=[],
                        help="filter by REGEX pattern.")
    parser.add_argument("-v", "--vrange", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified virtual address.")
    parser.add_argument("-p", "--prange", metavar="PADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by map included specified physical address.")
    parser.add_argument("-t", "--trace", metavar="VADDR", action="append", type=AddressUtil.parse_address, default=[],
                        help="show all level pagetables only associated specified address.")
    parser.add_argument("--optee", action="store_true", help="show the secure world memory maps if used OP-TEE.")
    parser.add_argument("-0", "--only-TTBR0_EL1", action="store_true", help="Display only TTBR0_EL1 (if target==EL1)")
    parser.add_argument("-1", "--only-TTBR1_EL1", action="store_true", help="display only TTBR1_EL1 (if target==EL1)")
    parser.add_argument("--ttbr0", dest="user_specified_ttbr0", type=AddressUtil.parse_address,
                        help="use specified value as TTBR0_EL1.")
    parser.add_argument("-D", "--disable-color", action="store_true", help="disable RWX colored output")
    parser.add_argument("-c", "--use-cache", action="store_true", help="use previous result.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "kgdb"))
    @only_if_specific_arch(arch=("ARM64",))
    def do_invoke(self, args):
        self.page_table = PageTableArm64()
        if args.optee:
            if is_kgdb():
                err("Unsupported --optee option in KGDB mode")
                return
            options = [
                args.target_el is not None, args.print_each_level, args.sort_by_phys, args.simple, args.filter,
                args.vrange, args.prange, args.trace, args.only_TTBR0_EL1, args.only_TTBR1_EL1,
                args.user_specified_ttbr0 is not None, args.use_cache, args.no_merge,
            ]
            if any(options):
                err("--optee can be used only with -n, -q and -D")
                return
            self.page_table.aarch64_optee_pseudo_pagewalk(args)
            return
        if args.only_TTBR0_EL1 and args.only_TTBR1_EL1:
            err("Unsupported combination (-0 and -1)")
            return

        with self.page_table:  # context manager for temporary physical-memory mode
            self.page_table.pagewalk(args)
        self.out = self.page_table.out
        self.print_output()
        return


@register_command
class KernelVMMapCommand(GenericCommand, BufferingOutput):
    """Print kernel memory map."""

    _cmdline_ = "kvmmap"
    _category_ = "06-a. Qemu-system/KGDB Cooperation - Memory Map"
    _aliases_ = ["pagewalk-with-hints"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-U", "--exclude-user", action="store_true", help="exclude userland memory.")
    parser.add_argument("-i", "--include-aliased-pages", action="store_true",
                        help="include aliased pages such as espfix stacks and KASAN shadow (heavy memory; x64/LoongArch only).")
    parser.add_argument("-v", "--verbose", action="count", default=0,
                        help="-v: also resolve buddy, slab, vdso and zero pages. -vv: also full slabs and device physmem.")
    parser.add_argument("address_filter", metavar="ADDRESS", nargs="*", type=AddressUtil.parse_address,
                        help="filtering by specified address.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="quiet execution.")
    _syntax_ = parser.format_help()

    class Region:
        def __init__(
            self, addr_start, addr_end, perm, description="", merge=True,
            addr_start_str=None, addr_end_str=None, size_str=None
        ):
            self.addr_start = addr_start
            self.addr_end = addr_end
            self.perm = perm

            self.description = description
            self.merge = merge

            self.addr_start_str = addr_start_str
            self.addr_end_str = addr_end_str
            self.size_str = size_str
            self.alias_starts = [] # the start of each alias of an aliased region
            return

        def add_description(self, description):
            if not self.description:
                self.description = description
                return
            if description in self.description:
                return
            self.description = "{:s}, {:s}".format(self.description, description)
            return

        @property
        def size(self):
            return self.addr_end - self.addr_start

        def __str__(self):
            if self.addr_start_str:
                start_text = self.addr_start_str
            else:
                start_text = "{:#018x}".format(self.addr_start)
            if self.addr_end_str:
                end_text = self.addr_end_str
            else:
                end_text = "{:#018x}".format(self.addr_end)
            if self.size_str:
                size_text = self.size_str
            else:
                size_text = "{:#018x}".format(self.size)
            line = "{:18s}-{:18s} {:18s} [{:s}] {:s}".format(
                start_text, end_text, size_text,
                self.perm, self.description,
            ).rstrip()

            # coloring
            if self.perm == "r--":
                line_color = Config.get("theme.address_readonly")
            elif self.perm == "rw-":
                line_color = Config.get("theme.address_writable")
            elif self.perm.endswith("x"):
                line_color = Config.get("theme.address_code")
            else:
                line_color = ""
            if self.perm == "rwx":
                line_color += " " + Config.get("theme.address_rwx")
            return Color.colorify(line, line_color)

    def page_start_align(self, x):
        return x & -KernelAddressHeuristicFinder.consts().PAGE_SIZE

    def page_end_align(self, x):
        return align(x, KernelAddressHeuristicFinder.consts().PAGE_SIZE)

    def insert_region(self, to_insert_address, to_insert_size, description, merge=True):
        target_address_start = to_insert_address
        target_address_end = to_insert_address + to_insert_size

        updated = False
        for _key, r in sorted(self.regions.items()):
            # no overlap
            if r.addr_end <= target_address_start:
                continue
            if target_address_end <= r.addr_start:
                break

            # found, let's split
            # pattern1
            #   - target_address_start
            #     (ignore)
            #   - r.addr_start
            #     (size_2nd)
            #   - target_address_end
            #     (size_3rd)
            #   - r.addr_end

            # pattern2
            #   - target_address_start
            #     (ignore)
            #   - r.addr_start
            #     (size_2nd)
            #   - r.addr_end
            #     (treat by next loop)
            #   - target_address_end

            # pattern3
            #   - r.addr_start
            #     (size_1st)
            #   - target_address_start
            #     (size_2nd)
            #   - target_address_end
            #     (size_3rd)
            #   - r.addr_end

            # pattern4
            #   - r.addr_start
            #     (size_1st)
            #   - target_address_start
            #     (size_2nd)
            #   - r.addr_end
            #     (treat by next loop)
            #   - target_address_end

            size_1st = max(target_address_start - r.addr_start, 0)
            size_2nd = min(target_address_end, r.addr_end) - max(target_address_start, r.addr_start)
            size_3rd = max(r.addr_end - target_address_end, 0)

            # then insert (old one is overwritten)
            # the 1st and 3rd are the rest of the original one, so they keep its merge flag
            if size_1st > 0:
                addr_start_1st = r.addr_start
                addr_end_1st = addr_start_1st + size_1st
                self.regions[addr_start_1st] = self.Region(
                    addr_start_1st, addr_end_1st, r.perm, r.description, r.merge, addr_start_str=r.addr_start_str,
                )
                updated = True
            if size_2nd > 0:
                addr_start_2nd = max(target_address_start, r.addr_start)
                addr_end_2nd = addr_start_2nd + size_2nd
                if r.description:
                    if description in r.description:
                        new_description = r.description
                    else:
                        new_description = r.description + ", " + description
                else:
                    new_description = description
                self.regions[addr_start_2nd] = self.Region(addr_start_2nd, addr_end_2nd, r.perm, new_description, merge)
                updated = True
            if size_3rd > 0:
                addr_start_3rd = target_address_end
                addr_end_3rd = addr_start_3rd + size_3rd
                self.regions[addr_start_3rd] = self.Region(
                    addr_start_3rd, addr_end_3rd, r.perm, r.description, r.merge, addr_end_str=r.addr_end_str,
                )
                updated = True

            if r.addr_end < target_address_end:
                target_address_start = r.addr_end
        return updated

    def insert_region_range(self, to_insert_address, to_insert_end, description, merge=True):
        return self.insert_region(to_insert_address, to_insert_end - to_insert_address, description, merge)

    def merge_region(self):
        new_regions = {}
        prev_key, prev_r = None, None
        for key, r in sorted(self.regions.items()):
            # for 1st element
            if prev_key is None:
                prev_key, prev_r = key, r
                continue

            # no_merge flag
            if not r.merge:
                new_regions[prev_key] = prev_r
                prev_key, prev_r = key, r
                continue

            if prev_r and not prev_r.merge:
                new_regions[prev_key] = prev_r
                prev_key, prev_r = key, r
                continue

            # not match, so append
            if prev_r.addr_end != r.addr_start:
                new_regions[prev_key] = prev_r
                prev_key, prev_r = key, r
                continue

            if prev_r.perm != r.perm:
                new_regions[prev_key] = prev_r
                prev_key, prev_r = key, r
                continue

            if prev_r.description != r.description:
                new_regions[prev_key] = prev_r
                prev_key, prev_r = key, r
                continue

            # match, so let's merge
            prev_r.addr_end += r.size

        # add last element
        if prev_key is not None:
            new_regions[prev_key] = prev_r

        # replace
        self.regions = new_regions
        return

    def filter_region(self):
        if not self.args.address_filter:
            return

        # filtering
        regions = {}
        for key, r in self.regions.items():
            # an aliased region also matches with the addresses of the other aliases
            starts = r.alias_starts or [r.addr_start]
            if any(start <= a < start + r.size for start in starts for a in self.args.address_filter):
                regions[key] = r
        self.regions = regions
        return

    def get_regions(self):
        if self.args.include_aliased_pages:
            option = " --include-aliased-pages"
        else:
            option = ""
        maps = AddrMap.get_maps(command="pagewalk --quiet --no-pager --disable-color" + option)

        regions = {} # {addr_start: Region(), ...}
        # s390x walks the kernel (CR13) and the user (CR1 or lowcore user_asce) address spaces, which share addresses
        user_regions = {}
        overlaps = []
        prev_end = None
        for entry in sorted(maps, key=lambda e: (e.vstart, -e.vsize)):
            # userland filter
            if self.args.exclude_user and entry.is_userland():
                continue

            # add region
            if entry.has_wildcard:
                vstart = int(entry.vstart_text.replace("*", "0"), 16)
                if vstart not in regions:
                    regions[vstart] = self.Region(
                        vstart, vstart + entry.vsize, str(entry.permission), merge=False,
                        description="aliased pages (={:#x}*N)".format(entry.vsize),
                        addr_start_str=entry.vstart_text, addr_end_str=entry.vend_text,
                        size_str="{:#018x}".format(entry.vsize),
                    )
                # parse_pagewalk_output gives an entry for each alias
                regions[vstart].alias_starts.append(entry.vstart)
            elif entry.is_userland() and is_s390x():
                user_regions[entry.vstart] = self.Region(
                    entry.vstart, entry.vend, str(entry.permission), description="userland",
                )
            elif prev_end is not None and entry.vstart < prev_end:
                # Book3S 32 maps a range by both IBAT and DBAT (e.g., the kernel .text by IBAT in the RAM of DBAT)
                overlaps.append(entry)
            elif entry.is_userland():
                regions[entry.vstart] = self.Region(
                    entry.vstart, entry.vend, str(entry.permission), description="userland",
                )
                prev_end = entry.vend
            else:
                regions[entry.vstart] = self.Region(
                    entry.vstart, entry.vend, str(entry.permission),
                )
                prev_end = entry.vend

        # split the regions at the boundaries of an overlapping mapping, and join its permission to them
        self.regions = regions
        for entry in overlaps:
            self.insert_region(entry.vstart, entry.vsize, "")
            perm = str(entry.permission)
            for r in self.regions.values():
                if r.addr_start < entry.vstart or entry.vend < r.addr_end:
                    continue
                joined = ""
                for x, y in zip(r.perm, perm):
                    if x == "-":
                        joined += y
                    else:
                        joined += x
                r.perm = joined
        return self.regions, user_regions

    def resolve_kbase(self):
        self.quiet_info("Resolving kbase")

        klayout = Kernel.layout()

        # .text
        stext = Ksym.get_addr("_stext")
        etext = Ksym.get_addr("_etext")
        if stext and etext:
            stext = self.page_start_align(stext)
            etext = self.page_end_align(etext)
            self.insert_region(stext, etext - stext, "kernel .text")
        else:
            if klayout.text_base in self.regions:
                self.regions[klayout.text_base].add_description("maybe kernel .text")

        # .rodata
        start_rodata = Ksym.get_addr("__start_rodata")
        end_rodata = Ksym.get_addr("__end_rodata")
        if start_rodata and end_rodata:
            start_rodata = self.page_start_align(start_rodata)
            end_rodata = self.page_end_align(end_rodata)
            self.insert_region(start_rodata, end_rodata - start_rodata, "kernel .rodata")
        else:
            # In a 32-bit environment, the range of rodata may not be measured correctly, so it is not used.
            if is_64bit():
                if klayout.ro_base in self.regions:
                    self.regions[klayout.ro_base].add_description("maybe kernel .rodata")

        # .data
        sdata = Ksym.get_addr("_sdata")
        edata = Ksym.get_addr("_edata")
        if sdata and edata:
            sdata = self.page_start_align(sdata)
            edata = self.page_end_align(edata)
            self.insert_region(sdata, edata - sdata, "kernel .data")
        else:
            # In a 32-bit environment, the range of data may not be measured correctly, so it is not used.
            if is_64bit():
                if klayout.rw_base in self.regions:
                    self.regions[klayout.rw_base].add_description("maybe kernel .data")
        return

    def resolve_direct_map(self):
        self.quiet_info("Resolving direct map")

        PAGE_OFFSET = KernelAddressHeuristicFinder.get_PAGE_OFFSET()
        PAGE_OFFSET_END = KernelAddressHeuristicFinder.get_PAGE_OFFSET_END()
        if PAGE_OFFSET and PAGE_OFFSET_END:
            self.insert_region_range(PAGE_OFFSET, PAGE_OFFSET_END, "physmap")
        return

    def resolve_vmalloc(self):
        self.quiet_info("Resolving vmalloc")

        VMALLOC_START = KernelAddressHeuristicFinder.get_VMALLOC_START()
        VMALLOC_END = KernelAddressHeuristicFinder.get_VMALLOC_END()
        if VMALLOC_START and VMALLOC_END:
            self.insert_region_range(VMALLOC_START, VMALLOC_END, "vmalloc")
        return

    def resolve_vmemmap(self):
        if is_x86_64() or is_arm64() or is_riscv():
            self.quiet_info("Resolving vmemmap")
            VMEMMAP_START = KernelAddressHeuristicFinder.get_VMEMMAP_START()
            VMEMMAP_END = KernelAddressHeuristicFinder.get_VMEMMAP_END()
            if VMEMMAP_START and VMEMMAP_END:
                self.insert_region_range(VMEMMAP_START, VMEMMAP_END, "vmemmap(=page[])")

        elif is_x86_32() or is_arm32():
            if KernelAddressHeuristicFinder.consts().CONFIG_FLATMEM:
                self.quiet_info("Resolving mem_map")
                mem_map = KernelAddressHeuristicFinder.consts().mem_map
                mem_map = self.page_start_align(mem_map)
                size = self.get_mem_map_size(mem_map)
                if size is not None:
                    self.insert_region(mem_map, size, "mem_map(=page[])")
                    return
                # already there
                if mem_map in self.regions:
                    self.regions[mem_map].add_description("mem_map(=page[])")
                    return
                # require division
                for _key, r in sorted(self.regions.items()):
                    if r.addr_start <= mem_map < r.addr_end:
                        size = r.addr_end - mem_map
                        self.insert_region(mem_map, size, "mem_map(=page[])")
                        return

            elif KernelAddressHeuristicFinder.consts().CONFIG_SPARSEMEM:
                self.quiet_info("Resolving mem_section")
                mem_section = KernelAddressHeuristicFinder.consts().mem_section
                NR_MEM_SECTIONS = KernelAddressHeuristicFinder.consts().NR_MEM_SECTIONS
                sizeof_mem_section = KernelAddressHeuristicFinder.consts().sizeof_mem_section
                SECTION_HAS_MEM_MAP = KernelAddressHeuristicFinder.consts().SECTION_HAS_MEM_MAP
                SECTION_MAP_MASK = KernelAddressHeuristicFinder.consts().SECTION_MAP_MASK
                PFN_SECTION_SHIFT = KernelAddressHeuristicFinder.consts().PFN_SECTION_SHIFT
                sizeof_struct_page = KernelAddressHeuristicFinder.consts().sizeof_struct_page
                if sizeof_struct_page is None:
                    self.quiet_warn("Could not find sizeof(struct page)")
                    return
                section_map_size = sizeof_struct_page << PFN_SECTION_SHIFT
                # parse mem_section
                for i in range(NR_MEM_SECTIONS):
                    section_mem_map = read_int_from_memory(mem_section + sizeof_mem_section * i, safe=True)
                    if section_mem_map is None or not section_mem_map & SECTION_HAS_MEM_MAP:
                        continue
                    # section_mem_map is biased by the first pfn of the section
                    page_array = AddressUtil.normalize_address((section_mem_map & SECTION_MAP_MASK) + section_map_size * i)
                    if not is_valid_addr(page_array):
                        continue
                    self.insert_region(page_array, section_map_size, "section_mem_map(=page[])")

        elif is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
            VMEMMAP_START = KernelAddressHeuristicFinder.get_VMEMMAP_START()
            VMEMMAP_END = KernelAddressHeuristicFinder.get_VMEMMAP_END()
            if VMEMMAP_START and VMEMMAP_END:
                self.quiet_info("Resolving vmemmap")
                self.insert_region_range(VMEMMAP_START, VMEMMAP_END, "vmemmap(=page[])")
                return

            # FLATMEM places mem_map in the direct map, and its first page describes PAGE_OFFSET
            self.quiet_info("Resolving mem_map")
            PAGE_OFFSET = KernelAddressHeuristicFinder.get_PAGE_OFFSET()
            if PAGE_OFFSET is None:
                return
            mem_map = Kernel.virt2page(PAGE_OFFSET)
            if mem_map is None:
                return
            mem_map = self.page_start_align(mem_map)
            size = self.get_mem_map_size(mem_map)
            if size is not None:
                self.insert_region(mem_map, size, "mem_map(=page[])")
                return
            # already there
            if mem_map in self.regions:
                self.regions[mem_map].add_description("mem_map(=page[])")
                return
            # require division
            for _key, r in sorted(self.regions.items()):
                if r.addr_start <= mem_map < r.addr_end:
                    size = r.addr_end - mem_map
                    self.insert_region(mem_map, size, "mem_map(=page[])")
                    return
        return

    def get_mem_map_size(self, mem_map):
        """Return the size of mem_map from the number of pfns (see KernelPage.initialize for the range), or None.
        The region that has mem_map (e.g., the lowmem) continues after it."""
        resolver = Kernel.page()
        if not resolver.initialize() or resolver.max_pfn is None:
            return None
        mem_map_end = mem_map + (resolver.max_pfn - resolver.min_pfn) * resolver.sizeof_struct_page
        return self.page_end_align(mem_map_end) - mem_map

    def resolve_ldt(self):
        if not is_x86():
            return

        self.quiet_info("Resolving ldt")
        if is_x86():
            LDT_BASE_ADDR = KernelAddressHeuristicFinder.consts().LDT_BASE_ADDR
            LDT_END_ADDR = KernelAddressHeuristicFinder.consts().LDT_END_ADDR
            if LDT_BASE_ADDR and LDT_END_ADDR:
                self.insert_region_range(LDT_BASE_ADDR, LDT_END_ADDR, "ldt")
        return

    def resolve_module(self):
        self.quiet_info("Resolving module")
        MODULES_VADDR = KernelAddressHeuristicFinder.consts().MODULES_VADDR
        MODULES_END = KernelAddressHeuristicFinder.consts().MODULES_END
        if MODULES_VADDR and MODULES_END:
            self.insert_region_range(MODULES_VADDR, MODULES_END, "modules")
        return

    def resolve_cpu_entry(self):
        if not is_x86():
            return

        self.quiet_info("Resolving cpu entry")
        if is_x86():
            CPU_ENTRY_AREA_BASE = KernelAddressHeuristicFinder.consts().CPU_ENTRY_AREA_BASE
            CPU_ENTRY_AREA_END = KernelAddressHeuristicFinder.consts().CPU_ENTRY_AREA_END
            if CPU_ENTRY_AREA_BASE and CPU_ENTRY_AREA_END:
                self.insert_region_range(CPU_ENTRY_AREA_BASE, CPU_ENTRY_AREA_END, "cpu_entry")
        return

    def resolve_efi(self):
        if not is_x86_64():
            return

        self.quiet_info("Resolving efi")
        if is_x86_64():
            EFI_VA_START = KernelAddressHeuristicFinder.consts().EFI_VA_START
            EFI_VA_END = KernelAddressHeuristicFinder.consts().EFI_VA_END
            if EFI_VA_START and EFI_VA_END:
                # EFI_VA_START (-4GB) is above EFI_VA_END (-68GB), since the region grows down
                self.insert_region_range(EFI_VA_END, EFI_VA_START, "efi")
        return

    def resolve_dtb(self):
        if not is_arm32():
            return

        self.quiet_info("Resolving device tree blob")
        if is_arm32():
            DTB_START = KernelAddressHeuristicFinder.consts().DTB_START
            DTB_END = KernelAddressHeuristicFinder.consts().DTB_END
            if DTB_START and DTB_END:
                self.insert_region_range(DTB_START, DTB_END, "dtb")
        return

    def resolve_reserved(self):
        if not is_arm32():
            return

        self.quiet_info("Resolving reserved")
        if is_arm32():
            RESERVED_START = KernelAddressHeuristicFinder.consts().RESERVED_START
            RESERVED_END = KernelAddressHeuristicFinder.consts().RESERVED_END
            if RESERVED_START and RESERVED_END:
                self.insert_region_range(RESERVED_START, RESERVED_END, "reserved")
        return

    def resolve_fixmap(self):
        self.quiet_info("Resolving fixmap")
        FIXADDR_START = KernelAddressHeuristicFinder.consts().FIXADDR_START
        FIXADDR_TOP = KernelAddressHeuristicFinder.consts().FIXADDR_TOP
        if FIXADDR_START and FIXADDR_TOP:
            self.insert_region_range(FIXADDR_START, FIXADDR_TOP, "fixmap")
        elif is_x86_64():
            self.quiet_warn("Could not determine the permanent fixmap boundary; load matching kernel debug information")
        return

    def resolve_vsyscall(self):
        if not is_x86_64():
            return

        self.quiet_info("Resolving vsyscall")
        if is_x86_64():
            VSYSCALL_ADDR = KernelAddressHeuristicFinder.consts().VSYSCALL_ADDR
            VSYSCALL_END = KernelAddressHeuristicFinder.consts().VSYSCALL_END
            if VSYSCALL_ADDR and VSYSCALL_END:
                self.insert_region_range(VSYSCALL_ADDR, VSYSCALL_END, "vsyscall")
        return

    def resolve_pci(self):
        if not is_arm64():
            return

        self.quiet_info("Resolving pci")
        if is_arm64():
            PCI_IO_START = KernelAddressHeuristicFinder.consts().PCI_IO_START
            PCI_IO_END = KernelAddressHeuristicFinder.consts().PCI_IO_END
            if PCI_IO_START and PCI_IO_END:
                self.insert_region_range(PCI_IO_START, PCI_IO_END, "pci")
        return

    def resolve_vector(self):
        if not is_arm32():
            return

        self.quiet_info("Resolving vector")
        if is_arm32():
            self.insert_region_range(0xffff_0000, 0xffff_1000, "vector")
        return

    def resolve_buddy(self):
        if self.args.verbose < 1:
            self.quiet_warn("Resolving buddy: skipped (args.verbose < 1)")
            return

        self.quiet_info("Resolving buddy")

        # the free pages that `buddy-dump --sort` lists
        kversion = Kernel.version()
        if kversion is None or kversion < "3.0":
            return
        kbuddy = Kernel.buddy()
        try:
            nodes = kbuddy.get_nodes(quiet=True)
            if nodes is None:
                return
            free_pages = []
            for entry in kbuddy.get_sorted_entries(nodes):
                virt = kbuddy.get_entry_addresses(entry)["virt"]
                free_pages.append((virt, entry["size"], entry["cpu_num"]))
        except gdb.error:
            return

        for virt, size, cpu_num in free_pages:
            if virt is None: # HighMem (x86_32, ARM32, MIPS32, PPC32) has no virt
                continue

            if cpu_num is not None:
                description = "free page in buddy allocator (pcp, cpu={:d})".format(cpu_num)
            else:
                description = "free page in buddy allocator"
            self.insert_region(virt, size, description, merge=False)
        return

    def resolve_kstack(self):
        self.quiet_info("Resolving kstack")

        ktask = Kernel.task()
        if not ktask.initialize(threads=True):
            return
        tasks = ktask.get_tasks(include_current=True, threads=ktask.enabled["threads"])
        tasks = [info for info in tasks if info["kstack"] is not None]

        # calc kstack size
        kstack_size = ktask.get_kstack_size()
        if kstack_size is None:
            # from the address pattern of kstacks
            kstacks = sorted({info["kstack"] & 0xffff for info in tasks})
            kstack_size = min(
                (b - a for a, b in zip(kstacks, kstacks[1:])), default=KernelAddressHeuristicFinder.consts().PAGE_SIZE * 2
            )

        # kstack
        for info in tasks:
            description = "kstack PID:{:d} ({:s})".format(info["pid"], info["comm"])
            self.insert_region(info["kstack"], kstack_size, description)
        return

    def resolve_userland(self):
        self.quiet_info("Resolving userland")

        # If current is a kernel thread, the userland memory map details will not be displayed.
        # Even if you are in a kernel thread, you may be able to see the userland memory map,
        # but it takes time to identify which process it belongs to.
        curr_task = KernelTask.get_current_task()
        if not curr_task:
            return

        ktask = Kernel.task()
        if not ktask.initialize(maps=True) or "maps" in ktask.disabled:
            return
        # current may be a thread other than the group leader, which the tasks of init_task do not have
        task = ktask.get_task_info(curr_task, user_only=True)
        if not task:
            return
        pid, comm = task["pid"], task["comm"]
        maps = ktask.kmm.get_task_maps(curr_task)
        for message in ktask.kmm.pop_warnings():
            self.quiet_warn(message)
        # s390x has the user regions apart from the kernel ones
        if is_s390x():
            kernel_regions, self.regions = self.regions, self.user_regions
        for vm_area in maps:
            description = "PID:{:d} ({:s}) {:s}".format(pid, comm, vm_area.file)
            self.insert_region(vm_area.start, vm_area.end - vm_area.start, description.rstrip())
        if is_s390x():
            self.user_regions, self.regions = self.regions, kernel_regions
        return

    def resolve_full_slub(self):
        if self.args.verbose < 2:
            self.quiet_warn("Resolving full slub: skipped (args.verbose < 2)")
            return
        self.quiet_info("Resolving full slub (skip if target region size >= 0x200000)")

        old_regions = list(self.regions.items())[::]
        for _region_addr, region in ProgressBar(old_regions):
            if "slab cache" in region.description:
                continue
            # x86_32 without PAE and ARMv5 have no XN, so the writable region may be executable
            if "w" not in region.perm:
                continue
            if region.size >= 0x20_0000: # heuristic threshold
                continue
            current = region.addr_start
            while current < region.addr_end:
                try:
                    obj = Kernel.slab_contains().get_slab_object(current)
                except gdb.error:
                    break
                # only the head page of a slab, whose first object may be after red_left_pad (e.g., slub_debug=Z)
                if obj.get("base") != current or obj["error"] not in (None, "before first object"):
                    current += KernelAddressHeuristicFinder.consts().PAGE_SIZE
                    continue

                name = obj["name"]
                # something is wrong
                if name and not all(x in String.STRING_PRINTABLE for x in name):
                    current += KernelAddressHeuristicFinder.consts().PAGE_SIZE
                    continue

                num_pages = obj["num_pages"]
                # something is wrong
                if num_pages == 0:
                    current += KernelAddressHeuristicFinder.consts().PAGE_SIZE
                    continue

                description = "slab cache ({:s}; full)".format(name)
                total_page_size = KernelAddressHeuristicFinder.consts().PAGE_SIZE * num_pages

                self.insert_region(current, total_page_size, description, merge=False)
                current += total_page_size
        return

    def resolve_slub(self):
        if self.args.verbose < 1:
            self.quiet_warn("Resolving slub: skipped (args.verbose < 1)")
            return
        self.quiet_info("Resolving slub")

        _, caches = Kernel.get_slab_caches()
        page_size = KernelAddressHeuristicFinder.consts().PAGE_SIZE
        for cache in caches or []:
            for page, _ in KernelSlub.get_cache_pages(cache):
                # a NULL page of a cpu (readable on s390x) is not parsed and has no virt_addr
                if page.get("virt_addr"):
                    description = "slab cache ({:s})".format(cache["name"])
                    self.insert_region(page["virt_addr"], page["num_pages"] * page_size, description, merge=False)

        self.resolve_full_slub()
        return

    def resolve_slab(self):
        if self.args.verbose < 1:
            self.quiet_warn("Resolving slab: skipped (args.verbose < 1)")
            return
        self.quiet_info("Resolving slab")

        _, caches = Kernel.get_slab_caches()
        page_size = KernelAddressHeuristicFinder.consts().PAGE_SIZE
        for cache in caches or []:
            for page in KernelSlab.get_cache_pages(cache):
                if is_valid_addr(page["address"]) and page.get("s_mem_base"):
                    description = "slab cache ({:s})".format(cache["name"])
                    self.insert_region(page["s_mem_base"], cache["pagesperslab"] * page_size, description, merge=False)
        return

    def resolve_slob(self):
        if self.args.verbose < 1:
            self.quiet_warn("Resolving slob: skipped (args.verbose < 1)")
            return
        self.quiet_info("Resolving slob")

        resolver = Kernel.slob()
        if not resolver.initialize():
            return
        _, freelist = resolver.walk_caches([])
        page_size = KernelAddressHeuristicFinder.consts().PAGE_SIZE
        for page in freelist["large"] + freelist["medium"] + freelist["small"]:
            if page["virt_addr"]:
                self.insert_region(page["virt_addr"], page["num_pages"] * page_size, "slab cache", merge=False)
        return

    def resolve_slub_tiny(self):
        if self.args.verbose < 1:
            self.quiet_warn("Resolving slub-tiny: skipped (args.verbose < 1)")
            return
        self.quiet_info("Resolving slub-tiny")

        _, caches = Kernel.get_slab_caches()
        page_size = KernelAddressHeuristicFinder.consts().PAGE_SIZE
        for cache in caches or []:
            for page in KernelSlubTiny.get_cache_pages(cache):
                if is_valid_addr(page["address"]) and page["virt_addr"]:
                    description = "slab cache ({:s})".format(cache["name"])
                    self.insert_region(page["virt_addr"], page["num_pages"] * page_size, description, merge=False)
        return

    def resolve_each_slab(self):
        allocator = Kernel.get_slab_type()
        if allocator == "SLUB":
            self.resolve_slub()
        elif allocator == "SLUB_TINY":
            self.resolve_slub_tiny()
        elif allocator == "SLAB":
            self.resolve_slab()
        elif allocator == "SLOB":
            self.resolve_slob()
        return

    def resolve_each_module(self):
        self.quiet_info("Resolving each module")

        for _module, module_name, regions in Kernel.modules().get_loaded() or []:
            for region_name, module_base, module_size in regions:
                if region_name == "core":
                    description = "kernel module ({:s})".format(module_name)
                else:
                    description = "kernel module ({:s} {:s})".format(module_name, region_name)
                self.insert_region(module_base, self.page_end_align(module_size), description)
        return

    def resolve_vdso(self):
        if self.args.verbose < 1:
            self.quiet_warn("Resolving vdso: skipped (args.verbose < 1)")
            return
        self.quiet_info("Resolving vdso")

        if is_x86_64():
            vdso_image_64 = KernelAddressHeuristicFinder.get_vdso_image_64()
            if vdso_image_64:
                vdso_start = read_int_from_memory(vdso_image_64)
                vdso_size = read_int_from_memory(vdso_image_64 + runtime.current_arch.ptrsize)
                self.insert_region(vdso_start, vdso_size, "vdso_image_64")

        if is_x86():
            vdso_image_32 = KernelAddressHeuristicFinder.get_vdso_image_32()
            if vdso_image_32:
                vdso_start = read_int_from_memory(vdso_image_32)
                vdso_size = read_int_from_memory(vdso_image_32 + runtime.current_arch.ptrsize)
                self.insert_region(vdso_start, vdso_size, "vdso_image_32")

        if is_x86_64():
            vdso_image_x32 = KernelAddressHeuristicFinder.get_vdso_image_x32()
            if vdso_image_x32:
                vdso_start = read_int_from_memory(vdso_image_x32)
                vdso_size = read_int_from_memory(vdso_image_x32 + runtime.current_arch.ptrsize)
                self.insert_region(vdso_start, vdso_size, "vdso_image_x32")

        if is_arm():
            vdso_start = KernelAddressHeuristicFinder.get_vdso_start()
            if vdso_start:
                vdso_size = KernelAddressHeuristicFinder.consts().PAGE_SIZE
                self.insert_region(vdso_start, vdso_size, "vdso_start")

        if is_arm64():
            vdso32_start = KernelAddressHeuristicFinder.get_vdso32_start()
            if vdso32_start:
                vdso_size = KernelAddressHeuristicFinder.consts().PAGE_SIZE
                self.insert_region(vdso32_start, vdso_size, "vdso32_start")

        if is_riscv():
            for start_name, end_name in (("vdso_start", "vdso_end"), ("compat_vdso_start", "compat_vdso_end")):
                start = Ksym.get_addr(start_name)
                end = Ksym.get_addr(end_name)
                if start and end and start < end:
                    self.insert_region_range(start, end, start_name)

        if is_ppc() or is_s390x() or is_loongarch64():
            # s390x ~v6.x has vdso64_start and vdso32_start too
            names = (("vdso_start", "vdso_end"), ("vdso32_start", "vdso32_end"), ("vdso64_start", "vdso64_end"))
            for start_name, end_name in names:
                start = Ksym.get_addr(start_name)
                end = Ksym.get_addr(end_name)
                if start and end and start < end:
                    self.insert_region_range(start, end, start_name)

        if is_mips():
            # struct mips_vdso_image begins with the data and the size of the image
            for name in ("vdso_image", "vdso_image_o32", "vdso_image_n32"):
                vdso_image = Ksym.get_addr(name)
                if vdso_image:
                    vdso_start = read_int_from_memory(vdso_image)
                    vdso_size = read_int_from_memory(vdso_image + runtime.current_arch.ptrsize)
                    self.insert_region(vdso_start, vdso_size, name)
        return

    def resolve_device_physmem(self):
        if self.args.verbose < 2:
            self.quiet_warn("Resolving device physmem: skipped (args.verbose < 2)")
            return
        self.quiet_info("Resolving device physmem")

        regions = QemuMonitor.get_mtree_regions("memory")
        if not regions:
            return

        maps = AddrMap.get_maps()
        if not maps:
            return

        for paddr, pend, _, name in regions:
            if pend <= paddr:
                continue

            device_name = "device ({:s})".format(name)

            # each mapping may cover only a part of the device
            entries = [e for e in maps if not e.walk_disabled and e.pstart is not None and e.pstart < pend and paddr < e.pend]
            ranges = []
            for entry in sorted(entries, key=lambda e: e.vstart):
                start = max(paddr, entry.pstart)
                end = min(pend, entry.pend)
                vstart = entry.p2v(start)
                vend = vstart + end - start
                if ranges and ranges[-1][1] == vstart:
                    ranges[-1] = (ranges[-1][0], vend)
                else:
                    ranges.append((vstart, vend))
            for start, end in ranges:
                self.insert_region_range(start, end, device_name)
        return

    def detect_zero_page(self):
        if self.args.verbose < 1:
            self.quiet_warn("Detecting zero page: skipped (args.verbose < 1)")
            return
        self.quiet_info("Detecting zero page")

        page_size = KernelAddressHeuristicFinder.consts().PAGE_SIZE
        z10 = b"\0" * 0x10
        cc10 = b"\xcc" * 0x10
        ff10 = b"\xff" * 0x10
        z1000 = b"\0" * page_size
        ff1000 = b"\xff" * page_size
        cc1000 = b"\xcc" * page_size
        # A read of a device may change it or kill QEMU (e.g., the TIMA and ESB pages of XIVE that PPC64 ioremaps)
        devices = []
        for start, end, attr, _ in QemuMonitor.get_mtree_regions("memory"):
            if "ram" not in attr and "rom" not in attr:
                devices.append((start, end))

        for r in self.regions.copy().values():
            if r.description != "":
                continue
            if r.size >= page_size * 0x10:
                continue
            for addr in range(r.addr_start, r.addr_end, page_size):
                if devices:
                    phys = AddrMap.v2p(addr)
                    if phys is not None and any(start <= phys < end for start, end in devices):
                        continue
                description = None
                x = read_memory(addr, 0x10, safe=True)
                if x is None:
                    description = "can not access"
                elif x in [z10, ff10, cc10]:
                    x = read_memory(addr, page_size, safe=True)
                    if x == z1000:
                        description = "0x00-filled"
                    elif x == cc1000:
                        description = "0xcc-filled"
                    elif x == ff1000:
                        description = "0xff-filled"
                if description is None:
                    continue

                addr_end = addr + page_size
                if addr_end > r.addr_end or self.regions.get(r.addr_start) is not r:
                    self.insert_region(addr, page_size, description)
                    continue
                if r.addr_start < addr:
                    self.regions[r.addr_start] = self.Region(r.addr_start, addr, r.perm)
                self.regions[addr] = self.Region(addr, addr_end, r.perm, description)
                if addr_end < r.addr_end:
                    r = self.Region(addr_end, r.addr_end, r.perm)
                    self.regions[addr_end] = r
        return

    def add_legend(self):
        if not self.args.quiet:
            fmt = "{:37s} {:18s} {:5s} {:s}"
            legend = ["Virtual address start-end", "Total size", "Perm", "Hint"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        if self.args.include_aliased_pages:
            # the arches whose pagewalk has --include-aliased-pages
            if is_x86_64() or is_loongarch64():
                pass
            else:
                err("Unsupported --include-aliased-pages option in this arch")
                return

        if Kernel.version() is None:
            err("Could not find Linux kernel")
            return

        # MIPS, PowerPC and LoongArch resolve the page size from the page tables, which may fail (e.g., MIPS XPA)
        if KernelAddressHeuristicFinder.consts().PAGE_SIZE is None:
            err("Failed to resolve the page size")
            return

        # initial regions
        self.regions, self.user_regions = self.get_regions()

        # add info
        self.out = []
        self.add_legend()
        self.resolve_userland()
        self.resolve_ldt()
        self.resolve_direct_map()
        self.resolve_vmalloc()
        self.resolve_vmemmap()
        self.resolve_cpu_entry()
        self.resolve_efi()
        self.resolve_dtb()
        self.resolve_kbase()
        self.resolve_kstack()
        self.resolve_module()
        self.resolve_fixmap()
        self.resolve_vsyscall()
        self.resolve_pci()
        self.resolve_vector()
        self.resolve_reserved()

        self.resolve_device_physmem()
        self.resolve_buddy()
        self.resolve_each_slab()
        self.resolve_each_module()
        self.resolve_vdso()
        self.detect_zero_page()

        self.merge_region()
        self.filter_region()

        # make output
        for _, r in sorted(self.regions.items()):
            self.out.append(str(r))
        # s390x has the user regions in another address space
        if self.user_regions:
            self.regions = self.user_regions
            self.merge_region()
            self.filter_region()
            for _, r in sorted(self.regions.items()):
                self.out.append(str(r))
        self.print_output()
        return
