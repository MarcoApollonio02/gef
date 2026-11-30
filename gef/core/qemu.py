"""QEMU monitor / physical-memory access helpers (Layer 1).

`read_physmem`/`write_physmem` read and write guest *physical* memory via
qemu-system (monitor `gpa2hva`, legacy `xp`, or a virt/phys MMU mode switch),
VMware (`monitor phys/virt`), KGDB (`physmap`) and KDB (`mdp`). `QemuMonitor`
collects `monitor info mtree` parsers (GIC addresses, secure-ram, SMRAM) and
the phy/virt MMU mode query; `is_supported_physmode`, `enable_phys` and
`disable_phys` wrap the `PhyMemMode` maintenance packets.

This module TOP-imports only from already-extracted Layer-1 modules
(address, cache, color, config, memory). References to not-yet-extracted
modules (`process`, `pagewalk`, `utils`) are late-imported inside the
referencing function/method.
"""
import contextlib
import gdb
import json
import re

from gef.core import runtime

from gef.core.address import AddressUtil, Endian
from gef.core.cache import Cache
from gef.core.color import err, info, warn
from gef.core.config import Config
from gef.core.memory import MemoryCache, read_memory, write_memory


def read_physmem(paddr, size, already_physmode=False):
    """Return a `size` long byte array with the copy of the physical memory at `paddr`."""

    def transparent_read(paddr, size):
        try:
            with QemuMonitor.use_mmu_mode("phys") as available:
                if not available:
                    return None
                return MemoryCache.read_raw(paddr, size)
        except Exception:
            pass
        return None

    def qemu_system_proc_mem(paddr, size):
        from gef.core.process import Pid
        qemu_system_pid = Pid.get_pid()
        if qemu_system_pid is None:
            return None
        ranges = QemuMonitor.get_physical_memory_ranges()
        current = paddr
        end = paddr + size
        out = []
        try:
            with open("/proc/{:d}/mem".format(qemu_system_pid), "rb") as fd:
                while current < end:
                    region_end = next((stop for start, stop in ranges if start <= current < stop), None)
                    if region_end is None:
                        return None
                    read_size = min(end, region_end) - current
                    res = gdb.execute("monitor gpa2hva {:#x}".format(current), to_string=True)
                    r = re.search("is (0x[0-9a-f]+)", res)
                    if not r:
                        return None
                    fd.seek(int(r.group(1), 16))
                    data = fd.read(read_size)
                    if len(data) != read_size:
                        return None
                    out.append(data)
                    current += read_size
        except (gdb.error, OSError, ValueError, OverflowError):
            return None
        return b"".join(out)

    def qemu_system_use_xp(paddr, size):
        # for older than qemu 4.1.0
        try:
            res = gdb.execute("monitor xp/{:d}xb {:#x}".format(size, paddr), to_string=True)
            """
            gef> monitor xp/16xb 0
            0000000000000000: 0x53 0xff 0x00 0xf0 0x53 0xff 0x00 0xf0
            0000000000000008: 0xc3 0xe2 0x00 0xf0 0x53 0xff 0x00 0xf0
            """
        except gdb.error:
            return None
        out = b""
        for line in res.splitlines():
            if not line:
                continue
            data = line.split()[1:]
            try:
                out += bytes([int(x, 16) for x in data])
            except ValueError:
                return None
        return out

    def kgdb_use_physmap(paddr, size):
        from gef.core.pagewalk import KernelAddressHeuristicFinder
        from gef.core.process import is_arm64, is_x86_64
        # Use workaround value if provided. Useful if KGDB does not expose system registers.
        physmap = Config.get("gef.physmap_base_for_read_physmem_kgdb_work_around")
        if physmap == 0:
            if is_arm64():
                # On arm64, calculate physmap address based on PAGE_OFFSET and memstart_addr.
                # This requires access to TCR_EL1 register to calculate PAGE_OFFSET.
                physmap = KernelAddressHeuristicFinder.consts().physmap_base
            elif is_x86_64():
                physmap = KernelAddressHeuristicFinder.get_PAGE_OFFSET()
            else:
                return None
            if physmap is None:
                return None

        vaddr = physmap + paddr
        return read_memory(vaddr, size, safe=True)

    def kdb_use_mdp(paddr, size):
        # for KDB; not supported by KGDB
        # Note: `mdp` command can only handle aligned addresses.
        paddr_aligned = paddr & ~0xf
        from gef.core.utils import align
        read_n_line = align(size + (paddr - paddr_aligned), 16) // 16
        try:
            res = gdb.execute("monitor mdp {:#x} {:d}".format(paddr_aligned, read_n_line), to_string=True)
            """
            gef> monitor mdp 0 2
            phys 0x0000000000000000 f000ff53f000ff53 f000ff53f000e2c3   S...S.......S...
            phys 0x0000000000000010 f000ff54f000ff53 f000ff53f0008488   S...T.......S...
            """
        except gdb.error:
            return None
        out = b""
        for line in res.splitlines():
            if not line:
                continue
            if line.endswith("zero suppressed"):
                start, end = AddressUtil.parse_string_range(line.split(" ")[0])
                zlen = (end + 1) - start
                out += b"\x00" * zlen
                continue
            words = line.split()[2:]
            if not words:
                continue
            word_size = len(words[0]) // 2
            for word in words[:16 // word_size]:
                out += int(word, 16).to_bytes(word_size, Endian.endian_str())
        return out[paddr & 0xf:][:size]

    # ----

    from gef.core.process import is_kdb, is_kgdb, is_qemu_system, is_vmware

    if size == 0:
        return b""

    if QemuMonitor.check_gic_address(paddr, size, physical=True):
        return None

    if already_physmode:
        try:
            return MemoryCache.read_raw(paddr, size)
        except gdb.MemoryError:
            pass

    if is_qemu_system():
        out = qemu_system_proc_mem(paddr, size)
        if out is not None and len(out) == size:
            return out
        if is_supported_physmode():
            out = transparent_read(paddr, size)
            if out is not None and len(out) == size:
                return out
        out = qemu_system_use_xp(paddr, size)
        if out is not None and len(out) == size:
            return out
        return None

    if is_vmware():
        return transparent_read(paddr, size)

    if is_kgdb():
        out = kgdb_use_physmap(paddr, size) # fast path
        if out:
            return out
        if is_kdb():
            return kdb_use_mdp(paddr, size) # slow path

    return None


def write_physmem(paddr, data, already_physmode=False):
    """Write `data` at physical memory address `paddr`."""

    def transparent_write(paddr, data):
        try:
            with QemuMonitor.use_mmu_mode("phys") as available:
                if not available:
                    return None
                return write_memory(paddr, data)
        except Exception:
            pass
        return None

    def qemu_system_proc_mem(paddr, data):
        from gef.commands.kernel.trustzone import TemporaryDummyBreakpoint
        from gef.core.process import Pid, is_kvm_enabled
        qemu_system_pid = Pid.get_pid()
        if qemu_system_pid is None:
            return None
        ranges = QemuMonitor.get_physical_memory_ranges()
        parts = []
        current = paddr
        end = paddr + len(data)
        try:
            while current < end:
                region_end = next((stop for start, stop in ranges if start <= current < stop), None)
                if region_end is None:
                    return None
                res = gdb.execute("monitor gpa2hva {:#x}".format(current), to_string=True)
                match = re.search("is (0x[0-9a-f]+)", res)
                if not match:
                    return None
                write_size = min(end, region_end) - current
                parts.append((int(match.group(1), 16), data[current - paddr:current - paddr + write_size]))
                current += write_size
            with open("/proc/{:d}/mem".format(qemu_system_pid), "r+b") as fd:
                for hva, part in parts:
                    fd.seek(hva)
                    fd.write(part)
        except (gdb.error, OSError, ValueError, OverflowError):
            return None
        finally:
            Cache.flush_gdb_dcache()
            MemoryCache.reset()
        if not is_kvm_enabled():
            TemporaryDummyBreakpoint()
        return len(data)

    # ----

    from gef.core.process import is_qemu_system, is_vmware

    if len(data) == 0:
        return 0

    if already_physmode:
        try:
            return write_memory(paddr, data)
        except gdb.MemoryError:
            pass

    if not is_qemu_system() and not is_vmware(): # kgdb is unsupported
        return None

    if is_supported_physmode():
        ret = transparent_write(paddr, data)
        if ret is not None:
            return ret

    if is_qemu_system():
        return qemu_system_proc_mem(paddr, data)
    return None


class QemuMonitor:
    """A collection of utility functions that are related to qemu-monitor."""

    @staticmethod
    def execute_monitor(command):
        """Execute a monitor command for the CPU selected by GDB."""
        thread = gdb.selected_thread()
        if thread is None:
            return gdb.execute("monitor {:s}".format(command), to_string=True)
        gdb.execute("monitor cpu {:d}".format(thread.num - 1), to_string=True)
        try:
            return gdb.execute("monitor {:s}".format(command), to_string=True)
        finally:
            gdb.execute("monitor cpu 0", to_string=True)

    @staticmethod
    def set_mips_architecture():
        from gef.core.process import is_remote_debug
        if not is_remote_debug():
            return
        res = gdb.execute("show architecture", to_string=True)
        if "auto" not in res or "mips" in res:
            return
        try:
            match = re.search(r'received: "(.*)"', gdb.execute("maintenance packet g", to_string=True))
            if match is None or len(match.group(1)) not in (292 * 2, 584 * 2):
                return
            registers = gdb.execute("monitor info registers", to_string=True)
            config_match = re.search(r"CP0 Status.*Config0 0x([0-9a-f]+)", registers, re.S)
            if config_match is None:
                return
            config0 = int(config_match.group(1), 16)
            endian = "big" if (config0 >> 15) & 1 else "little"
            release = {1: "r2", 2: "r6"}.get((config0 >> 10) & 7, "")
            arch = "mips:isa{:s}{:s}".format("64" if len(match.group(1)) == 584 * 2 else "32", release)
            gdb.execute("set endian {:s}".format(endian), to_string=True)
            gdb.execute("set architecture {:s}".format(arch), to_string=True)
            if arch.startswith("mips:isa64"):
                gdb.execute("set mips abi n64", to_string=True)
        except gdb.error:
            return
        info("Detected {:s}, {:s} endian".format(arch, endian))

    @staticmethod
    def set_ppc_endian():
        from gef.core.process import is_remote_debug
        if not is_remote_debug() or "powerpc" not in gdb.execute("show architecture", to_string=True):
            return
        res = gdb.execute("show endian", to_string=True)
        if "automatically" not in res:
            return
        try:
            registers = gdb.execute("monitor info registers", to_string=True)
        except gdb.error:
            return
        match = re.search(r"\bMSR ([0-9a-f]+)", registers)
        if match is None:
            return
        msr = int(match.group(1), 16)
        endian = "little" if msr & 1 else "big"
        if not msr & 1 and "HSRR0" in registers and ((msr >> 5) & 1) == 0:
            return
        if "currently {:s} endian".format(endian) in res:
            return
        gdb.execute("set endian {:s}".format(endian), to_string=True)
        info("Detected {:s} endian".format(endian))

    @staticmethod
    def set_s390x_endian():
        from gef.core.process import is_remote_debug
        if not is_remote_debug() or "s390" not in gdb.execute("show architecture", to_string=True):
            return
        res = gdb.execute("show endian", to_string=True)
        if "automatically" not in res or "currently big endian" in res:
            return
        gdb.execute("set endian big", to_string=True)
        info("Detected big endian")

    @staticmethod
    def set_loongarch_architecture():
        from gef.core.process import is_remote_debug
        if not is_remote_debug():
            return
        res = gdb.execute("show architecture", to_string=True)
        if "auto" not in res or "Loongarch" in res:
            return
        try:
            res = gdb.execute("maintenance packet qXfer:features:read:target.xml:0,ffb", to_string=True)
        except gdb.error:
            return
        if "<architecture>loongarch64</architecture>" not in res:
            return
        gdb.execute("set architecture Loongarch64", to_string=True)
        info("Detected Loongarch64")

    @staticmethod
    def set_sparc64_architecture():
        from gef.core.process import is_remote_debug
        if not is_remote_debug():
            return
        res = gdb.execute("show architecture", to_string=True)
        if "auto" not in res or "sparc" in res:
            return
        try:
            res = gdb.execute("maintenance packet qXfer:features:read:target.xml:0,ffb", to_string=True)
        except gdb.error:
            return
        if "sparc64-core.xml" not in res:
            return
        gdb.execute("set endian big", to_string=True)
        gdb.execute("set architecture sparc:v9", to_string=True)
        info("Detected sparc:v9, big endian")

    @staticmethod
    def set_sparc32_architecture():
        from gef.core.process import is_remote_debug
        if not is_remote_debug():
            return
        res = gdb.execute("show architecture", to_string=True)
        if "auto" not in res or "sparc" in res:
            return
        try:
            match = re.search(r'received: "(.*)"', gdb.execute("maintenance packet g", to_string=True))
            if match is None or len(match.group(1)) != 72 * 4 * 2:
                return
            registers = gdb.execute("monitor info registers", to_string=True)
        except gdb.error:
            return
        if not re.search(r"(?m)^psr: [0-9a-f]+ .* wim: ", registers):
            return
        gdb.execute("set endian big", to_string=True)
        gdb.execute("set architecture sparc", to_string=True)
        info("Detected sparc, big endian")

    @staticmethod
    @Cache.cache_until_next(per_inferior=True)
    def get_mtree_regions(address_space=None):
        """Return FlatView regions as exclusive ``(start, end, attr, name)`` tuples."""
        try:
            res = gdb.execute("monitor info mtree -f", to_string=True)
        except gdb.error:
            return []
        regions = []
        for view in re.split(r"(?m)^FlatView", res):
            if address_space is not None and 'AS "{:s}"'.format(address_space) not in view:
                continue
            for start, end, attr, name in re.findall(
                    r"(?m)^  ([0-9a-f]+)-([0-9a-f]+) \(([^)]*)\): (.*?)\r?$", view):
                regions.append((int(start, 16), int(end, 16) + 1, attr, name))
        return regions

    @staticmethod
    @Cache.cache_until_next(per_inferior=True)
    def get_physical_memory_ranges():
        return [(start, end) for start, end, _, _ in QemuMonitor.get_mtree_regions("memory")]

    @staticmethod
    @Cache.cache_this_session(per_inferior=True)
    def get_cpu_property(name):
        """Return the QOM property `name` of the first CPU that has it, decoded from the JSON of `monitor qom-get`.
        Return None if it is unavailable, e.g. QEMU before 5.1 has no qom-get in HMP."""
        from gef.core.process import is_qemu_system
        if not is_qemu_system():
            return None
        try:
            res = gdb.execute("monitor info qom-tree", to_string=True)
        except gdb.error:
            return None
        for obj in QemuMonitor.parse_qom_tree(res):
            if not obj["type"].endswith("-cpu"):
                continue
            try:
                value = gdb.execute("monitor qom-get {:s} {:s}".format(obj["path"], name), to_string=True)
                return json.loads(value)
            except (gdb.error, ValueError):
                continue
        return None

    @staticmethod
    def parse_qom_tree(output):
        objects = []
        parents = []
        for line in output.splitlines():
            match = re.match(r"^( *)/(.*) \(([^()]*)\)\s*$", line)
            if match is None:
                continue

            indent = len(match.group(1))
            while parents and parents[-1][0] >= indent:
                parents.pop()
            if parents:
                parent_path = parents[-1][1]
            else:
                parent_path = ""
            name = match.group(2)
            path = "{:s}/{:s}".format(parent_path, name)
            obj = {"name": name, "type": match.group(3), "path": path}
            objects.append(obj)
            parents.append((indent, path))
        return objects

    @staticmethod
    def gva2gpa(address):
        """Translate through the selected CPU's page tables, or return None."""
        try:
            res = QemuMonitor.execute_monitor("gva2gpa {:#x}".format(address))
        except gdb.error:
            return None
        match = re.search(r"gpa: (0x[0-9a-fA-F]+|0)\b", res)
        if match:
            return int(match.group(1), 16)
        return None

    @staticmethod
    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_x86_segments():
        try:
            res = QemuMonitor.execute_monitor("info registers")
        except gdb.error:
            return {}
        segments = {}
        for name, selector, base, flags in re.findall(
                r"^(CS|SS|DS|ES|FS|GS)\s*=\s*([0-9a-f]+)\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)",
                res, re.I | re.M):
            segments[name.upper()] = (int(selector, 16), int(base, 16), int(flags, 16))
        base, limit = QemuMonitor.parse_x86_descriptor_table_register(res, "GDT")
        if base is not None:
            segments["GDT"] = (base, limit)
        ldt = QemuMonitor.parse_x86_system_segment(res, "LDT")
        if ldt and not ldt["base_truncated"]:
            segments["LDT"] = (ldt["base"], ldt["limit"])
        cr0 = re.search(r"\bCR0=([0-9a-f]+)", res, re.I)
        flags = re.search(r"\bEFL=([0-9a-f]+)", res, re.I)
        vm86 = flags is not None and int(flags.group(1), 16) & (1 << 17)
        segments["protected"] = bool(cr0 and int(cr0.group(1), 16) & 1 and not vm86)
        return segments

    @staticmethod
    def parse_x86_descriptor_table_register(registers, name):
        match = re.search(r"^{:s}\s*=\s*([0-9a-f]+)\s+([0-9a-f]+)".format(name), registers, re.I | re.M)
        if not match:
            return None, None
        return int(match.group(1), 16), int(match.group(2), 16)

    @staticmethod
    def parse_x86_system_segment(registers, name):
        match = re.search(
            r"^{:s}\s*=\s*([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)".format(name),
            registers, re.I | re.M,
        )
        if not match:
            return None
        selector, base, limit, flags = [int(value, 16) for value in match.groups()]
        efer = re.search(r"\bEFER=([0-9a-f]+)", registers, re.I)
        truncated = bool(selector & ~3 and efer and int(efer.group(1), 16) & (1 << 10)
                         and len(match.group(2)) <= 8)
        return {"selector": selector, "base": base, "limit": limit, "flags": flags, "base_truncated": truncated}

    @staticmethod
    def infer_x86_ldt_base(registers, ldtr):
        base, limit = QemuMonitor.parse_x86_descriptor_table_register(registers, "GDT")
        offset = ldtr["selector"] & ~7
        if base is None or ldtr["selector"] & 4 or offset == 0:
            return None
        if limit > 0xffff or offset + 15 > limit:
            return None
        from gef.core.utils import GefUtil  # utils imports this module
        try:
            data = GefUtil.read_x86_descriptor_table(base + offset, 16)
        except gdb.error:
            return None
        if len(data) != 16:
            return None
        descriptor = int.from_bytes(data, "little")
        flags = (descriptor >> 32) & 0x00ffff00
        if (flags >> 8) & 0x1f != 2 or not flags & (1 << 15) or descriptor >> 96:
            return None
        limit = (descriptor & 0xffff) | ((descriptor >> 32) & 0xf0000)
        if flags & (1 << 23):
            limit = (limit << 12) | 0xfff
        base = ((descriptor >> 16) & 0xffffff) | ((descriptor >> 32) & 0xff000000)
        if base != ldtr["base"] or limit != ldtr["limit"] or flags != ldtr["flags"]:
            return None
        return base | (((descriptor >> 64) & 0xffffffff) << 32)

    @staticmethod
    @Cache.cache_this_session(cache_None=False)
    def get_gic_addrs():
        """Return physical addresses of ARM GIC(General Interrupt Controller) and the devices like it.
        QEMU crashes when the gdb stub reads the GICv2 of a multi-core machine or the Cortex-A9 global timer
        (they need the current CPU), and reading the GIC CPU interface may acknowledge an interrupt."""
        # memory may be read before the architecture is known; do not cache that answer
        from gef.core.process import is_alive, is_arm32, is_arm64, is_qemu_system
        if not is_alive() or runtime.current_arch is None:
            return None

        if not is_qemu_system():
            return []

        if not is_arm32() and not is_arm64():
            return []

        gic_list = []
        for start, end, attr, name in QemuMonitor.get_mtree_regions():
            # gef> monitor info mtree -f # these are physical addresses
            #   0000000008000000-0000000008000fff (prio 0, i/o): gic_dist
            #   0000000008010000-0000000008011fff (prio 0, i/o): gic_cpu
            #   000000001e000200-000000001e00021f (prio 0, i/o): a9gtimer shared
            if attr.endswith("i/o") and re.match(r"gic_(dist|cpu|viface|vcpu)|a9gtimer", name):
                gic_list.append([start, end])
        return gic_list

    @staticmethod
    def check_gic_address(addr, length=1, physical=False):
        """Return True if [addr, addr + length) shares a 4KB page with get_gic_addrs().
        A page is checked as a whole, because MemoryCache reads the other registers of the page too."""
        if not QemuMonitor.get_gic_addrs():
            return False
        return any(QemuMonitor.is_gic_page(page, physical) for page in range(addr & ~0xfff, addr + length, 0x1000))

    @staticmethod
    @Cache.cache_this_session
    def is_gic_page(page, physical):
        # These devices are mapped at boot and kept mapped, so the answer is kept for the session.
        paddr = page
        if not physical:
            try:
                ret = gdb.execute("monitor gva2gpa {:#x}".format(page), to_string=True)
            except gdb.error:
                return False
            r = re.search(r"gpa: (0x\S+)", ret)
            if not r:
                return False
            paddr = int(r.group(1), 16) & ~0xfff
        return any(s < paddr + 0x1000 and paddr < e for s, e in QemuMonitor.get_gic_addrs())

    @staticmethod
    def get_current_mmu_mode():
        from gef.core.process import is_qemu_system, is_vmware
        if is_qemu_system():
            try:
                response = gdb.execute("maintenance packet qqemu.PhyMemMode", to_string=True, from_tty=False)
                if 'received: "0"' in response:
                    MemoryCache.set_default_namespace("virtual")
                    return "virt"
                elif 'received: "1"' in response:
                    MemoryCache.set_default_namespace("physical")
                    return "phys"
                else:
                    return False
            except gdb.error:
                return False
        elif is_vmware():
            try:
                MemoryCache.read_raw(0, 1)
                MemoryCache.set_default_namespace("physical")
                return "phys"
            except gdb.MemoryError:
                MemoryCache.set_default_namespace("virtual")
                return "virt"
        return None

    @staticmethod
    @contextlib.contextmanager
    def use_mmu_mode(target_mode):
        """Temporarily select QEMU/VMware virtual or physical memory mode."""
        if target_mode not in ("virt", "phys"):
            raise ValueError("Unsupported MMU mode: {!r}".format(target_mode))

        original_mode = QemuMonitor.get_current_mmu_mode()
        if original_mode is None:
            # not QEMU-system/VMware: memory is always virtual
            yield target_mode == "virt"
            return
        if original_mode not in ("virt", "phys"):
            # QEMU before 4.1 has no qqemu.PhyMemMode; memory stays virtual.
            yield target_mode == "virt"
            return
        if original_mode == target_mode:
            yield True
            return

        if target_mode == "phys":
            switch_mode = enable_phys
        else:
            switch_mode = disable_phys
        if original_mode == "phys":
            restore_mode = enable_phys
        else:
            restore_mode = disable_phys
        switched = switch_mode() is True
        try:
            yield switched
        finally:
            if switched and restore_mode() is not True:
                QemuMonitor.get_current_mmu_mode()
        return

    @staticmethod
    def get_secure_memory_map(verbose=False):
        from gef.core.process import Pid, ProcessMap
        # find secure-ram base
        ret = gdb.execute("monitor info mtree -f", to_string=True)
        for line in ret.splitlines():
            m = re.search(r"([0-9a-f]{16})-([0-9a-f]{16}).*: \S+.secure-ram", line)
            if m:
                secure_memory_base = int(m.group(1), 16)
                secure_memory_size = int(m.group(2), 16) + 1 - secure_memory_base
                if verbose:
                    info("secure memory base: {:#x}-{:#x} ({:#x} bytes)".format(
                        secure_memory_base,
                        secure_memory_base + secure_memory_size,
                        secure_memory_size,
                    ))
                break
        else:
            return None

        # find virtual address
        ret = gdb.execute("monitor gpa2hva {:#x}".format(secure_memory_base), to_string=True)
        r = re.search("is (0x[0-9a-f]+)", ret)
        if not r:
            return None
        secure_memory_page_addr = int(r.group(1), 16)

        # find target map of qemu-system's pid
        qemu_system_pid = Pid.get_pid()
        if qemu_system_pid is None:
            if verbose:
                err("Could not find the qemu-system pid")
            return None
        maps = ProcessMap.get_process_maps_linux(qemu_system_pid)
        for m in maps:
            if m.page_start != secure_memory_page_addr:
                continue
            if m.size != secure_memory_size:
                continue
            if verbose:
                info("secure memory page of pid {:d}: {:#x}".format(qemu_system_pid, m.page_start))
            m.sm_base = secure_memory_base
            m.sm_size = secure_memory_size
            return m
        return None

def is_supported_physmode():
    """GDB mode determination function for physmem support."""
    return QemuMonitor.get_current_mmu_mode() in ["virt", "phys"]


def enable_phys():
    from gef.core.process import is_qemu_system, is_vmware
    if is_qemu_system():
        gdb.execute("maintenance packet Qqemu.PhyMemMode:1", to_string=True, from_tty=False)
        response = gdb.execute("maintenance packet qqemu.PhyMemMode", to_string=True, from_tty=False)
        Cache.flush_gdb_dcache()
        success = 'received: "1"' in response
        if success:
            MemoryCache.set_default_namespace("physical")
        return success
    elif is_vmware():
        gdb.execute("monitor phys", to_string=True)
        Cache.flush_gdb_dcache()
        MemoryCache.set_default_namespace("physical")
        return True
    return None


def disable_phys():
    from gef.core.process import is_qemu_system, is_vmware
    if is_qemu_system():
        gdb.execute("maintenance packet Qqemu.PhyMemMode:0", to_string=True, from_tty=False)
        response = gdb.execute("maintenance packet qqemu.PhyMemMode", to_string=True, from_tty=False)
        Cache.flush_gdb_dcache()
        success = 'received: "0"' in response
        if success:
            MemoryCache.set_default_namespace("virtual")
        return success
    elif is_vmware():
        gdb.execute("monitor virt", to_string=True)
        Cache.flush_gdb_dcache()
        MemoryCache.set_default_namespace("virtual")
        return True
    return None


class SystemManagementMemory:

    @staticmethod
    @Cache.cache_until_next(per_inferior=True)
    def get_smram_map():

        from gef.core.process import is_qemu_system, is_x86
        """Return the most useful SMRAM range as ``(base, size, label)``.
        QEMU names the protected range differently depending on the chipset and
        firmware (TSEG, HSEG, ABSEG, or SMRAM).  The flat memory tree is a more
        reliable source than assuming the architectural reset SMBASE.  Do not
        guess the range when QEMU does not expose a labelled region: firmware
        may have relocated SMBASE away from its architectural reset value.
        """
        if not is_qemu_system() or not is_x86():
            return None

        candidates = []
        rank = {"tseg": 4, "smram": 4, "hseg": 3, "abseg": 3}
        regions = QemuMonitor.get_mtree_regions()
        for base, end, _, region_name in regions:
            label = region_name.split(" ")[0]
            words = re.split(r"[^a-z0-9]+", label.lower())
            kind = next((name for name in rank if name in words), None)
            if kind is None or end <= base:
                continue
            candidates.append((rank[kind], end - base, base, label))

        if not candidates and regions:
            try:
                res = gdb.execute("monitor info mtree", to_string=True)
            except gdb.error:
                res = ""
            windows = []
            container_indent = None
            for line in res.splitlines():
                match = re.match(r"^( *)([0-9a-f]+)-([0-9a-f]+) \([^)]*\): (.*?)\s*$", line)
                if match is None:
                    container_indent = None
                    continue
                indent, start, end, name = len(match.group(1)), match.group(2), match.group(3), match.group(4)
                if name == "smram":
                    container_indent = indent
                    continue
                if container_indent is None or indent <= container_indent:
                    container_indent = None
                    continue
                alias = re.match(r"alias (\S+) @", name)
                if alias and "[disabled]" not in name:
                    windows.append((int(start, 16), int(end, 16) + 1, alias.group(1)))
            if windows:
                base, end, label = min(windows)
                candidates.append((rank["smram"], end - base, base, label))

        if candidates:
            _, size, base, label = max(candidates)
            return base, size, label
        return None

    @staticmethod
    @Cache.cache_until_next(per_cpu=True)
    def get_smm_monitor_state():

        from gef.core.process import is_qemu_system, is_x86
        """Return ``(state, token)`` from QEMU's current-CPU register dump.
        ``state`` is None when this QEMU version does not expose an SMM marker.
        """
        if not is_qemu_system() or not is_x86():
            return None, None
        try:
            output = QemuMonitor.execute_monitor("info registers")
        except gdb.error:
            return None, None

        match = re.search(r"\bSMM\s*=\s*(0x[0-9a-f]+|[0-9]+)\b", output, re.IGNORECASE)
        if match:
            token = match.group(1)
            if token.lower().startswith("0x"):
                base = 16
            else:
                base = 10
            value = int(token, base)
            return value != 0, "SMM={:d}".format(value)

        lowered = output.lower()
        for marker in ("in smm", "smmode"):
            if marker in lowered:
                return True, marker
        return None, None

    @staticmethod
    @Cache.cache_until_next(per_cpu=True)
    def get_smm_status():

        from gef.core.process import is_qemu_system, is_x86
        from gef.core.registers import get_register
        """Return details about the current CPU's SMM state.
        QEMU's explicit ``SMM=`` marker is authoritative.  Older builds without
        that marker fall back to checking whether the physical instruction address lies in SMRAM.
        """
        smram = SystemManagementMemory.get_smram_map()
        monitor_state, monitor_token = SystemManagementMemory.get_smm_monitor_state()
        pc = get_register("$pc")
        pc_phys = None
        pc_in_smram = None
        if smram is not None and pc is not None:
            cs = QemuMonitor.get_x86_segments().get("CS")
            if cs is not None:
                linear = pc if cs[2] & (1 << 21) else (cs[1] + pc) & 0xffffffff
                pc_phys = QemuMonitor.gva2gpa(linear)
        if smram is not None and pc_phys is not None:
            base, size, _ = smram
            pc_in_smram = base <= pc_phys < base + size

        if monitor_state is not None:
            state = monitor_state
            source = "qemu-monitor"
        elif pc_in_smram is not None:
            state = pc_in_smram
            source = "pc-range"
        else:
            state = None
            source = None

        return {
            "state": state,
            "source": source,
            "monitor_state": monitor_state,
            "monitor_token": monitor_token,
            "pc": pc,
            "pc_phys": pc_phys,
            "pc_in_smram": pc_in_smram,
            "smram": smram,
        }

    @staticmethod
    def read_smram_backing(base, size):

        from gef.core.process import Pid
        """Read SMRAM from QEMU's pc.ram backing, bypassing the TSEG blackhole."""
        smram = SystemManagementMemory.get_smram_map()
        if smram is None:
            return None
        smram_base, smram_size, _ = smram
        if not smram_base <= base or base + size > smram_base + smram_size:
            return None

        qemu_pid = Pid.get_pid()
        if qemu_pid is None:
            return None

        # Resolve RAM just below SMRAM; each NUMA memdev has its own backing.
        try:
            output = gdb.execute("monitor gpa2hva {:#x}".format(smram_base - 0x1000), to_string=True)
            match = re.search(r"is\s+(0x[0-9a-f]+)", output, re.IGNORECASE)
            if not match:
                return None
            host_address = int(match.group(1), 16) + 0x1000 + base - smram_base
            with open("/proc/{:d}/mem".format(qemu_pid), "rb") as file:
                file.seek(host_address)
                data = file.read(size)
        except (gdb.error, OSError, ValueError):
            return None
        if len(data) == size:
            return data
        return None

    @staticmethod
    def read_smram_current_address_space(base, size):
        """Return readable ``(offset, data)`` chunks from the current SMM address space."""
        chunks = []
        with QemuMonitor.use_mmu_mode("virt") as available:
            if not available:
                return chunks

            offset = 0
            while offset < size:
                current = base + offset
                chunk_size = min(0x1000 - (current & 0xfff), size - offset)
                try:
                    if QemuMonitor.gva2gpa(current) == current:
                        chunk = read_memory(current, chunk_size)
                        if len(chunk) == chunk_size:
                            chunks.append((offset, chunk))
                except (gdb.error, gdb.MemoryError):
                    pass
                offset += chunk_size
        return chunks

    @staticmethod
    def read_smram(base, size, in_smm=False, return_stats=False):

        from gef.core.utils import align
        """Read SMRAM through the current CPU's SMM address space when possible."""
        stats = {"smm_chunks": 0, "fallback_chunks": 0, "read_bytes": 0, "unreadable_ranges": [], "masked": False}
        if size == 0:
            if return_stats:
                return (b"", stats)
            return b""
        result = SystemManagementMemory.read_smram_backing(base, size)

        physmem_fallback = False
        if result is None:
            try:
                result = read_physmem(base, size)
            except Exception:
                result = None
            physmem_fallback = result is not None

        if result is not None:
            fallback_size = min(len(result), size)
        else:
            fallback_size = 0
        data = bytearray(size)
        if fallback_size:
            data[:fallback_size] = result[:fallback_size]
        if in_smm:
            chunks = SystemManagementMemory.read_smram_current_address_space(base, size)
        else:
            chunks = []
        end = fallback_size
        for offset, chunk in chunks:
            data[offset:offset + len(chunk)] = chunk
            if end < offset:
                stats["unreadable_ranges"].append((base + end, base + offset))
            end = max(end, offset + len(chunk))

        if end < size:
            stats["unreadable_ranges"].append((base + end, base + size))

        stats["smm_chunks"] = len(chunks)
        if in_smm and fallback_size:
            total_chunks = align((base & 0xfff) + fallback_size, 0x1000) // 0x1000
            stats["fallback_chunks"] = total_chunks - sum(offset < fallback_size for offset, chunk in chunks)
        stats["read_bytes"] = size - sum(end - start for start, end in stats["unreadable_ranges"])
        stats["masked"] = physmem_fallback and (not in_smm or stats["fallback_chunks"] > 0)
        if stats["unreadable_ranges"]:
            result = None
        else:
            result = bytes(data)
        if return_stats:
            return (result, stats)
        return result


class Msr:
    """Read and write an x86 model-specific register on the stopped CPU."""

    @staticmethod
    def read_msr(const):
        from gef.core.exec import ExecAsm
        from gef.core.process import is_x86_64
        if not 0 <= const <= 0xffffffff:
            return None
        codes = [b"\x0f\x32"]
        regs = {"$rcx" if is_x86_64() else "$ecx": const}
        ret = ExecAsm(codes, regs=regs).exec_code(check_complete=True)
        if ret is None:
            return None
        if is_x86_64():
            edx = ret["reg"]["$rdx"] & 0xffffffff
            eax = ret["reg"]["$rax"] & 0xffffffff
        else:
            edx = ret["reg"]["$edx"]
            eax = ret["reg"]["$eax"]
        return ((edx << 32) | eax) & 0xffffffffffffffff

    @staticmethod
    def write_msr(const, value):
        from gef.core.exec import ExecAsm
        from gef.core.process import is_x86_64
        if not 0 <= const <= 0xffffffff or not 0 <= value <= 0xffffffffffffffff:
            return False
        codes = [b"\x0f\x30"]
        if is_x86_64():
            regs = {"$rcx": const, "$rdx": value >> 32, "$rax": value & 0xffffffff}
        else:
            regs = {"$ecx": const, "$edx": value >> 32, "$eax": value & 0xffffffff}
        ret = ExecAsm(codes, regs=regs).exec_code(check_complete=True)
        return bool(ret)
