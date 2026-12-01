"""GEF process helpers (Layer 1).

Mode/detection helpers (`is_*`, `get_pagesize` and friends), the arch-type
predicates, `get_arch`/`set_arch`, and the `Pid` / `Path` / `ProcessMap`
utility classes.

Reads of the mutable global `current_arch` go through `runtime.current_arch`
(never a by-name import) to avoid the stale-binding pitfall documented in
runtime.py. `set_arch` rewires the monolith's inline
`Architecture.__subclasses__()` traversal to `ArchRegistry.find()` and
rebinds via `runtime.set_current_arch` (declaring the binding as a module
global no longer happens here).

References to modules that are not yet extracted (qemu's QemuMonitor, utils,
gef.commands.*) are imported lazily inside the referencing function/method to
avoid the process<->qemu import cycle. `is_alive` (gef.py L12539) lives here
per the plan's module table.
"""
import bisect
import collections
import gdb
import os
import re
import sys

from gef.core import runtime
from gef.core.runtime import ArchRegistry, set_current_arch
from gef.core.address import Address, AddressUtil, Permission, Section
from gef.core.auxv import Auxv
from gef.core.cache import Cache
from gef.core.color import err, info
from gef.core.config import Config
from gef.core.elf import Elf
from gef.core.memory import is_valid_addr, read_cstring_from_memory, read_int_from_memory, read_memory
from gef.core.registers import get_register


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_remote_debug():
    """GDB mode determination function for remote debugging."""
    if not is_alive():
        return None
    try:
        connection = gdb.selected_inferior().connection
        if connection is None:
            return False
        return connection and connection.type in ("remote", "extended-remote")
    except AttributeError:
        # before gdb 11.x: AttributeError: 'gdb.Inferior' object has no attribute 'connection'
        res = gdb.execute("maintenance print target-stack", to_string=True)
        return "remote" in res


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_core_file():
    """GDB mode determination function for core file."""
    if not is_alive():
        return None
    try:
        connection = gdb.selected_inferior().connection
        return connection is not None and connection.type == "core"
    except AttributeError:
        # before gdb 11.x: AttributeError: 'gdb.Inferior' object has no attribute 'connection'
        res = gdb.execute("maintenance print target-stack", to_string=True)
        return "core" in res


# Removed is_remote_same_host.
# It can detect that gdb connects to a process in the same host.
# However, it cannot detect that traffic is being redirected to another host.


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_normal_run():
    """GDB mode determination function for normal running."""
    if not is_alive():
        return None
    ret = gdb.execute("info files", to_string=True)
    return "Using the running image of child" in ret


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_attach():
    """GDB mode determination function for attaching."""
    if not is_alive():
        return None
    try:
        return gdb.selected_inferior().was_attached
    except AttributeError:
        ret = gdb.execute("info files", to_string=True)
        return "Using the running image of attached" in ret


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_container_attach():
    """GDB mode determination function for attaching another namespace."""
    if not is_alive():
        return None
    filename = gdb.current_progspace().filename
    if filename and filename.startswith("target:"):
        return True
    pid = Pid.get_pid()
    if pid is None:
        return False
    path = "/proc/{:d}/status".format(pid)
    if os.path.exists(path):
        content = open(path, "rb").read()
        r = re.search(rb"\nNSpid:\s+(\d+)\s+(\d+)", content)
        return bool(r)
    return False


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_pin():
    """GDB mode determination function for pin and SDE."""
    if not is_alive():
        return None
    if not is_remote_debug():
        return False
    try:
        response = gdb.execute("maintenance packet qSupported", to_string=True, from_tty=False)
    except gdb.error as e:
        err("{}".format(e))
        os._exit(0)
    return "intel.name=" in response


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_qemu():
    """GDB mode determination function for qemu-user or qemu-system."""
    if not is_alive():
        return None
    if not is_remote_debug():
        return False
    try:
        response = gdb.execute("maintenance packet Qqemu.sstepbits", to_string=True, from_tty=False)
    except gdb.error as e:
        err("{}".format(e))
        os._exit(0)
    return "ENABLE=" in response


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_qemu_user():
    """GDB mode determination function for qemu-user gdb stub."""
    if not is_alive():
        return None
    if is_qemu() is False:
        return False
    try:
        response = gdb.execute("maintenance packet qOffsets", to_string=True, from_tty=False)
    except gdb.error as e:
        err("{}".format(e))
        os._exit(0)
    return "Text=" in response


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_qemu_system():
    """GDB mode determination function for qemu-system gdb stub."""
    if not is_alive():
        return None
    if is_qemu() is False:
        return False
    try:
        response = gdb.execute("maintenance packet qOffsets", to_string=True, from_tty=False)
    except gdb.error as e:
        err("{}".format(e))
        os._exit(0)
    return 'received: ""' in response


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_over_serial():
    """GDB mode determination function for serial device."""
    if not is_alive():
        return None
    from gef.core.utils import GefUtil
    return bool(GefUtil.get_serial_device())


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_kgdb():
    """GDB mode determination function for KGDB."""
    # Forcing KGDB mode is useful when KGDB is being used via agent-proxy
    # and thus GDB cannot see the serial device name.
    if Config.get_gef_setting("gef.kgdb_force") is True:
        return True
    if not is_alive():
        return None
    return bool((is_x86_64() or is_arm64() or is_riscv()) and is_over_serial())


@Cache.cache_this_session
def kgdb_has_system_registers():
    return Config.get_gef_setting("gef.kgdb_system_registers") is True


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_kdb():
    """GDB mode determination function for KDB (over KGDB)."""
    if not is_alive():
        return None
    if not is_kgdb():
        return False
    try:
        res = gdb.execute("monitor _stext", to_string=True)
    except gdb.error:
        return False
    r = re.search(r"_stext = 0x(\S+)", res)
    return bool(r)


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_vmware():
    """GDB mode determination function for VMware gdb stub."""
    if not is_alive():
        return None
    if not is_remote_debug():
        return False
    # The `monitor help` command takes a very long time in kgdb mode.
    # We can speed it up by making sure we're not in kgdb mode beforehand.
    if is_over_serial() or is_kgdb():
        return False
    # https://xuanxuanblingbling.github.io/ctf/tools/2021/10/22/vmware/
    try:
        res = gdb.execute("monitor help r", to_string=True)
        return "Dump hidden register" in res
    except gdb.error:
        return False


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_qiling():
    """GDB mode determination function for qiling framework gdb stub."""
    if not is_alive():
        return None
    if not is_remote_debug():
        return False
    if is_qemu():
        return False
    pid = Pid.get_pid(remote=True)
    if pid is None or pid < 42000:
        return False
    for m in ProcessMap.get_process_maps_linux(pid, remote=True, with_thread_info=False):
        if m.path == "[hook_mem]":
            return True
    return False


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_rr():
    """GDB mode determination function for rr."""
    if not is_alive():
        return None
    if is_core_file():
        return False
    return Pid.get_pid_from_tcp_session(filepath="rr") is not None


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_wine():
    """GDB mode determination function for winedbg."""
    if not is_alive():
        return None
    if is_core_file():
        return False
    return Pid.get_pid_from_tcp_session(filepath="wineserver") is not None


@Cache.cache_until_next(per_cpu=True)
def is_in_kernel():
    """GDB mode determination function for kernel mode.
    The answer comes from the current CPU registers, so it must not be reused for another CPU."""
    if not is_alive():
        return False
    if is_arm32_cortex_m():
        return False
    if is_qiling():
        return False

    # If it fails to obtain the flag register required for the judgment,
    # it will be considered as userland.
    if is_x86():
        cs = get_register("$cs")
        if cs is None:
            return False
        return (cs & 0b11) != 3
    elif is_arm32():
        if is_in_secure():
            return False
        cpsr = get_register(runtime.current_arch.flag_register)
        if cpsr is None:
            return False
        return (cpsr & 0b11111) not in [0b10000, 0b11010]
    elif is_arm64():
        if is_in_secure():
            return False
        cpsr = get_register(runtime.current_arch.flag_register)
        if cpsr is None:
            return False
        return ((cpsr >> 2) & 0b11) == 1
    elif is_riscv():
        priv = get_register("priv")
        if priv is None:
            return False
        return priv == 1
    elif is_mips():
        sr = get_register("$sr")
        if sr is None:
            return False
        if sr & 0b110 != 0:
            return True
        return (sr >> 3) & 0b11 == 0
    elif is_ppc():
        msr = get_register("$msr")
        if msr is None:
            return False
        return msr & (1 << 14) == 0
    elif is_s390x():
        pswm = get_register("$pswm")
        if pswm is None:
            return False
        return (pswm >> 48) & 1 == 0
    elif is_loongarch64():
        pc = runtime.current_arch.pc
        if pc is None:
            return False
        return AddressUtil.is_msb_on(pc)
    elif is_sparc32():
        psr = get_register("$psr")
        if psr is None:
            return False
        return psr & 0x80 != 0
    # All other architectures are considered userland.
    return False


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_support_secure_world():
    if not is_alive():
        return None
    if not is_arm32() and not is_arm64():
        return False
    if not is_qemu_system():
        return False
    from gef.core.qemu import QemuMonitor
    return any(".secure-ram" in name for _, _, _, name in QemuMonitor.get_mtree_regions())


def is_in_secure():
    """GDB mode determination function for secure world.
    Read the current CPU registers even while commands step with the stop hook disabled."""
    if not is_support_secure_world():
        return False
    cpsr = get_register(runtime.current_arch.flag_register)
    if is_arm32():
        if cpsr is not None and (cpsr & 0b11111) == 0b10110:
            return True
        if cpsr is not None and (cpsr & 0b11111) == 0b11010:
            return False
        scr = get_register("$SCR")
    elif is_arm64():
        if cpsr is not None and (cpsr & 0b11100) == 0b01100:
            return True
        scr = get_register("$SCR_EL3")
    # In environments without a secure world:
    # Older qemu versions did not have the SCR register. (return None)
    # Newer qemu versions always return 0.
    if scr is None:
        return False
    return (scr & 0b1) == 0


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_kvm_enabled():
    """GDB mode determination function for KVM."""
    if not is_alive():
        return None
    try:
        res = gdb.execute("monitor info kvm", to_string=True)
        return "enabled" in res
    except gdb.error:
        return False


@Cache.cache_this_session(cache_None=False, per_inferior=True)
def is_smp_enabled():
    """GDB mode determination function for smp."""
    if not is_alive():
        return None
    try:
        res = gdb.execute("monitor info cpus", to_string=True)
        return len(res.splitlines()) >= 2
    except gdb.error:
        return False


@Cache.cache_until_next(per_cpu=True)
def is_in_smm():
    """Return whether the current QEMU x86 CPU is in System Management Mode."""
    from gef.core.qemu import SystemManagementMemory
    return SystemManagementMemory.get_smm_status()["state"] is True


def is_alive():
    """GDB mode determination function for running."""
    try:
        return gdb.selected_inferior().pid > 0
    except gdb.error:
        return False


def is_64bit():
    """GDB mode determination function for 64-bit architecture."""
    return AddressUtil.ptr_width() == 8


def is_32bit():
    """GDB mode determination function for 32-bit architecture."""
    return AddressUtil.ptr_width() == 4


def is_emulated32():
    """GDB mode determination function for 32-bit architecture on 64-bit environment."""
    if is_64bit():
        return False

    if is_qemu_user():
        # This case cannot be determined
        return False

    if is_qemu_system():
        # corner case (e.g., using qemu-system-x86_64, but process is executed as 32bit mode)
        # is not able to be detected
        return True

    for m in ProcessMap.get_process_maps():
        # native x86:
        # 0xbffdf000 0xc0000000 0x021000 0x000000 rw- [stack]
        # emulated x86 on x86_64
        # 0xfffdd000 0xffffe000 0x021000 0x000000 rw- [stack]
        # native arm:
        # 0xbefdf000 0xbf000000 0x021000 0x000000 rw- [stack]
        # emulated arm on aarch64
        # 0xfffcf000 0xffff0000 0x021000 0x000000 rw- [stack]
        if m.path == "[stack]":
            return (m.page_start >> 28) == 0xf
    else:
        return False # by default it considers on native


def is_x86_64():
    """Architecture determination function for x86-64."""
    return runtime.current_arch and runtime.current_arch.arch == "X86" and runtime.current_arch.mode == "64"


def is_x86_32():
    """Architecture determination function for x86-32."""
    return runtime.current_arch and runtime.current_arch.arch == "X86" and runtime.current_arch.mode == "32"


def is_x86():
    """Architecture determination function for x86-32 or x86-64 or x86_16."""
    return runtime.current_arch and runtime.current_arch.arch == "X86"


def is_x86_16():
    """Architecture determination function for x86-16."""
    return runtime.current_arch and runtime.current_arch.arch == "X86" and runtime.current_arch.mode == "16"


def is_arm32():
    """Architecture determination function for ARM 32 bit (Cortex-A)."""
    return runtime.current_arch and runtime.current_arch.arch == "ARM" and not runtime.current_arch.is_cortex_m()


def is_arm32_cortex_m():
    """Architecture determination function for ARM 32 bit (Cortex-M)."""
    return runtime.current_arch and runtime.current_arch.arch == "ARM" and runtime.current_arch.is_cortex_m()


def is_arm64():
    """Architecture determination function for ARM 64 bit."""
    return runtime.current_arch and runtime.current_arch.arch == "ARM64"


def is_arm():
    """Architecture determination function for ARM 32 bit or ARM 64 bit."""
    return runtime.current_arch and runtime.current_arch.arch in ["ARM", "ARM64"]


def is_mips32():
    """Architecture determination function for mips 32 bit (o32 ABI)."""
    return runtime.current_arch and runtime.current_arch.arch == "MIPS" and runtime.current_arch.mode == "32"


def is_mips64():
    """Architecture determination function for mips 64 bit."""
    return runtime.current_arch and runtime.current_arch.arch == "MIPS" and runtime.current_arch.mode == "64"


def is_mipsn32():
    """Architecture determination function for mips 32 bit (n32 ABI)."""
    return runtime.current_arch and runtime.current_arch.arch == "MIPS" and runtime.current_arch.mode == "n32"


def is_mips():
    """Architecture determination function for all MIPS modes."""
    return runtime.current_arch and runtime.current_arch.arch == "MIPS"


def is_ppc32():
    """Architecture determination function for powerpc 32 bit."""
    return runtime.current_arch and runtime.current_arch.arch == "PPC" and runtime.current_arch.mode == "32"


def is_ppc64():
    """Architecture determination function for powerpc 64 bit."""
    return runtime.current_arch and runtime.current_arch.arch == "PPC" and runtime.current_arch.mode == "64"


def is_ppc():
    """Architecture determination function for all PowerPC modes."""
    return runtime.current_arch and runtime.current_arch.arch == "PPC"


def is_sparc32():
    """Architecture determination function for sparc 32 bit."""
    return runtime.current_arch and runtime.current_arch.arch == "SPARC" and runtime.current_arch.mode == "32"


def is_sparc32plus():
    """Architecture determination function for sparc 32 bit (v8+)."""
    return runtime.current_arch and runtime.current_arch.arch == "SPARC" and runtime.current_arch.mode == "32PLUS"


def is_sparc64():
    """Architecture determination function for sparc 64 bit."""
    return runtime.current_arch and runtime.current_arch.arch == "SPARC" and runtime.current_arch.mode == "64"


def is_sparc():
    """Architecture determination function for all SPARC modes."""
    return runtime.current_arch and runtime.current_arch.arch == "SPARC"


def is_riscv32():
    """Architecture determination function for RISC-V 32 bit."""
    return runtime.current_arch and runtime.current_arch.arch == "RISCV" and runtime.current_arch.mode == "32"


def is_riscv64():
    """Architecture determination function for RISC-V 64 bit."""
    return runtime.current_arch and runtime.current_arch.arch == "RISCV" and runtime.current_arch.mode == "64"


def is_riscv():
    """Architecture determination function for all RISC-V modes."""
    return runtime.current_arch and runtime.current_arch.arch == "RISCV"


def is_s390x():
    """Architecture determination function for s390x."""
    return runtime.current_arch and runtime.current_arch.arch == "S390X"


def is_sh4():
    """Architecture determination function for sh4."""
    return runtime.current_arch and runtime.current_arch.arch == "SH4"


def is_m68k():
    """Architecture determination function for m68k."""
    return runtime.current_arch and runtime.current_arch.arch == "M68K"


def is_alpha():
    """Architecture determination function for alpha."""
    return runtime.current_arch and runtime.current_arch.arch == "ALPHA"


def is_hppa32():
    """Architecture determination function for HP-PA 32 bit."""
    return runtime.current_arch and runtime.current_arch.arch == "HPPA" and runtime.current_arch.mode == "32"



def is_or1k():
    """Architecture determination function for OpenRISC 1000."""
    return runtime.current_arch and runtime.current_arch.arch == "OR1K"


def is_nios2():
    """Architecture determination function for Nios II."""
    return runtime.current_arch and runtime.current_arch.arch == "NIOS2"


def is_microblaze():
    """Architecture determination function for Microblaze."""
    return runtime.current_arch and runtime.current_arch.arch == "MICROBLAZE"


def is_xtensa():
    """Architecture determination function for Xtensa."""
    return runtime.current_arch and runtime.current_arch.arch == "XTENSA"


def is_cris():
    """Architecture determination function for CRIS."""
    return runtime.current_arch and runtime.current_arch.arch == "CRIS"


def is_loongarch64():
    """Architecture determination function for Loongarch 64 bit."""
    return runtime.current_arch and runtime.current_arch.arch == "LOONGARCH" and runtime.current_arch.mode == "64"


def is_arc32():
    """Architecture determination function for ARC 32 bit."""
    return runtime.current_arch and runtime.current_arch.arch == "ARC" and runtime.current_arch.mode in ["32v2", "32v3"]


def is_arc64():
    """Architecture determination function for ARC 64 bit."""
    return runtime.current_arch and runtime.current_arch.arch == "ARC" and runtime.current_arch.mode == "64v3"


def is_csky():
    """Architecture determination function for csky."""
    return runtime.current_arch and runtime.current_arch.arch == "CSKY"


GDB_MODE_CHECKERS = {
    "pin": is_pin,
    "qemu-system": is_qemu_system,
    "qemu-user": is_qemu_user,
    "vmware": is_vmware,
    "kgdb": is_kgdb,
    "kdb": is_kdb,
    "core": is_core_file,
    "qiling": is_qiling,
    "rr": is_rr,
    "wine": is_wine,
}


ARCH_CHECKERS = {
    "x86_32": is_x86_32,
    "x86_64": is_x86_64,
    "x86_16": is_x86_16,
    "ARM32": is_arm32,
    "ARM32M": is_arm32_cortex_m,
    "ARM64": is_arm64,
    "MIPS32": is_mips32,
    "MIPS64": is_mips64,
    "MIPSN32": is_mipsn32,
    "PPC32": is_ppc32,
    "PPC64": is_ppc64,
    "SPARC32": is_sparc32,
    "SPARC32PLUS": is_sparc32plus,
    "SPARC64": is_sparc64,
    "RISCV32": is_riscv32,
    "RISCV64": is_riscv64,
    "S390X": is_s390x,
    "SH4": is_sh4,
    "M68K": is_m68k,
    "ALPHA": is_alpha,
    "HPPA32": is_hppa32,
    "OR1K": is_or1k,
    "NIOS2": is_nios2,
    "MICROBLAZE": is_microblaze,
    "XTENSA": is_xtensa,
    "CRIS": is_cris,
    "LOONGARCH64": is_loongarch64,
    "ARC32": is_arc32,
    "ARC64": is_arc64,
    "CSKY": is_csky,
}


@Cache.cache_until_next(per_inferior=True)
def get_arch():
    """Return the binary's architecture."""
    if is_alive():
        try:
            from gef.core.utils import GefUtil
            arch = GefUtil.get_architecture()
            name = arch.name()
            # check i386 or i8086
            if name != "i386":
                return name
        except gdb.error:
            # gdb.selected_frame() may error for unknown reasons (often during kernel startup).
            # Resolve by moving to the slow path.
            pass

    # slow path
    arch_str = gdb.execute("show architecture", to_string=True).strip()

    # The target architecture is set automatically (currently i386)
    # The target architecture is set to "auto" (currently "i386").
    # The target architecture is assumed to be mips
    # The target architecture is set to "mips".

    if "The target architecture is set automatically (currently " in arch_str:
        arch_str = arch_str.split("(currently ", 1)[1]
        arch_str = arch_str.split(")", 1)[0]
    elif 'The target architecture is set to "auto" (currently "' in arch_str:
        arch_str = arch_str.split('(currently "', 1)[1]
        arch_str = arch_str.split('")', 1)[0]
    elif "The target architecture is assumed to be " in arch_str:
        arch_str = arch_str.replace("The target architecture is assumed to be ", "")
    elif "The target architecture is set to " in arch_str:
        arch_str = arch_str.split('"')[1]
    else:
        # Unknown, we throw an exception to be safe
        raise RuntimeError("Unknown architecture: {}".format(arch_str))
    return arch_str


def get_arch_context():
    """Return the selected inferior and its GDB architecture name.
    `current_arch` must be resolved again when this value changes (e.g., `inferior N`, or reconnecting to another target)."""
    try:
        inferior = gdb.selected_inferior()
    except Exception:
        return None
    if not hasattr(inferior, "architecture"): # ~gdb 10.1
        return inferior.num, None
    try:
        return inferior.num, inferior.architecture().name()
    except gdb.error:
        return inferior.num, None


@Cache.cache_until_next(per_cpu=True)
def is_in_kpti_transition():
    """Return whether arm64 is stopped while switching TTBR1 for KPTI."""
    from gef.core.kernel import Ksym
    from gef.core.utils import slice_unpack
    if not is_arm64() or not is_in_kernel():
        return False

    pc = runtime.current_arch.pc
    sp = runtime.current_arch.sp
    instruction_length = runtime.current_arch.instruction_length
    if pc is None or sp is None:
        return False

    # `msr ttbr1_el1, x0` is encoded as 0xd518_2020. The source register xN is
    # encoded in the low 5 bits, so mask them out when matching the instruction.
    code = read_memory(pc - 8 * instruction_length, 17 * instruction_length, safe=True)
    if code is None:
        return False
    if not any(insn & 0xffff_ffe0 == 0xd518_2020 for insn in slice_unpack(code, 4)):
        return False

    if not is_valid_addr(sp):
        return True

    # If kallsyms was already resolved, also check a known regular kernel mapping.
    ret = Ksym.peek()
    if ret is None:
        return False
    kallsyms, kallsyms_map = ret
    known_addresses = kallsyms_map.get("_stext", [])
    if not known_addresses:
        return False
    return not is_valid_addr(known_addresses[0])


def set_arch(arch_str=None):
    """Set the current architecture.
    If an arch is explicitly specified, use that one, otherwise try to parse it out of the current target.
    If that fails, and default is specified, select and set that arch.
    Return the selected arch, or raise an OSError."""
    from gef.arch.mips import MIPS64

    set_current_arch(None)
    runtime.current_arch_context = get_arch_context()
    Cache.reset_gef_caches(all=True)

    def find_arch(key):
        if isinstance(key, str):
            return ArchRegistry.find(key)
        for cls in ArchRegistry.all():
            if key in cls.load_condition:
                return cls
        return None

    # Determined from the specified arch string
    if arch_str:
        key = arch_str.upper()

    else:
        # Determined from loaded ELF. With no path in the progspace (e.g. a
        # bare-metal `target remote`) there is no ELF to ask, and asking would
        # only report a path error that cannot be acted on.
        elf = Elf.get_elf() if Path.get_filepath() else None
        ambiguous_machines = [Elf.EM_MIPS, Elf.EM_RISCV, Elf.EM_PARISC]
        if (elf is not None and elf.is_valid() and find_arch(elf.e_machine) is not None
                and elf.e_machine not in ambiguous_machines):
            key = elf.e_machine
        elif (elf is not None and elf.is_valid() and elf.e_machine == Elf.EM_MIPS
              and getattr(elf, "e_class", None) == Elf.ELF_64_BITS):
            key = "MIPS64"
        else:
            # With no usable ELF (including bare-metal targets), or when e_machine
            # cannot determine the ABI, use the architecture reported by GDB.
            try:
                key = get_arch().upper()
            except (gdb.error, RuntimeError):
                raise OSError("Could not determine architecture.")

    # Even if it is determined to be MIPS64, if it is in 32-bit mode, it is n32.
    if key in MIPS64.load_condition and is_32bit():
        key = "MIPSN32"

    arch_cls = find_arch(key)

    if arch_cls is None:
        err("Specified arch {!s} is not supported".format(key))
        info("A generic mode with minimal functionality will be applied")
        return None

    selected = arch_cls()
    set_current_arch(selected)
    Cache.reset_gef_caches(all=True)
    return selected


@Cache.cache_this_session
def get_pagesize():
    """Get the page size from auxiliary values."""
    auxval = Auxv.get_auxiliary_values()
    if not auxval or "AT_PAGESZ" not in auxval:
        return 0x1000
    return auxval["AT_PAGESZ"]


@Cache.cache_this_session
def get_pagesize_mask_low():
    """Get the page size mask from auxiliary values."""
    auxval = Auxv.get_auxiliary_values()
    if not auxval or "AT_PAGESZ" not in auxval:
        return 0xfff
    return auxval["AT_PAGESZ"] - 1


@Cache.cache_this_session
def get_pagesize_mask_high():
    """Get the page size mask from auxiliary values."""
    auxval = Auxv.get_auxiliary_values()
    if not auxval or "AT_PAGESZ" not in auxval:
        return ~0xfff
    return ~(auxval["AT_PAGESZ"] - 1)


class Pid:
    """A collection of utility functions that obtains a pid."""

    @staticmethod
    def get_tcp_sess(pid):
        # get inode information from opened file descriptor
        inodes = set()
        try:
            openfds = os.listdir("/proc/{:d}/fd".format(pid))
        except (FileNotFoundError, ProcessLookupError, OSError):
            return []
        for openfd in openfds:
            try:
                fdname = os.readlink("/proc/{:d}/fd/{:s}".format(pid, openfd))
            except (FileNotFoundError, ProcessLookupError, OSError):
                continue
            if fdname.startswith("socket:["):
                inode = fdname[8:-1]
                inodes.add(inode)

        def decode(addr):
            ip, port = addr.split(":")
            import socket
            ip = bytes.fromhex(ip)
            if sys.byteorder == "little":
                ip = ip[::-1]
            ip = socket.inet_ntop(socket.AF_INET, ip)
            port = int(port, 16)
            return (ip, port)

        # get connection information
        sessions = []
        try:
            fd = open("/proc/{:d}/net/tcp".format(pid))
        except (FileNotFoundError, ProcessLookupError, OSError):
            return []
        with fd:
            for line in fd.readlines()[1:]:
                _, laddr, raddr, status, _, _, _, _, _, inode = line.split()[:10]
                if status != "01": # ESTABLISHED
                    continue
                if inode not in inodes:
                    continue
                laddr = decode(laddr)
                raddr = decode(raddr)
                sessions.append({"laddr": laddr, "raddr": raddr})
        return sessions

    @staticmethod
    def get_all_process():
        pids = [int(x) for x in os.listdir("/proc") if x.isdigit()]
        process = []
        for pid in pids:
            try:
                filepath = os.readlink("/proc/{:d}/exe".format(pid))
            except (FileNotFoundError, ProcessLookupError, OSError):
                continue
            process.append({"pid": pid, "filepath": os.path.basename(filepath)})
        return process

    @staticmethod
    def get_pid_from_name(filepath):
        all_process = Pid.get_all_process()

        # strict matching
        candidate = [process for process in all_process if process["filepath"] == filepath]
        if len(candidate) == 1:
            return candidate[0]["pid"]
        if len(candidate) > 1: # If it cannot be uniquely identified, return None
            return None

        # relax the restrictions
        candidate = [process for process in all_process if process["filepath"].startswith(filepath)]
        if len(candidate) == 1:
            return candidate[0]["pid"]
        if len(candidate) > 1: # If it cannot be uniquely identified, return None
            return None

        # more relax the restrictions
        candidate = [process for process in all_process if filepath in process["filepath"]]
        if len(candidate) == 1:
            return candidate[0]["pid"]
        if len(candidate) > 1: # If it cannot be uniquely identified, return None
            return None
        return None

    @staticmethod
    def get_pid_from_tcp_session(filepath=None):
        gdb_tcp_sess = [x["raddr"] for x in Pid.get_tcp_sess(os.getpid())]
        if not gdb_tcp_sess:
            return None
        connection = getattr(gdb.selected_inferior(), "connection", None)
        if connection is not None and connection.type in ("remote", "extended-remote"):
            try:
                host, port = connection.details.rsplit(":", 1)
                port = int(port)
            except (AttributeError, ValueError):
                return None
            if host.startswith("tcp:"):
                host = host[4:]
            if host:
                import socket
                try:
                    host = socket.gethostbyname(host)
                except OSError:
                    return None
            gdb_tcp_sess = [addr for addr in gdb_tcp_sess if addr[1] == port and (not host or addr[0] == host)]
        for process in Pid.get_all_process():
            if filepath and not process["filepath"].startswith(filepath):
                continue
            for c in Pid.get_tcp_sess(process["pid"]):
                if c["laddr"] in gdb_tcp_sess:
                    return process["pid"]
        return None

    @staticmethod
    def get_pid_wine():
        ws_pid = Pid.get_pid_from_tcp_session(filepath="wineserver")
        if ws_pid is None:
            return None

        def get_external_pipe_inodes(pid):
            inodes = set()
            # get inode information from opened file descriptor
            try:
                openfds = os.listdir("/proc/{:d}/fd".format(pid))
            except (FileNotFoundError, ProcessLookupError, OSError):
                return inodes
            for openfd in openfds:
                try:
                    fdname = os.readlink("/proc/{:d}/fd/{:s}".format(pid, openfd))
                except (FileNotFoundError, ProcessLookupError, OSError):
                    continue
                if fdname.startswith("pipe:["):
                    inode = fdname[6:-1]
                    if inode in inodes:
                        inodes.remove(inode)
                    else:
                        inodes.add(inode)
            return inodes

        ws_inodes = get_external_pipe_inodes(ws_pid)

        gdb_pid = os.getpid()
        for candidate_pid in range(gdb_pid - 1, ws_pid, -1):
            candidate_inodes = get_external_pipe_inodes(candidate_pid)
            if candidate_inodes & ws_inodes:
                return candidate_pid
        return None

    @staticmethod
    @Cache.cache_this_session(per_inferior=True)
    def get_pid_pin(tid):
        peer_pid = Pid.get_pid_from_tcp_session()
        if peer_pid is None:
            return None
        candidates = [peer_pid]
        if tid > 0 and tid != peer_pid:
            try:
                with open("/proc/{:d}/status".format(tid), "rb") as status:
                    for line in status:
                        if line.startswith(b"Tgid:"):
                            candidates.append(int(line.split()[1]))
                            break
            except OSError:
                pass
        for pid in candidates:
            try:
                with open("/proc/{:d}/maps".format(pid), errors="backslashreplace") as maps:
                    for line in maps:
                        fields = line.rstrip().split(maxsplit=5)
                        if len(fields) == 6 and fields[5].split(" (deleted)", 1)[0].endswith("/pinbin"):
                            break
                    else:
                        continue
            except OSError:
                continue
            if pid == peer_pid:
                return pid
            peer_sessions = {(s["laddr"], s["raddr"]) for s in Pid.get_tcp_sess(peer_pid)}
            for session in Pid.get_tcp_sess(pid):
                if (session["raddr"], session["laddr"]) in peer_sessions:
                    return pid
        return None

    @staticmethod
    @Cache.cache_this_session(cache_None=False, per_inferior=True)
    def get_pid(remote=False):
        """Return the PID of the debuggee process."""
        if not is_alive():
            return None
        if is_core_file():
            if remote:
                return gdb.selected_inferior().pid or None
            return None
        if is_pin():
            thread = gdb.selected_thread()
            if thread is None:
                return None
            return Pid.get_pid_pin(thread.ptid[1])
        elif is_qemu_user() or is_qemu_system():
            pid = Pid.get_pid_from_tcp_session("qemu") # strict way
            if pid is None:
                tids = Pid.get_qemu_thread_ids()
                if tids:
                    pid = Pid.get_pid_from_thread_ids(tids, "qemu")
                else:
                    pid = Pid.get_pid_from_name("qemu") # ambiguous way
            return pid
        elif is_wine():
            return Pid.get_pid_wine()
        elif remote is False and is_remote_debug():
            return None # gdbserver etc.
        return gdb.selected_inferior().pid or None

    @staticmethod
    def get_tid():
        ptid = gdb.selected_thread().ptid
        return ptid[1] or ptid[2]

    @staticmethod
    def get_pid_from_thread_ids(tids, filepath):
        """Return the PID of the only process that has all `tids` as its thread IDs, or None."""
        candidate = []
        for process in Pid.get_all_process():
            if not process["filepath"].startswith(filepath):
                continue
            pid = process["pid"]
            own_tids = set()
            try:
                for tid in os.listdir("/proc/{:d}/task".format(pid)):
                    status = open("/proc/{:d}/task/{:s}/status".format(pid, tid), errors="backslashreplace").read()
                    m = re.search(r"^NSpid:\s+(.+)$", status, re.MULTILINE)
                    if m:
                        own_tids.add(int(m.group(1).split()[-1]))
                    else:
                        own_tids.add(int(tid))
            except (FileNotFoundError, ProcessLookupError, OSError):
                continue
            if tids <= own_tids:
                candidate.append(pid)
        if len(candidate) == 1:
            return candidate[0]
        return None

    @staticmethod
    def get_qemu_thread_ids():
        """Return the host thread IDs that the QEMU gdbstub reports (in the PID namespace of QEMU)."""
        if is_qemu_system():
            try:
                res = gdb.execute("monitor info cpus", to_string=True)
            except gdb.error:
                return set()
            return {int(x) for x in re.findall(r"thread_id=(\d+)", res)}
        return {thread.ptid[1] for thread in gdb.selected_inferior().threads() if thread.ptid[1] > 0}


class Path:
    """A collection of utility functions that obtains a path."""

    @staticmethod
    def get_remote_filepath():
        """Return the path on the remote target of the file currently debugged."""
        filepath = gdb.current_progspace().filename
        if filepath is None:
            return None
        for prefix in [".gnu_debugdata for target:", "target:"]:
            if filepath.startswith(prefix):
                return filepath[len(prefix):]
        return filepath

    @staticmethod
    def append_proc_root(filepath):
        if filepath is None:
            return None
        pid = Pid.get_pid()
        if pid is None:
            return None
        if pid == 0: # under gdbserver, when target exited then pid is 0
            return None
        prefix = "/proc/{}/root".format(pid)
        relative_path = filepath.lstrip("/")
        return os.path.join(prefix, relative_path)

    @staticmethod
    @Cache.cache_this_session(cache_None=False, per_inferior=True, until_new_objfile=True)
    def get_filepath(append_proc_root_prefix=True):
        """Return the local absolute path of the file currently debugged."""
        filepath = gdb.current_progspace().filename

        if is_remote_debug():
            if filepath is None:
                return None
            elif filepath.startswith("target:"):
                return None
            elif filepath.startswith(".gnu_debugdata for target:"):
                return None
            else:
                return filepath
        else:
            # inferior probably did not have name, extract cmdline from info proc
            if filepath is None:
                filepath = Path.get_filepath_from_info_proc()
                if append_proc_root_prefix:
                    # maybe different mnt namespace, so use /proc/<PID>/root
                    filepath = Path.append_proc_root(filepath)
            # not remote, but different PID namespace and attaching by pid. it shows with `target:`
            elif filepath.startswith("target:"):
                # /proc/PID/root is not given when used for purposes such as comparing with entry in vmmap
                filepath = filepath[len("target:"):]
                if append_proc_root_prefix:
                    # maybe different mnt namespace, so use /proc/<PID>/root
                    filepath = Path.append_proc_root(filepath)
            # normal path
            return filepath

    @staticmethod
    def get_filepath_from_info_proc():
        try:
            response = gdb.execute("info proc", to_string=True)
        except gdb.error:
            return None
        match = re.search(r"(?ms)^exe = (.*?)(?=^\w+ = |\Z)", response)
        if match:
            path = match.group(1).rstrip("\n")
            if path.startswith("'") and path.endswith("'"):
                return path[1:-1]
            return path
        return None

    @staticmethod
    @Cache.cache_this_session(cache_None=False, per_inferior=True, until_new_objfile=True)
    def get_filename():
        """Return the full filename of the file currently debugged."""
        filename = Path.get_filepath()
        if filename is None:
            return None
        return os.path.basename(filename)

    @staticmethod
    def read_remote_file(filepath, as_byte=True):
        from gef.core.utils import GefUtil
        tmp_fd, tmp_name = GefUtil.mkstemp(prefix="read_remote_file", suffix=".tmp")
        os.close(tmp_fd)
        try:
            gdb.execute("remote get {:s} {:s}".format(
                GefUtil.quote_gdb_argument(filepath), GefUtil.quote_gdb_argument(tmp_name),
            ), to_string=True)
            if as_byte:
                data = open(tmp_name, "rb").read()
            else:
                data = open(tmp_name, "r", errors="backslashreplace").read()
        except gdb.error:
            data = ""
        finally:
            os.unlink(tmp_name)
        return data

    @staticmethod
    def get_binary_map_path():
        maps = ProcessMap.get_process_maps() or []
        entry = (Auxv.get_auxiliary_values() or {}).get("AT_ENTRY")
        if entry is not None:
            for section in maps:
                if section.page_start <= entry < section.page_end and section.path:
                    if not section.path.startswith("[") or section.path == "[code]":
                        return section.path

        paths = [Path.get_remote_filepath(), Path.get_filepath(append_proc_root_prefix=False)]
        if is_qemu_user():
            paths.append("[code]")
        for path in paths:
            if path and any(section.path == path for section in maps):
                return path
        err("Could not determine the executable memory map")
        return None


class ProcessMap:
    """A collection of utility functions that obtains a process map."""

    @staticmethod
    @Cache.cache_until_next
    def get_process_maps_linux(pid, remote=False, tid=None, with_thread_info=True):
        """Parse the Linux process `/proc/pid/maps` (or `/proc/pid/task/tid/maps`) file."""

        if Config.get_gef_setting("context.disable_vmmap"):
            return []

        # open & read maps
        if tid is None:
            proc_map_file = "/proc/{:d}/maps".format(pid)
        else:
            proc_map_file = "/proc/{:d}/task/{:d}/maps".format(pid, tid)
        if remote:
            data = Path.read_remote_file(proc_map_file, as_byte=False)
            if not data:
                return []
            lines = data.splitlines()
        else:
            try:
                with open(proc_map_file, "r", errors="backslashreplace") as fdw:
                    lines = fdw.readlines()
            except OSError:
                return [] # the process is already gone, or it is not ours

        # tls and $sp of each threads
        extra_info = []
        if with_thread_info and is_x86() and not is_qemu():
            tls_list = []
            if gdb.selected_thread(): # selected_thread may be None if under winedbg
                from gef.commands.base import ContextManager
                threads = (thread for thread in gdb.selected_inferior().threads() if thread.is_stopped())
                with ContextManager.threads(threads) as threads:
                    for thread in threads:
                        if is_x86_64():
                            tls = get_register("$fs_base") # note: for speed up
                        else:
                            tls = None
                        if is_x86_32() or tls is None:
                            tls = runtime.current_arch.get_tls()
                        tls_list.append([thread.num, tls, runtime.current_arch.sp])
                extra_info = sorted(tls_list)

                # When using gdbserver, thread.num may start from 2 even though there is no thread.
                # This is confusing, so if there is only the main thread, force it to 1.
                if len(extra_info) == 1:
                    extra_info[0][0] = 1

        # parse
        maps = []
        for line in lines:
            line = line.replace("\t", " ") # for qiling framework
            line = line.strip()
            addr, perm, off, _, rest = line.split(" ", 4)
            addr_start, addr_end = [int(x, 16) for x in addr.split("-")]
            rest = rest.split(" ", 1)
            if len(rest) == 1:
                pathname = ""
            else:
                pathname = rest[1].lstrip()
            inode = int(rest[0])

            for th_num, tls_addr, _ in extra_info:
                if tls_addr and addr_start <= tls_addr < addr_end:
                    pathname += "<tls-th{:d}>".format(th_num)
                    break

            for th_num, _, stack_addr in extra_info:
                if th_num > 1 and stack_addr and addr_start <= stack_addr < addr_end:
                    pathname += "<stack-th{:d}>".format(th_num)
                    break

            off = int(off, 16)
            perm = Permission.from_process_maps(perm)
            sect = Section(
                page_start=addr_start, page_end=addr_end,
                offset=off, permission=perm, inode=inode, path=pathname,
            )
            maps.append(sect)
        return maps

    # get_explored_regions (used at qemu-user mode) is very slow,
    # Because it repeats read_memory many times to find the upper and lower bounds of the page.
    # Cache.cache_until_next is ineffective due to frequent resets (each time the `stepi` runs).
    # Fortunately, memory maps rarely change.
    # The cache is cleared and rechecked when the `vmmap` command is called explicitly.
    @staticmethod
    @Cache.cache_this_session(cache_None=False, per_inferior=True)
    def get_explored_regions():
        """Return sections from auxv exploring."""

        if Config.get_gef_setting("context.disable_vmmap"):
            return []

        if not is_alive():
            return None
        if runtime.current_arch is None:
            return None

        from gef.commands.process.general import ElfInfoCommand

        def is_valid_addr_fast(addr):
            try:
               gdb.selected_inferior().read_memory(addr, 1)
               return True
            except gdb.error: # gdb.MemoryError, or "unavailable" of a core file
                return False

        def get_region_start_end(addr):
            addr &= get_pagesize_mask_high()
            if not is_valid_addr_fast(addr):
                return None, None
            region_start = addr
            region_end = addr + get_pagesize()

            nonlocal regions
            end_addrs = [r.page_end for r in regions]
            start_addrs = [r.page_start for r in regions]

            # up search
            lower_bound = 0
            while True:
                if region_start <= lower_bound:
                    break
                if region_start in end_addrs:
                    break
                if not is_valid_addr_fast(region_start - get_pagesize()):
                    break
                region_start -= get_pagesize()

            upper_bound = 1 << AddressUtil.get_memory_alignment(in_bits=True)
            # down search
            while True:
                if region_end >= upper_bound:
                    break
                if region_end in start_addrs:
                    break
                if not is_valid_addr_fast(region_end):
                    break
                region_end += get_pagesize()
            return region_start, region_end

        def make_regions(addr, label, perm="rw-"):
            if addr is None:
                return []
            # check if already in region
            nonlocal regions
            for rg in regions:
                if rg.page_start <= addr < rg.page_end:
                    return []
            # make region
            start, end = get_region_start_end(addr)
            if start is None:
                return []
            perm = Permission.from_process_maps(perm)
            sect = Section(page_start=start, page_end=end, permission=perm, path=label)
            return [sect]

        def get_ehdr(addr):
            upper_bound = 1 << AddressUtil.get_memory_alignment(in_bits=True)
            for _ in range(128):
                if addr < 0 or addr > upper_bound:
                    return None
                e_magic = read_memory(addr, 4, safe=True)
                if e_magic is None:
                    return None
                if e_magic == b"\x7fELF":
                    return Elf.get_elf(addr)
                addr -= get_pagesize()
            return None

        def parse_region_from_ehdr(addr, label):
            elf = get_ehdr(addr & get_pagesize_mask_high())
            if elf is None:
                return []

            # QEMU user-mode VDSOs may use absolute p_vaddr values.
            # Subtract the PT_LOAD image base so those addresses are not rebased twice.
            load_bases = [phdr.p_vaddr - phdr.p_offset for phdr in elf.phdrs if phdr.p_type == Elf.Phdr.PT_LOAD]
            if not load_bases:
                return []

            pages = []
            for phdr in elf.phdrs:
                # the pages are from PT_LOAD, and only PT_GNU_RELRO lowers their permission (e.g., PT_TLS covers .data)
                if phdr.p_type not in (Elf.Phdr.PT_LOAD, Elf.Phdr.PT_GNU_RELRO):
                    continue
                if not phdr.p_memsz:
                    continue

                vaddr = phdr.p_vaddr
                if elf.is_pie():
                    vaddr += elf.addr - min(load_bases)
                vaddr_end = vaddr + phdr.p_memsz

                offset = phdr.p_offset
                flags = phdr.p_flags

                # align
                vaddr &= get_pagesize_mask_high()
                offset &= get_pagesize_mask_high()
                vaddr_end = (vaddr_end + get_pagesize_mask_low()) & get_pagesize_mask_high()

                # add per pages
                for page_addr in range(vaddr, vaddr_end, get_pagesize()):
                    # check already exist
                    for i, page in enumerate(pages):
                        if page["vaddr"] == page_addr:
                            # found, so fix flags
                            if page["flags"] & Elf.Phdr.PF_X: # already has PF_X
                                flags |= Elf.Phdr.PF_X
                            pages[i]["flags"] = flags # overwrite, because RELRO
                            break
                    else:
                        # not found, so add new page
                        page = {
                            "vaddr": page_addr,
                            "memsize": get_pagesize(),
                            "flags": flags,
                            "offset": offset + (page_addr - vaddr),
                        }
                        pages.append(page)

            pages = sorted(pages, key=lambda x: x["vaddr"])

            # merge contiguous
            prev = pages[0]
            for page in pages[1:]:
                prev_vend = prev["vaddr"] + prev["memsize"]
                if prev["flags"] == page["flags"] and prev_vend == page["vaddr"]:
                    prev["memsize"] += page["memsize"]
                    pages.remove(page)
                else:
                    prev = page

            # page -> section
            sects = []
            for page in pages:
                perm = Permission.from_process_maps(ElfInfoCommand.pflags[page["flags"]].lower())
                page_start = page["vaddr"]
                page_end = page["vaddr"] + page["memsize"]
                off = page["offset"]
                sect = Section(
                    page_start=page_start, page_end=page_end,
                    offset=off, permission=perm, path=label,
                )
                sects.append(sect)
            return sects

        def get_linker(addr):
            if addr is None:
                return None

            # get interp
            elf = get_ehdr(addr & get_pagesize_mask_high())
            if elf is None:
                return None
            phdr = elf.get_phdr(Elf.Phdr.PT_INTERP)
            if phdr is None:
                return None

            vaddr = phdr.p_vaddr
            if elf.is_pie():
                vaddr += elf.addr

            linker = read_cstring_from_memory(vaddr)
            return linker

        def get_link_map(addr):
            if addr is None:
                return None

            # get dynamic
            elf = get_ehdr(addr & get_pagesize_mask_high())
            if elf is None:
                return None
            phdr = elf.get_phdr(Elf.Phdr.PT_DYNAMIC)
            if phdr is None:
                return None

            vaddr = phdr.p_vaddr
            vaddr_end = vaddr + phdr.p_memsz
            if elf.is_pie():
                vaddr += elf.addr
                vaddr_end += elf.addr

            # search DT_DEBUG
            dt_debug = None
            rld_map = None
            for tag_addr in range(vaddr, vaddr_end, runtime.current_arch.ptrsize * 2):
                tag = read_int_from_memory(tag_addr)
                if tag == 21: # DT_DEBUG
                    dt_debug = read_int_from_memory(tag_addr + runtime.current_arch.ptrsize)
                    if dt_debug:
                        break
                elif is_mips() and tag == 0x70000035: # DT_MIPS_RLD_MAP_REL, relative to the entry itself
                    value = read_int_from_memory(tag_addr + runtime.current_arch.ptrsize)
                    rld_map = (tag_addr + value) & ((1 << (runtime.current_arch.ptrsize * 8)) - 1)
                elif is_mips() and tag == 0x70000016 and rld_map is None: # DT_MIPS_RLD_MAP
                    rld_map = read_int_from_memory(tag_addr + runtime.current_arch.ptrsize)

            if not dt_debug and rld_map is not None:
                dt_debug = read_int_from_memory(rld_map, safe=True)
            if not dt_debug:
                # not found
                return None

            # get link_map
            link_map = read_int_from_memory(dt_debug + runtime.current_arch.ptrsize, safe=True)
            if link_map is None:
                return None
            return link_map

        def get_filepath_wrapper():
            filepath = Path.get_filepath()
            if filepath:
                return filepath
            return Path.get_remote_filepath()

        def parse_region_from_link_map(link_map, codebase):
            current = link_map
            new_regions = []
            while True:
                l_addr = read_int_from_memory(current + runtime.current_arch.ptrsize * 0)
                if current == link_map and not l_addr:
                    l_addr = codebase
                l_name = read_int_from_memory(current + runtime.current_arch.ptrsize * 1)
                l_next = read_int_from_memory(current + runtime.current_arch.ptrsize * 3)
                name = read_cstring_from_memory(l_name)
                if not name:
                    name = get_filepath_wrapper() or "[code]"
                new_regions += parse_region_from_ehdr(l_addr, name)
                if l_next == 0:
                    break
                current = l_next
            return new_regions

        def parse_auxv():
            auxv = Auxv.get_auxiliary_values()
            if not auxv:
                return []

            new_regions = []
            codebase = auxv.get("AT_PHDR", None) or auxv.get("AT_ENTRY", None)

            # plan1: from link_map info (code, all loaded shared library)
            link_map = get_link_map(codebase)
            if link_map:
                new_regions += parse_region_from_link_map(link_map, codebase)

            # plan2: use each auxv info (for code, linker)
            else:
                # code
                if "AT_PHDR" in auxv:
                    new_regions += parse_region_from_ehdr(auxv["AT_PHDR"], get_filepath_wrapper() or "[code]")
                elif "AT_ENTRY" in auxv:
                    new_regions += parse_region_from_ehdr(auxv["AT_ENTRY"], get_filepath_wrapper() or "[code]")
                # linker
                if "AT_BASE" in auxv:
                    new_regions += parse_region_from_ehdr(auxv["AT_BASE"], get_linker(codebase) or "[linker]")

            # vdso
            if "AT_SYSINFO_EHDR" in auxv:
                new_regions += parse_region_from_ehdr(auxv["AT_SYSINFO_EHDR"], "[vdso]")
            elif "AT_SYSINFO" in auxv:
                new_regions += parse_region_from_ehdr(auxv["AT_SYSINFO"], "[vdso]")
            return new_regions

        def parse_stack_register():
            # get permission
            stack_permission = "rw-" # default
            auxv = Auxv.get_auxiliary_values()
            if auxv and "AT_PHDR" in auxv:
                elf = get_ehdr(auxv["AT_PHDR"] & get_pagesize_mask_high())
                if elf:
                    phdr = elf.get_phdr(Elf.Phdr.PT_GNU_STACK)
                else:
                    phdr = None
                if phdr:
                    stack_permission = ElfInfoCommand.pflags[phdr.p_flags].lower()
                else:
                    stack_permission = "rwx" # no GNU_STACK phdr means no-NX
            # add region
            return make_regions(runtime.current_arch.sp, "[stack]", stack_permission)

        def parse_registers_and_stack():
            from gef.core.utils import slice_unpack
            queue = set()

            # registers
            for regname in runtime.current_arch.all_registers:
                v = get_register(regname)
                if v is None:
                    continue
                queue.add(v & get_pagesize_mask_high())

            # walk value from stack top
            sp = runtime.current_arch.sp
            if sp is not None:
                try:
                    data = read_memory(sp & get_pagesize_mask_high(), get_pagesize())
                    data = slice_unpack(data, runtime.current_arch.ptrsize)
                    queue |= {d & get_pagesize_mask_high() for d in set(data)}
                except gdb.MemoryError:
                    pass

            # contiguous areas are removed from the queue
            merged_queue = []
            merged_addresses = set()
            for addr in sorted(queue):
                if not is_valid_addr(addr):
                    continue
                if addr - get_pagesize() in merged_addresses:
                    continue
                merged_queue.append(addr)
                merged_addresses.add(addr)

            # add regions
            new_regions = []
            for addr in merged_queue:
                skip = False
                for rg in new_regions:
                    if rg.page_start <= addr < rg.page_end:
                        skip = True
                if not skip:
                    new_regions += make_regions(addr, "<explored>")
            return new_regions

        # ----

        regions = []
        regions += parse_auxv()
        regions += parse_stack_register()

        # walk from known map, because qemu may maps extra regions (?)
        for r in regions.copy():
            regions += make_regions(r.page_start - 1, "<explored>", str(r.permission))
            regions += make_regions(r.page_end + 1, "<explored>", str(r.permission))

        regions += parse_registers_and_stack()

        # ok
        regions = sorted(regions, key=lambda x: x.page_start)

        return regions

    @staticmethod
    def get_process_maps_from_info_proc():
        if Config.get_gef_setting("context.disable_vmmap"):
            return []

        res = gdb.execute("info proc mappings", to_string=True)

        """
        process 2897541
        Mapped address spaces:

                  Start Addr           End Addr       Size     Offset  Perms  objfile
                    0x400000           0x478000    0x78000        0x0  r-xp   /tmp/a.out
                    0x478000           0x48c000    0x14000        0x0  ---p
                    0x48c000           0x492000     0x6000    0x7c000  rw-p   /tmp/a.out
                    0x492000           0x498000     0x6000        0x0  rw-p
              0x400000000000     0x400000001000     0x1000        0x0  ---p
              0x400000001000     0x400000801000   0x800000        0x0  rw-p   [stack]
              0x400000801000     0x400000802000     0x1000        0x0  r-xp
        """
        maps = []
        has_perms = "Perms" in res
        for line in res.splitlines():
            line = line.strip()
            if not line.startswith("0x"):
                continue
            if has_perms:
                addr_start, addr_end, size, offset, perm, *path = line.split(None, 5)
                perm = Permission.from_process_maps(perm)
            else:
                addr_start, addr_end, size, offset, *path = line.split(None, 4)
                perm = Permission(value=Permission.READ)
            addr_start = int(addr_start, 16)
            addr_end = int(addr_end, 16)
            size = int(size, 16)
            offset = int(offset, 16)
            if len(path) == 1:
                path = path[0]
            else:
                path = ""
            sect = Section(
                page_start=addr_start, page_end=addr_end,
                offset=offset, permission=perm, inode=None, path=path,
            )
            maps.append(sect)
        return maps

    @staticmethod
    def get_core_code_ranges():
        """Return the executable ranges of a core file."""
        res = gdb.execute("maintenance info sections", to_string=True).split("Core file:")[-1]
        code_ranges = []
        for start, end, flags in re.findall(r"(0x[0-9a-f]+)->(0x[0-9a-f]+) at 0x[0-9a-f]+: \S+(.*)", res):
            if "CODE" in flags.split():
                code_ranges.append((int(start, 16), int(end, 16)))
        return code_ranges

    @staticmethod
    def get_core_writable_ranges():
        """Return the writable ranges of a core file."""
        res = gdb.execute("maintenance info sections", to_string=True).split("Core file:")[-1]
        writable_ranges = []
        for start, end, name, flags in re.findall(r"(0x[0-9a-f]+)->(0x[0-9a-f]+) at 0x[0-9a-f]+: (\S+)(.*)", res):
            if name.startswith("load") and "READONLY" not in flags.split():
                writable_ranges.append((int(start, 16), int(end, 16)))
        return writable_ranges

    @staticmethod
    def lookup_range(address):
        """Return the (start, end) of the mapping that contains the address, or None."""
        if is_core_file():
            for start, end in ProcessMap.get_core_writable_ranges():
                if start <= address < end:
                    return start, end
            return None
        section = ProcessMap.process_lookup_address(address)
        if section is None:
            return None
        return section.page_start, section.page_end

    __gef_use_info_proc_mappings__ = None # override automatic capability detection

    @staticmethod
    @Cache.cache_this_session(per_inferior=True, until_new_objfile=True)
    def supports_info_proc_mappings():
        try:
            res = gdb.execute("info proc mappings", to_string=True)
            return "warning" not in res and ("Perms" in res or "File" in res)
        except gdb.error:
            return False

    @staticmethod
    def get_process_maps_heuristic():
        if Config.get_gef_setting("context.disable_vmmap"):
            return []

        use_info_proc = ProcessMap.__gef_use_info_proc_mappings__
        if use_info_proc is None:
            use_info_proc = ProcessMap.supports_info_proc_mappings()

        # fast path
        if use_info_proc:
            try:
                res = ProcessMap.get_process_maps_from_info_proc() # don't use cache
            except (gdb.error, ValueError):
                res = []
            if res:
                return res

        # slow path
        return ProcessMap.get_explored_regions() or [] # use cache

    @staticmethod
    @Cache.cache_until_next(per_inferior=True)
    def get_process_maps(outer=False):
        """Return the mapped memory sections."""
        if Config.get_gef_setting("context.disable_vmmap"):
            return []

        if is_qemu_user():
            if outer:
                pid = Pid.get_pid()
                if pid:
                    return ProcessMap.get_process_maps_linux(pid)
                return []
            else: # scan heuristic
                return ProcessMap.get_process_maps_heuristic()

        elif is_pin():
            pid = Pid.get_pid()
            if pid:
                return ProcessMap.get_process_maps_linux(pid)

        elif is_qemu_system():
            return []

        elif is_wine():
            # Wine loads the EXE at Wine's own virtual address space.
            # For typical pwner use cases, Wine itself and its libraries should also be displayed.
            # However, Wine's `monitor mem` does not show them, so this approach is not used.
            # Resolving Wine's PID and retrieving its memory maps is more reliable.
            pid = Pid.get_pid()
            if pid:
                return ProcessMap.get_process_maps_linux(pid)
            return []

        elif is_remote_debug():
            remote_pid = Pid.get_pid(remote=True)
            if remote_pid:
                r = ProcessMap.get_process_maps_linux(remote_pid, remote=True)
                if r:
                    return r
                return ProcessMap.get_process_maps_linux(remote_pid, remote=True, tid=gdb.selected_thread().ptid[1])

        elif is_rr():
            return ProcessMap.get_process_maps_from_info_proc()

        else: # normal pattern
            pid = Pid.get_pid()
            if pid:
                r = ProcessMap.get_process_maps_linux(pid)
                if r:
                    return r
                r = ProcessMap.get_process_maps_linux(pid, tid=gdb.selected_thread().ptid[1])
                if r:
                    return r

        return ProcessMap.get_process_maps_heuristic()

    @staticmethod
    @Cache.cache_until_next(per_inferior=True)
    def get_process_maps_exclude_special_regions(outer=False, allow_vdso=False, allow_vsyscall=False):
        """Return the mapped memory sections,
        exclude [vvar], [vvar_vclock], [vdso], [vsyscall], [sigpage], etc."""
        vmmap = ProcessMap.get_process_maps(outer)
        if vmmap == []:
            return vmmap

        valid_maps = []
        for m in vmmap:
            if "[vvar]" in m.path:
                continue
            if "[vvar_vclock]" in m.path:
                continue
            if "[vdso]" in m.path:
                if not allow_vdso:
                    continue
            if "[vsyscall]" in m.path:
                if not allow_vsyscall:
                    continue
            if "[sigpage]" in m.path: # ARM
                continue
            if "[vectors]" in m.path: # ARM
                continue
            valid_maps.append(m)
        return valid_maps

    @staticmethod
    @Cache.cache_until_next(per_inferior=True)
    def get_loaded_files():
        files = set()
        for m in ProcessMap.get_process_maps():
            if not m.path:
                continue
            if m.path.startswith(("<", "[")):
                continue
            if not os.path.exists(m.path):
                continue
            files.add(m.path)
        return files

    # `info files` called from get_info_files is heavy processing.
    # Moreover, AddressUtil.recursive_dereference causes each address to be resolved every time.
    # Cache.cache_until_next is ineffective due to frequent resets (each time the `stepi` runs).
    # Fortunately, zone information rarely changes.
    # The cache is retained until explicitly cleared.
    @staticmethod
    @Cache.cache_this_session(per_inferior=True, until_new_objfile=True)
    def get_info_files():
        """Retrieve all the files loaded by debuggee."""
        lines = gdb.execute("info files", to_string=True).splitlines()
        info_files = []
        seen = set()
        in_core = False
        for line in lines:
            line = line.strip()
            if not line:
                break
            if not line.startswith("0x"):
                if line.endswith(":"):
                    in_core = line == "Local core dump file:"
                continue
            if in_core:
                continue
            if line in seen:
                continue
            seen.add(line)

            blobs = line.split(None, 6)
            addr_start = int(blobs[0], 16)
            addr_end = int(blobs[2], 16)
            if len(blobs) > 4:
                section_name = blobs[4]
            else:
                section_name = ""
            if "system-supplied DSO" in line:
                filepath = "[vdso]"
            elif len(blobs) == 7:
                filepath = blobs[6]
            else:
                filepath = Path.get_filepath(append_proc_root_prefix=False) or Path.get_remote_filepath() or ""
            Zone = collections.namedtuple("Zone", ["name", "zone_start", "zone_end", "filename"])
            info = Zone(section_name, addr_start, addr_end, filepath)
            info_files.append(info)
        return info_files

    @staticmethod
    @Cache.cache_until_next(per_inferior=True)
    def process_lookup_address(addr):
        """Look up for an address in memory. Return an Address object if found, None otherwise."""
        if not is_alive():
            err("Process is not running")
            return None
        if is_qemu_system() or is_vmware() or is_kgdb():
            return None
        starts, maps = ProcessMap.get_process_map_index()
        if starts is None:
            return next((section for section in maps if section.page_start <= addr < section.page_end), None)
        index = bisect.bisect_right(starts, addr) - 1
        if index >= 0 and addr < maps[index].page_end:
            return maps[index]
        return None

    @staticmethod
    @Cache.cache_until_next(per_inferior=True)
    def process_lookup_path(names, perm_mask=Permission.ALL):
        """Look up for paths in the process memory mapping.
        Return a Section object of the load base address if found, None otherwise."""
        if not is_alive():
            err("Process is not running")
            return None
        if isinstance(names, str):
            names = (names,) # make tuple to iterate
        for sect in ProcessMap.get_process_maps():
            if sect.path in names and sect.permission.value & perm_mask:
                return sect
        for sect in ProcessMap.get_process_maps():
            for name in names:
                if name in sect.path and sect.permission.value & perm_mask:
                    return sect
        return None

    @staticmethod
    def is_target_region(name, path):
        """Return whether the region path matches the name given by the user (e.g., heap, libc or a full path).
        None matches any region."""
        if name is None:
            return True
        path = re.sub(r"(<[^<>]*>)+$", "", path)
        if path == name or path == "[{:s}]".format(name):
            return True
        basename = os.path.basename(path)
        if basename == name:
            return True
        return basename.startswith((name + ".so", name + "-"))

    @staticmethod
    @Cache.cache_until_next(per_inferior=True)
    def file_lookup_address(addr):
        """Look up for a file by its address. Return a Zone object if found, None otherwise."""
        if is_qemu_system() or is_vmware() or is_kgdb():
            # If FGKASLR is enabled, there are too many sections and it will take a long time, so skip them.
            return None
        for info in ProcessMap.get_info_files():
            if info.name == ".tbss":
                continue
            if info.zone_start <= addr < info.zone_end:
                return info
        return None

    @staticmethod
    @Cache.cache_until_next(per_inferior=True)
    def lookup(addr):
        """Try to find the address in the process address space. Return an Address object with caching."""
        return Address(addr)

    @staticmethod
    @Cache.cache_until_next
    def lookup_address(addr):
        """Try to find the address in the process address space. Return an Address object with caching."""
        return ProcessMap.lookup(addr)

    @staticmethod
    def get_section_load_base_address(section):
        base_address = section.page_start
        if section.path and section.offset:
            load_bases = []
            for entry in ProcessMap.get_process_maps():
                if entry.path != section.path or entry.inode != section.inode:
                    continue
                if entry.offset == 0 and entry.page_start < section.page_start:
                    load_bases.append(entry.page_start)
            if load_bases:
                base_address = max(load_bases)
        return base_address

    @staticmethod
    def lookup_file_section(address):
        addr = ProcessMap.lookup(address)
        if addr.section and addr.section.path.startswith("/"):
            return addr.section
        if not addr.info:
            return addr.section
        file_sections = []
        for zone in ProcessMap.get_info_files():
            if zone.filename != addr.info.filename or zone.zone_start > address:
                continue
            zone_section = ProcessMap.process_lookup_address(zone.zone_start)
            if zone_section and zone_section.path.startswith("/"):
                file_sections.append(zone_section)
        if file_sections:
            return max(file_sections, key=lambda x: x.page_start)
        return addr.section

    @staticmethod
    @Cache.cache_until_next(per_inferior=True)
    def get_section_base_address(name):
        if name is None:
            return None
        section = ProcessMap.process_lookup_path(name)
        if section:
            return section.page_start
        # Fail, retry with real path
        section = ProcessMap.process_lookup_path(os.path.realpath(name))
        if section:
            return section.page_start
        return None

    @staticmethod
    def get_section_base_address_by_list(names):
        for name in names:
            page_start = ProcessMap.get_section_base_address(name)
            if page_start is not None:
                return page_start
        return None

    @staticmethod
    def get_section_base_address_by_basename(pattern):
        for section in ProcessMap.get_process_maps():
            if section.path and re.fullmatch(pattern, os.path.basename(section.path)):
                return section.page_start
        return None

    @staticmethod
    @Cache.cache_this_session(cache_None=False, per_inferior=True, until_new_objfile=True)
    def get_codebase():
        auxv = Auxv.get_auxiliary_values() or {}
        addr = auxv.get("AT_PHDR") or auxv.get("AT_ENTRY")
        if addr is not None:
            section = ProcessMap.process_lookup_address(addr)
            if section is not None and section.path:
                return ProcessMap.get_section_load_base_address(section)

        filepath = Path.get_filepath(append_proc_root_prefix=is_container_attach())
        code_base = ProcessMap.get_section_base_address(filepath)
        if code_base is not None:
            return code_base

        filepath = Path.get_filepath_from_info_proc()
        code_base = ProcessMap.get_section_base_address(filepath)
        return code_base

    @staticmethod
    @Cache.cache_until_next(per_inferior=True)
    def get_process_map_index():
        """Return sorted starts and sections, preserving the original order when regions overlap."""
        maps = ProcessMap.get_process_maps()
        ordered = sorted(maps, key=lambda section: section.page_start)
        if any(first.page_end > second.page_start for first, second in zip(ordered, ordered[1:])):
            return None, maps
        return [section.page_start for section in ordered], ordered

class LinuxSignal:
    """Linux signal names and sigaction flags shared by userland and kernel commands."""

    NAMES = {
        1: "SIGHUP",
        2: "SIGINT",
        3: "SIGQUIT",
        4: "SIGILL",
        5: "SIGTRAP",
        6: "SIGABRT",
        7: "SIGBUS",
        8: "SIGFPE",
        9: "SIGKILL",
        10: "SIGUSR1",
        11: "SIGSEGV",
        12: "SIGUSR2",
        13: "SIGPIPE",
        14: "SIGALRM",
        15: "SIGTERM",
        16: "SIGSTKFLT",
        17: "SIGCHLD",
        18: "SIGCONT",
        19: "SIGSTOP",
        20: "SIGTSTP",
        21: "SIGTTIN",
        22: "SIGTTOU",
        23: "SIGURG",
        24: "SIGXCPU",
        25: "SIGXFSZ",
        26: "SIGVTALRM",
        27: "SIGPROF",
        28: "SIGWINCH",
        29: "SIGIO",
        30: "SIGPWR",
        31: "SIGSYS",
        32: "SIGCANCEL",
        33: "SIGSETXID",
        34: "SIGRTMIN",
        64: "SIGRTMAX",
    }
    for number in range(35, 50):
        NAMES[number] = "SIGRTMIN+{:d}".format(number - 34)
    for number in range(63, 49, -1):
        NAMES[number] = "SIGRTMAX-{:d}".format(64 - number)

    # the kernel UAPI numbers the RT signals from SIGRTMIN = 32
    KERNEL_NAMES = {number: name for number, name in NAMES.items() if number < 32}
    KERNEL_NAMES[32] = "SIGRTMIN"
    for number in range(33, 49):
        KERNEL_NAMES[number] = "SIGRTMIN+{:d}".format(number - 32)
    for number in range(49, 65):
        if number < 64:
            KERNEL_NAMES[number] = "SIGRTMAX-{:d}".format(64 - number)
        else:
            KERNEL_NAMES[number] = "SIGRTMAX"

    # the libc reserves the first RT signals for its internal use and moves its SIGRTMIN after them
    LIBC_RESERVED_NAMES = {
        "glibc": {32: "SIGCANCEL", 33: "SIGSETXID"},
        "musl": {32: "SIGTIMER", 33: "SIGCANCEL", 34: "SIGSYNCCALL"},
    }
    # Compatibility for command consumers that have not yet moved to get_libc_names().
    LIBC_NAMES = {libc: dict(names) for libc, names in LIBC_RESERVED_NAMES.items()}
    for libc_names, rtmin in [(LIBC_NAMES["glibc"], 34), (LIBC_NAMES["musl"], 35)]:
        libc_names.update({rtmin: "SIGRTMIN"})
        for number in range(rtmin + 1, 50):
            libc_names[number] = "SIGRTMIN+{:d}".format(number - rtmin)
        for number in range(50, 65):
            libc_names[number] = "SIGRTMAX" if number == 64 else "SIGRTMAX-{:d}".format(64 - number)

    ARCH_NAMES = {
        "MIPS": [
            "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGEMT", "SIGFPE",
            "SIGKILL", "SIGBUS", "SIGSEGV", "SIGSYS", "SIGPIPE", "SIGALRM", "SIGTERM", "SIGUSR1",
            "SIGUSR2", "SIGCHLD", "SIGPWR", "SIGWINCH", "SIGURG", "SIGIO", "SIGSTOP", "SIGTSTP",
            "SIGCONT", "SIGTTIN", "SIGTTOU", "SIGVTALRM", "SIGPROF", "SIGXCPU", "SIGXFSZ",
        ],
        "ALPHA": [
            "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGEMT", "SIGFPE",
            "SIGKILL", "SIGBUS", "SIGSEGV", "SIGSYS", "SIGPIPE", "SIGALRM", "SIGTERM", "SIGURG",
            "SIGSTOP", "SIGTSTP", "SIGCONT", "SIGCHLD", "SIGTTIN", "SIGTTOU", "SIGIO", "SIGXCPU",
            "SIGXFSZ", "SIGVTALRM", "SIGPROF", "SIGWINCH", "SIGPWR", "SIGUSR1", "SIGUSR2",
        ],
        "SPARC": [
            "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGEMT", "SIGFPE",
            "SIGKILL", "SIGBUS", "SIGSEGV", "SIGSYS", "SIGPIPE", "SIGALRM", "SIGTERM", "SIGURG",
            "SIGSTOP", "SIGTSTP", "SIGCONT", "SIGCHLD", "SIGTTIN", "SIGTTOU", "SIGIO", "SIGXCPU",
            "SIGXFSZ", "SIGVTALRM", "SIGPROF", "SIGWINCH", "SIGPWR", "SIGUSR1", "SIGUSR2",
        ],
        "HPPA": [
            "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGSTKFLT", "SIGFPE",
            "SIGKILL", "SIGBUS", "SIGSEGV", "SIGXCPU", "SIGPIPE", "SIGALRM", "SIGTERM", "SIGUSR1",
            "SIGUSR2", "SIGCHLD", "SIGPWR", "SIGVTALRM", "SIGPROF", "SIGIO", "SIGWINCH", "SIGSTOP",
            "SIGTSTP", "SIGCONT", "SIGTTIN", "SIGTTOU", "SIGURG", "SIGXFSZ", "SIGSYS",
        ],
    }

    FLAGS = (
        (0x0000_0001, "SA_NOCLDSTOP"),
        (0x0000_0002, "SA_NOCLDWAIT"),
        (0x0000_0004, "SA_SIGINFO"),
        (0x0000_0400, "SA_UNSUPPORTED"),
        (0x0000_0800, "SA_EXPOSE_TAGBITS"),
        (0x0400_0000, "SA_RESTORER"),
        (0x0800_0000, "SA_ONSTACK"),
        (0x1000_0000, "SA_RESTART"),
        (0x2000_0000, "SA_INTERRUPT"),
        (0x4000_0000, "SA_NODEFER"),
        (0x8000_0000, "SA_RESETHAND"),
    )

    ARCH_FLAGS = {
        "MIPS": ((0x1, "SA_NOCLDSTOP"), (0x8, "SA_SIGINFO"), (0x400, "SA_UNSUPPORTED"),
                 (0x800, "SA_EXPOSE_TAGBITS"), (0x10000, "SA_NOCLDWAIT"), (0x08000000, "SA_ONSTACK"),
                 (0x10000000, "SA_RESTART"), (0x40000000, "SA_NODEFER"), (0x80000000, "SA_RESETHAND")),
        "ALPHA": ((0x1, "SA_ONSTACK"), (0x2, "SA_RESTART"), (0x4, "SA_NOCLDSTOP"),
                  (0x8, "SA_NODEFER"), (0x10, "SA_RESETHAND"), (0x20, "SA_NOCLDWAIT"),
                  (0x40, "SA_SIGINFO"), (0x400, "SA_UNSUPPORTED"), (0x800, "SA_EXPOSE_TAGBITS")),
        "SPARC": ((0x1, "SA_ONSTACK"), (0x2, "SA_RESTART"), (0x4, "SA_RESETHAND"),
                  (0x8, "SA_NOCLDSTOP"), (0x20, "SA_NODEFER"), (0x100, "SA_NOCLDWAIT"),
                  (0x200, "SA_SIGINFO"), (0x400, "SA_UNSUPPORTED"), (0x800, "SA_EXPOSE_TAGBITS")),
        "HPPA": ((0x1, "SA_ONSTACK"), (0x4, "SA_RESETHAND"), (0x8, "SA_NOCLDSTOP"),
                 (0x10, "SA_SIGINFO"), (0x20, "SA_NODEFER"), (0x40, "SA_RESTART"),
                 (0x80, "SA_NOCLDWAIT"), (0x400, "SA_UNSUPPORTED"), (0x800, "SA_EXPOSE_TAGBITS")),
    }

    # the flags that only the kernel sees
    KERNEL_FLAGS = (
        (0x0080_0000, "SA_IMMUTABLE"),
    )

    @staticmethod
    def get_rt_names(rtmin, rtmax):
        middle = (rtmin + rtmax) // 2
        names = {rtmin: "SIGRTMIN"}
        for number in range(rtmin + 1, middle + 1):
            names[number] = "SIGRTMIN+{:d}".format(number - rtmin)
        for number in range(middle + 1, rtmax):
            names[number] = "SIGRTMAX-{:d}".format(rtmax - number)
        names[rtmax] = "SIGRTMAX"
        return names

    @classmethod
    def get_libc_names(cls, libc, rtmax=64):
        names = dict(cls.LIBC_RESERVED_NAMES.get(libc, {}))
        if not names:
            return names
        names.update(cls.get_rt_names(max(names) + 1, rtmax))
        return names

    @classmethod
    def format_flags(cls, flags, extra=()):
        from gef.core.utils import GefUtil
        flags_table = cls.ARCH_FLAGS.get(runtime.current_arch.arch, cls.FLAGS)
        names, unknown = GefUtil.flags_to_names(flags, flags_table + tuple(extra))
        if unknown:
            names.append("{:#x}".format(unknown))
        if names:
            return "|".join(names)
        return "-"

    @classmethod
    def format_mask(cls, mask, names=None, compact=False, nsig=64):
        if names is None:
            names = cls.NAMES
        full_mask = (1 << nsig) - 1
        if compact and bin(mask & full_mask).count("1") > nsig // 2:
            missing = ~mask & full_mask
            if missing:
                return "all except " + cls.format_mask(missing, names, nsig=nsig)
            return "all except none"
        names = [names.get(number, "SIG{:d}".format(number))
                 for number in range(1, nsig + 1) if mask & (1 << (number - 1))]
        if names:
            return ",".join(names)
        return "-"
