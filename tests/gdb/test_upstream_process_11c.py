"""Focused parity checks for Task 11C process structure/type commands."""

import inspect
import sys
import traceback

import gdb

sys.path.insert(0, ".")
from gef import *

Gef.main()


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def test_display_type_bitfields_and_static_members():
    from gef.commands.process.type import DisplayTypeCommand

    class FieldType:
        sizeof = 4

        def __str__(self):
            return "unsigned int"

    class Field:
        type = FieldType()
        bitsize = 3
        bitpos = 11
        is_base_class = False

    class StaticField:
        type = FieldType()
        bitsize = 0
        is_base_class = False

    class Struct:
        code = gdb.TYPE_CODE_STRUCT
        name = "sample"
        sizeof = 8

        def items(self):
            return [("flags", Field()), ("count", StaticField())]

    class Command:
        pass

    command = Command()
    check(DisplayTypeCommand.dump_type(command, Struct(), "sample"),
          "dump_type rejected a struct")
    output = "\n".join(command.out)
    check("0x0001:0x3" in output, "bitfield byte:bit offset was not rendered")
    check("static unsigned int" in output, "static member was not identified")


def test_types_cache_is_inferior_scoped():
    from gef.commands.process import type as type_module

    class Inferior:
        num = 1

    class Args:
        use_cache = False

    class Command:
        cache = []
        get_types_calls = 0

        def get_types(self):
            self.get_types_calls += 1
            self.out.append("fresh-{:d}".format(self.get_types_calls))

        def print_output(self):
            pass

    command = Command()
    args = Args()
    identity = {"inferior": Inferior(), "objfiles": (object(),)}
    old_selected_inferior = type_module.gdb.selected_inferior
    old_objfiles = type_module.gdb.objfiles
    type_module.gdb.selected_inferior = lambda: identity["inferior"]
    type_module.gdb.objfiles = lambda: identity["objfiles"]
    invoke = inspect.unwrap(type_module.TypesCommand.do_invoke)
    try:
        invoke(command, args)
        check(command.get_types_calls == 1, "initial type query did not run")
        args.use_cache = True
        invoke(command, args)
        check(command.get_types_calls == 1, "matching identity did not reuse the cache")

        changed = Inferior()
        changed.num = 2
        identity["inferior"] = changed
        invoke(command, args)
        check(command.get_types_calls == 2, "inferior change did not invalidate the cache")

        identity["objfiles"] = (object(),)
        invoke(command, args)
        check(command.get_types_calls == 3, "objfile change did not invalidate the cache")
    finally:
        type_module.gdb.selected_inferior = old_selected_inferior
        type_module.gdb.objfiles = old_objfiles


def test_cpp_vtable_accepts_non_ascii_rtti_names():
    from gef.commands.process import structure

    class Command:
        ptrsize = 8
        typeinfos = {}
        cppfilt = "c++filt"

    seen = {}
    old_read_int = structure.read_int_from_memory
    old_read_cstring = structure.read_cstring_from_memory
    old_lookup = structure.Symbol.lookup_gdb
    old_external = structure.GefUtil.gef_execute_external

    def read_int(address, *args, **kwargs):
        return {0x4000: 0x1000, 0x4008: 0x2000}.get(address, 0)

    def read_cstring(address, **kwargs):
        seen.update(kwargs)
        return "Tést"

    structure.read_int_from_memory = read_int
    structure.read_cstring_from_memory = read_cstring
    structure.Symbol.lookup_gdb = staticmethod(lambda address: ("__class_type_info", 0))
    structure.GefUtil.gef_execute_external = staticmethod(
        lambda argv: b"typeinfo name for T\xc3\xa9st\xff"
    )
    try:
        record = structure.CppVtableCommand.read_typeinfo(Command(), 0x4000)
        check(seen.get("allow_non_ascii") is True, "RTTI reader did not allow UTF-8 bytes")
        check(record["name"] == "Tést\\xff",
              "invalid demangler bytes were not decoded with backslash replacement")
    finally:
        structure.read_int_from_memory = old_read_int
        structure.read_cstring_from_memory = old_read_cstring
        structure.Symbol.lookup_gdb = old_lookup
        structure.GefUtil.gef_execute_external = old_external


def test_stack_frame_error_and_sparc64_bias_seams():
    from gef.commands.debugging.context import DereferenceCommand
    from gef.commands.process import info as info_module
    from gef.core import runtime

    class Arch:
        ptrsize = 8
        stack_grow_down = True

    invoke = inspect.unwrap(info_module.StackFrameCommand.do_invoke)
    old_selected_frame = info_module.gdb.selected_frame
    old_err = info_module.err
    old_arch = runtime.current_arch
    errors = []
    info_module.err = errors.append
    info_module.gdb.selected_frame = lambda: (_ for _ in ()).throw(RuntimeError("no frame"))
    runtime.current_arch = Arch()
    try:
        invoke(object(), object())
        check(errors == ["Failed to get frame information"],
              "selected_frame RuntimeError was not handled")
    finally:
        info_module.gdb.selected_frame = old_selected_frame
        info_module.err = old_err

    class Frame:
        def __init__(self, sp, older=None, pc=0):
            self.sp = sp
            self._older = older
            self._pc = pc

        def older(self):
            return self._older

        def pc(self):
            return self._pc

        def read_register(self, name):
            return self.sp

    older = Frame(0x110, pc=0xdead)
    frame = Frame(0x100, older=older)
    seen_bases = []
    seen_addresses = []
    old_sparc64 = info_module.is_sparc64
    old_dereference = info_module.AddressUtil.dereference
    old_pprint = DereferenceCommand.pprint_dereferenced
    old_print = info_module.gef_print
    info_module.gdb.selected_frame = lambda: frame
    info_module.is_sparc64 = lambda: True
    info_module.AddressUtil.dereference = staticmethod(
        lambda address: seen_addresses.append(address) or 0
    )
    DereferenceCommand.pprint_dereferenced = staticmethod(
        lambda base, offset: seen_bases.append(base) or "entry"
    )
    info_module.gef_print = lambda value: None
    runtime.current_arch = Arch()
    try:
        invoke(object(), object())
        check(seen_bases == [0x8ff, 0x8ff], "biased lower bound did not drive traversal")
        check(seen_addresses == [0x8ff, 0x907], "biased upper bound did not bound traversal")
    finally:
        runtime.current_arch = old_arch
        info_module.gdb.selected_frame = old_selected_frame
        info_module.is_sparc64 = old_sparc64
        info_module.AddressUtil.dereference = old_dereference
        DereferenceCommand.pprint_dereferenced = old_pprint
        info_module.gef_print = old_print


tests = [
    test_display_type_bitfields_and_static_members,
    test_types_cache_is_inferior_scoped,
    test_cpp_vtable_accepts_non_ascii_rtti_names,
    test_stack_frame_error_and_sparc64_bias_seams,
]

failures = []
for test in tests:
    try:
        test()
    except Exception:
        failures.append((test.__name__, traceback.format_exc()))

if failures:
    for name, detail in failures:
        print("FAIL: {}\n{}".format(name, detail))
    print("UPSTREAM PROCESS 11C FAIL ({:d} failures)".format(len(failures)))
    gdb.execute("quit 1")

print("UPSTREAM PROCESS 11C PASS")
gdb.execute("quit 0")
