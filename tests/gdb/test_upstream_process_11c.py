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
    from gef.commands.process.type import TypesCommand

    source = inspect.getsource(TypesCommand.do_invoke)
    check("selected_inferior().num" in source, "types cache is not scoped to the inferior")
    check("tuple(gdb.objfiles())" in source, "types cache is not scoped to loaded objfiles")


def test_cpp_vtable_accepts_non_ascii_rtti_names():
    from gef.commands.process import structure

    source = inspect.getsource(structure.CppVtableCommand.read_typeinfo)
    check("allow_non_ascii=True" in source, "RTTI name reader rejects non-ASCII bytes")
    check("backslashreplace" in source, "demangler output is not decoded safely")


def test_stack_frame_error_and_sparc64_bias_seams():
    from gef.commands.process.info import StackFrameCommand

    source = inspect.getsource(StackFrameCommand.do_invoke)
    check("except (gdb.error, RuntimeError)" in source,
          "selected_frame RuntimeError is not handled")
    check("stack_hi += 0x7ff" in source and "stack_lo += 0x7ff" in source,
          "SPARC64 stack bias is missing")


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
