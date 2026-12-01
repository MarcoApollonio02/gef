"""Focused upstream parity checks for Task 17C kernel symbol/type commands."""

import os
import sys
import tempfile
import traceback

import gdb

sys.path.insert(0, ".")

from gef import Gef

Gef.main()

from gef.core import runtime
from gef.commands.kernel import symbol_type


def command_instance(name):
    command = runtime.CommandRegistry.get(name)
    if command is None:
        raise AssertionError("{} was not registered".format(name))
    return command


def test_ktypes_cache_key_uses_btf_content_and_target_abi():
    # Mutation caught: the old implementation keyed the header through
    # ksymaddr-remote's kernel-version state rather than the BTF being loaded.
    command = command_instance("ktypes")
    original_arch = runtime.current_arch
    runtime.current_arch = type("FakeArch", (), {"arch": "X86", "mode": "64", "ptrsize": 8})()
    try:
        first = command.get_base_name(b"btf-one")
        second = command.get_base_name(b"btf-two")
    finally:
        runtime.current_arch = original_arch
    assert first != second
    assert os.path.basename(first).startswith("ktypes-")


def test_ks_apply_accepts_text_when_stext_is_missing():
    # Mutation caught: consulting Symbol.get_ksymaddr("_stext") rejects valid
    # targets whose kallsyms exposes _text but not _stext.
    command = command_instance("ksymaddr-remote-apply")
    command.args = type("Args", (), {"quiet": True})()
    original_get_text_base = symbol_type.Ksym.get_text_base
    original_get_kallsyms = symbol_type.Ksym.get_kallsyms
    original_create_blank_elf = symbol_type.GefUtil.create_blank_elf
    original_embed_symbols = symbol_type.GefUtil.embed_symbols
    try:
        symbol_type.Ksym.get_text_base = staticmethod(lambda: 0x1000)
        symbol_type.Ksym.get_kallsyms = staticmethod(
            lambda *args, **kwargs: (
                [(0x1000, "_text", "T"), (0x1100, "target", "T")],
                {},
            )
        )
        with tempfile.TemporaryDirectory() as directory:
            blank_path = os.path.join(directory, "blank.elf")
            output_path = os.path.join(directory, "symbols.elf")
            with open(blank_path, "wb") as file:
                file.write(b"ELF")
            symbol_type.GefUtil.create_blank_elf = staticmethod(lambda start, end: blank_path)
            symbol_type.GefUtil.embed_symbols = staticmethod(lambda path, base, symbols: iter([len(symbols)]))
            assert command.create_symboled_elf(output_path) is True
            assert os.path.exists(output_path)
    finally:
        symbol_type.Ksym.get_text_base = original_get_text_base
        symbol_type.Ksym.get_kallsyms = original_get_kallsyms
        symbol_type.GefUtil.create_blank_elf = original_create_blank_elf
        symbol_type.GefUtil.embed_symbols = original_embed_symbols


def run_checks():
    test_ktypes_cache_key_uses_btf_content_and_target_abi()
    test_ks_apply_accepts_text_when_stext_is_missing()


try:
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM KERNEL BASIC 17C FAIL")
    gdb.execute("quit 1")

print("UPSTREAM KERNEL BASIC 17C PASS")
gdb.execute("quit 0")
