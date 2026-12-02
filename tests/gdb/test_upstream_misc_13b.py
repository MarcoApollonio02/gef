#!/usr/bin/env python3
"""Focused Task 13B conversion and generation parity checks."""

import os
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

from gef import Gef  # noqa: E402
from gef.commands.misc.generation import PatternCreateCommand  # noqa: E402
from gef.core import runtime  # noqa: E402
from gef.core.color import Color  # noqa: E402


gdb.execute("set pagination off")
gdb.execute("set confirm off")
Gef.main()
gdb.execute("gef config context.enable false")
gdb.execute("file /bin/true")
gdb.execute("starti")


def command_output(command):
    return Color.remove_color(gdb.execute(command, to_string=True))


def test_u2d_accepts_leading_zero_decimal_integers():
    output = command_output("u2d 0123")
    assert "unsigned long long <-> double" in output, output


def test_addressify_preserves_single_digit_byte_boundaries():
    output = command_output("addressify 0x0 0x5")
    assert "0x000000000500" in output, output


def test_convert_value_and_memory_reach_conversion_output():
    cases = (
        ("convert value", "convert value 0x41", "pack8:"),
        ("convert memory", "convert memory $pc 1", "unpack8:"),
    )
    for command_name, invocation, expected in cases:
        command = runtime.CommandRegistry.get(command_name)
        original_print_output = command.print_output
        try:
            command.print_output = lambda *args, **kwargs: None
            command_output(invocation)
            assert any(expected in line for line in command.out), command.out
        finally:
            command.print_output = original_print_output


def test_pattern_generation_supports_an_explicit_period():
    pattern = PatternCreateCommand.generate_cyclic_pattern(8, "ab", period=3)
    assert pattern == b"aaababbb", pattern


def test_pattern_generation_rejects_invalid_inputs():
    invalid = (
        (-1, "ab", 2, "must not be negative"),
        (4, "aa", 2, "distinct bytes"),
        (5, "ab", 2, "exceeds the maximum"),
        (4, "ab", 0, "must be positive"),
    )
    for length, charset, period, message in invalid:
        try:
            PatternCreateCommand.generate_cyclic_pattern(length, charset, period=period)
        except ValueError as exception:
            assert message in str(exception), exception
        else:
            raise AssertionError("invalid pattern input was accepted: {!r}".format((length, charset, period)))


def test_large_pattern_warns_before_saving_convenience_variable():
    original_limit = gdb.parameter("max-value-size")
    try:
        gdb.execute("set max-value-size 16")
        output = command_output("pattern create -n 2 16")
    finally:
        gdb.execute("set max-value-size {:d}".format(original_limit))
    assert "[*] Not saved as a convenience variable" in output, output


def test_harness_forced_failure():
    assert os.environ.get("GEF_TASK13B_FORCE_FAILURE") != "1", "forced harness failure"


_failures = []
for _name, _fn in sorted(globals().items()):
    if not _name.startswith("test_"):
        continue
    try:
        _fn()
    except Exception as _error:
        _failures.append("{}: {}: {}".format(_name, type(_error).__name__, _error))

if _failures:
    print("UPSTREAM MISC 13B FAIL")
    print("\n".join(_failures))
    gdb.execute("quit 1")

print("UPSTREAM MISC 13B PASS")
gdb.execute("quit 0")
