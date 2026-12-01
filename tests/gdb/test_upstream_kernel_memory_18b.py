#!/usr/bin/env python3
"""Focused parity checks for kernel page and address translation commands."""

import inspect
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.commands.kernel import page as command  # noqa: E402
from gef.core import runtime  # noqa: E402

Gef.main()


def test_kpagecache_is_registered_once():
    registered = [cls._cmdline_ for cls in runtime.CommandRegistry.registered]
    assert registered.count("kpagecache") == 1


def test_page_translation_uses_the_shared_kernel_page_resolver():
    events = []

    class Resolver:
        PAGE_SHIFT = 12
        meta = []

        def initialize(self):
            events.append("initialize")
            return True

        def phys2page(self, address):
            events.append(("phys2page", address))
            return 0xFFFF888000001000

    saved_page = command.Kernel.page
    saved_info = command.info
    try:
        command.Kernel.page = staticmethod(lambda: Resolver())
        command.info = lambda _message: None
        instance = command.PhysToPageCommand.__new__(command.PhysToPageCommand)
        instance.print_output = lambda **_kwargs: events.append(tuple(instance.out))
        inspect.unwrap(command.PhysToPageCommand.do_invoke)(
            instance, SimpleNamespace(phys=0x1234, rescan=False)
        )
    finally:
        command.Kernel.page = saved_page
        command.info = saved_info

    assert events == [
        "initialize",
        ("phys2page", 0x1000),
        (
            "Page descriptor validity (RAM holes and hotplug state) is not verified.",
            "Phys: 0x1000 -> Page: 0xffff888000001000",
        ),
    ]


def test_unmapped_virtual_address_reports_an_error():
    errors = []
    saved_v2p = command.AddrMap.v2p
    saved_err = command.err
    saved_kgdb = command.is_kgdb
    saved_arm = command.is_arm
    try:
        command.AddrMap.v2p = staticmethod(lambda _address, **_kwargs: None)
        command.err = errors.append
        command.is_kgdb = lambda: False
        command.is_arm = lambda: False
        inspect.unwrap(command.Virt2PhysCommand.do_invoke)(
            command.Virt2PhysCommand.__new__(command.Virt2PhysCommand),
            SimpleNamespace(address=0xDEADBEEF, force_normal=False, force_secure=False),
        )
    finally:
        command.AddrMap.v2p = saved_v2p
        command.err = saved_err
        command.is_kgdb = saved_kgdb
        command.is_arm = saved_arm

    assert errors == ["Not mapped"]


for _name, _fn in sorted(globals().items()):
    if _name.startswith("test_"):
        _fn()

print("UPSTREAM KERNEL MEMORY 18B PASS")
gdb.execute("quit 0")
