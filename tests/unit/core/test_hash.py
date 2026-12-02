"""Unit tests for gef.core.hash (class `Hash`), run outside gdb.

In the monolithic gef.py the `Hash` class relied on module-level globals. The
extraction initially dropped those imports, leaving 7 undefined globals that
raised NameError on user-reachable code paths. These tests pin the names as real
module globals *and* exercise the paths that were broken.
"""

import sys
import types

import pytest

import gef.core.hash as hash_mod
from gef.core.hash import Hash, String


# The 7 globals that were undefined after the extraction (verbatim from gef.py).
MISSING_GLOBALS = ("GEF_TEMP_DIR", "String", "collections", "math", "os", "re", "sys")


GROUP_1_HASHES = (
    (Hash.CubeHash, Hash.CubeHash, "a220b4bf5023e750c2a34dcd5564a8523d32e17fab6fbe0f18a0b0bf5a65632b"),
    (Hash.ECOHBase, Hash.ECOH224, "1e77cba613e3ffc0559fbd9f05656cb194efada12e4e6838c4e8ec72"),
    (Hash.ESSENCEBase, Hash.ESSENCE256, "bc18d5031327f5b4a8d8ee93b46bf1dd6038bbebd98d9cd1aa88e074d0d2c6bc"),
    (Hash.HamsiBase, Hash.Hamsi256, "6b017b90971fdb646700dea0e50e7ac1f6a75a849b2809a55eedcde4c65daf1f"),
    (Hash.JHBase, Hash.JH256, "924bc82f24a76d519d4f69493da7fa70dc88bdb6016b6d1cc1dcf7def15e9cdd"),
)


GROUP_2_HASHES = (
    (Hash.KupynaBase, Hash.Kupyna256, "0bd1b36109f1318411a0517315aa46b8839df06622a278676f5487996c9cfc04"),
    (Hash.LuffaBase, Hash.Luffa256, "f29311b87e9e40de7699be23fbeb5a47cb16ea4f5556d47ca40c12ad764a73bd"),
    (Hash.MDC2, Hash.MDC2, "3ff42120ee863f5d910cf2ee5064f82f"),
    (
        Hash.ParallelHashBase,
        Hash.ParallelHash128,
        "10e25248a5b5ef8cfbbcb0f9d14c7e1786d0a3a2304197fbd1351617dc7e74a8",
    ),
)


GROUP_3_HASHES = (
    (Hash.PhotonBeetle, Hash.PhotonBeetle, "dc5662956bbd5ef559268636b4544585bad9472712e953fd006c965f48f1c258"),
    (Hash.SIMDBase, Hash.SIMD256, "071bda9fa6887f45d9a5993e01ad6dc89a20414c84020ae0c1ef5c1a56589d08"),
    (Hash.SWIFFTXBase, Hash.SWIFFTX256, "b76bf4fdfcf51bcb5b8fe337b19975506b0432e9f591cf4284f3b00bac3f2365"),
    (Hash.Xoodyak, Hash.Xoodyak, "661f71b331a0c1214441c4b4a811697e9109bc0b3c4e1e647c4d1127b18e2a1e"),
)


class FakeFFI:
    def __init__(self, fail_verify=False, fail_new=False):
        self.fail_verify = fail_verify
        self.fail_new = fail_new
        self.verify_tmpdirs = []
        self.new_calls = 0

    def cdef(self, _declarations):
        return None

    def verify(self, _source, **kwargs):
        self.verify_tmpdirs.append(kwargs.get("tmpdir"))
        if self.fail_verify:
            raise RuntimeError("synthetic CFFI compilation failure")
        return object()

    def new(self, _declaration, _initializer=None):
        self.new_calls += 1
        if self.fail_new:
            raise RuntimeError("synthetic CFFI packing failure")
        raise AssertionError("unexpected successful fake allocation")


def install_fake_cffi(monkeypatch, **kwargs):
    ffi = FakeFFI(**kwargs)
    module = types.ModuleType("cffi")
    module.FFI = lambda: ffi
    monkeypatch.setitem(sys.modules, "cffi", module)
    return ffi


def test_module_imports_without_gdb():
    # Importing must not pull in gdb (the unit tier runs outside a GDB session).
    assert hash_mod is not None


def test_hash_class_exists():
    assert Hash is not None


@pytest.mark.parametrize("name", MISSING_GLOBALS)
def test_previously_missing_names_are_module_globals(name):
    # Regression for the missing-import defect: each name must resolve as a real
    # module global of gef.core.hash, not an undefined global.
    assert name in vars(hash_mod), "gef.core.hash.%s is not a module global" % name


def test_stdlib_globals_are_usable():
    assert hash_mod.collections.namedtuple("CFFI", "ffi lib")(1, 2).lib == 2
    assert hash_mod.math.isqrt(9) == 3
    assert hash_mod.math.e > 2.7 and hash_mod.math.pi > 3.1
    assert hash_mod.os.path.join("a", "b") == "a/b"
    assert hash_mod.re.fullmatch(r"\d+", "123").group() == "123"
    assert hash_mod.sys.maxsize > 0
    assert isinstance(hash_mod.GEF_TEMP_DIR, str)


def test_string_global_is_the_string_class():
    assert hash_mod.String is String
    assert hash_mod.String.bytes2str(b"abc") == "abc"


def test_sha512_224_known_answer():
    # `struct`/`hashlib` path: known-answer check for input b"abc".
    assert Hash.SHA512_224(b"abc").hexdigest() == (
        "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa"
    )


def test_ntlm_uses_string_bytes2str():
    # `Hash.NTLM.update` calls `String.bytes2str(password)` for bytes input, the
    # exact line that previously raised NameError.
    assert len(Hash.NTLM(b"abc").digest()) == 16
    # str input goes through `update` and must agree with the bytes path.
    assert Hash.NTLM(b"abc").hexdigest() == Hash.NTLM().update("abc").hexdigest()


def test_cubehash_set_params_uses_re():
    # `CubeHash.set_params` calls `re.fullmatch(...)`, reached from __init__.
    h = Hash.CubeHash(params="CubeHash160+16/32+160-256")
    h.update(b"abc")
    assert len(h.digest()) == 32
    # An invalid spec must still be rejected (proves re.fullmatch actually ran).
    with pytest.raises(ValueError):
        Hash.CubeHash(params="not-a-cubehash-spec")


@pytest.mark.parametrize("base_class,hash_class,expected", GROUP_1_HASHES)
def test_group_1_hashes_fall_back_after_cached_cffi_failure(
    monkeypatch, base_class, hash_class, expected
):
    # A failed native build is cached so every later instance must use the
    # pure-Python backend, while retaining the algorithm's known answer.
    monkeypatch.setitem(sys.modules, "cffi", types.ModuleType("cffi"))
    monkeypatch.setattr(base_class, "cffi_cache", {hash_class: None}, raising=False)

    instance = hash_class()
    assert instance.USE_CFFI is False
    assert instance.update(b"abc").hexdigest() == expected


@pytest.mark.parametrize("base_class,hash_class,_expected", GROUP_1_HASHES)
def test_group_1_hashes_cache_cffi_verify_failure(
    monkeypatch, base_class, hash_class, _expected
):
    ffi = install_fake_cffi(monkeypatch, fail_verify=True)
    cache = {}
    monkeypatch.setattr(base_class, "cffi_cache", cache, raising=False)

    first = hash_class()
    second = hash_class()

    assert ffi.verify_tmpdirs == [hash_mod.os.path.join(hash_mod.GEF_TEMP_DIR, "cffi")]
    assert cache[hash_class] is None
    assert first.USE_CFFI is False
    assert second.USE_CFFI is False


@pytest.mark.parametrize(
    "base_class,hash_class",
    (
        (Hash.ECOHBase, Hash.ECOH224),
        (Hash.ESSENCEBase, Hash.ESSENCE256),
        (Hash.HamsiBase, Hash.Hamsi256),
    ),
)
def test_group_1_hashes_cache_cffi_packing_failure(monkeypatch, base_class, hash_class):
    ffi = install_fake_cffi(monkeypatch, fail_new=True)
    cache = {}
    monkeypatch.setattr(base_class, "cffi_cache", cache, raising=False)

    first = hash_class()
    second = hash_class()

    assert ffi.verify_tmpdirs == [hash_mod.os.path.join(hash_mod.GEF_TEMP_DIR, "cffi")]
    assert ffi.new_calls == 1
    assert cache[hash_class] is None
    assert first.USE_CFFI is False
    assert second.USE_CFFI is False


@pytest.mark.parametrize("_base_class,hash_class,_expected", GROUP_1_HASHES)
def test_group_1_hashes_reject_non_bytes_input(_base_class, hash_class, _expected):
    with pytest.raises(TypeError, match="data must be bytes-like"):
        hash_class("abc")


@pytest.mark.parametrize("base_class,hash_class,expected", GROUP_2_HASHES)
def test_group_2_hashes_fall_back_after_cached_cffi_failure(
    monkeypatch, base_class, hash_class, expected
):
    monkeypatch.setitem(sys.modules, "cffi", types.ModuleType("cffi"))
    monkeypatch.setattr(base_class, "cffi_cache", {hash_class: None}, raising=False)

    instance = hash_class()
    assert instance.USE_CFFI is False
    assert instance.update(b"abc").hexdigest() == expected


@pytest.mark.parametrize("base_class,hash_class,_expected", GROUP_2_HASHES)
def test_group_2_hashes_cache_cffi_verify_failure(
    monkeypatch, base_class, hash_class, _expected
):
    ffi = install_fake_cffi(monkeypatch, fail_verify=True)
    cache = {}
    monkeypatch.setattr(base_class, "cffi_cache", cache, raising=False)

    first = hash_class()
    second = hash_class()

    assert ffi.verify_tmpdirs == [hash_mod.os.path.join(hash_mod.GEF_TEMP_DIR, "cffi")]
    assert cache[hash_class] is None
    assert first.USE_CFFI is False
    assert second.USE_CFFI is False


@pytest.mark.parametrize(
    "base_class,hash_class",
    (
        (Hash.KupynaBase, Hash.Kupyna256),
        (Hash.LuffaBase, Hash.Luffa256),
        (Hash.MDC2, Hash.MDC2),
    ),
)
def test_group_2_hashes_cache_cffi_packing_failure(monkeypatch, base_class, hash_class):
    ffi = install_fake_cffi(monkeypatch, fail_new=True)
    cache = {}
    monkeypatch.setattr(base_class, "cffi_cache", cache, raising=False)

    first = hash_class()
    second = hash_class()

    assert ffi.verify_tmpdirs == [hash_mod.os.path.join(hash_mod.GEF_TEMP_DIR, "cffi")]
    assert ffi.new_calls == 1
    assert cache[hash_class] is None
    assert first.USE_CFFI is False
    assert second.USE_CFFI is False


@pytest.mark.parametrize("_base_class,hash_class,_expected", GROUP_2_HASHES)
def test_group_2_hashes_reject_non_bytes_input(_base_class, hash_class, _expected):
    with pytest.raises(TypeError, match="data must be bytes-like"):
        hash_class("abc")


def test_murmurhash3_x86_32_normalizes_little_endian_digest():
    assert Hash.MurmurHash3_x86_32().digest_normalize("fa93ddb3") == "3017643002"


def test_murmurhash3_x86_32_known_answer():
    assert Hash.MurmurHash3_x86_32(b"abc").hexdigest() == "fa93ddb3"


def test_murmurhash3_x86_32_rejects_non_bytes_input():
    with pytest.raises(TypeError, match="data must be bytes-like"):
        Hash.MurmurHash3_x86_32("abc")


@pytest.mark.parametrize("base_class,hash_class,expected", GROUP_3_HASHES)
def test_group_3_hashes_fall_back_after_cached_cffi_failure(
    monkeypatch, base_class, hash_class, expected
):
    monkeypatch.setitem(sys.modules, "cffi", types.ModuleType("cffi"))
    monkeypatch.setattr(base_class, "cffi_cache", {hash_class: None}, raising=False)

    instance = hash_class()
    assert instance.USE_CFFI is False
    assert instance.update(b"abc").hexdigest() == expected


@pytest.mark.parametrize("base_class,hash_class,_expected", GROUP_3_HASHES)
def test_group_3_hashes_cache_cffi_verify_failure(
    monkeypatch, base_class, hash_class, _expected
):
    ffi = install_fake_cffi(monkeypatch, fail_verify=True)
    cache = {}
    monkeypatch.setattr(base_class, "cffi_cache", cache, raising=False)

    first = hash_class()
    second = hash_class()

    assert ffi.verify_tmpdirs == [hash_mod.os.path.join(hash_mod.GEF_TEMP_DIR, "cffi")]
    assert cache[hash_class] is None
    assert first.USE_CFFI is False
    assert second.USE_CFFI is False


@pytest.mark.parametrize(
    "base_class,hash_class",
    (
        (Hash.PhotonBeetle, Hash.PhotonBeetle),
        (Hash.SIMDBase, Hash.SIMD256),
        (Hash.SWIFFTXBase, Hash.SWIFFTX256),
    ),
)
def test_group_3_hashes_cache_cffi_packing_failure(monkeypatch, base_class, hash_class):
    ffi = install_fake_cffi(monkeypatch, fail_new=True)
    cache = {}
    monkeypatch.setattr(base_class, "cffi_cache", cache, raising=False)

    first = hash_class()
    second = hash_class()

    assert ffi.verify_tmpdirs == [hash_mod.os.path.join(hash_mod.GEF_TEMP_DIR, "cffi")]
    assert ffi.new_calls == 1
    assert cache[hash_class] is None
    assert first.USE_CFFI is False
    assert second.USE_CFFI is False


@pytest.mark.parametrize("_base_class,hash_class,_expected", GROUP_3_HASHES)
def test_group_3_hashes_reject_non_bytes_input(_base_class, hash_class, _expected):
    with pytest.raises(TypeError, match="data must be bytes-like"):
        hash_class("abc")


def test_floppsy_update_uses_math():
    # `Floppsy.setup`/`round_seed`/`update` use `math.e`/`math.pi`/`math.isqrt`.
    h = Hash.Floppsy().update(b"abc")
    assert len(h.digest()) == 8
    assert len(Hash.Floppsy(b"abc").hexdigest()) == 16


def test_fsb_pi_bin_uses_os_and_gef_temp_dir(tmp_path, monkeypatch):
    # `FSBPiBin.make_pi_bin` does `os.path.join(GEF_TEMP_DIR, ...)` *before* its
    # try block, so the NameError was uncaught. Shrink the pi-bin size and stub
    # the (heavy) pi digit generation; the file-I/O path around GEF_TEMP_DIR is
    # what this test pins down. Full FSB construction is intentionally avoided:
    # without gmpy2 it would compute a multi-million-digit pi in pure Python.
    monkeypatch.setattr(hash_mod, "GEF_TEMP_DIR", str(tmp_path))
    pi_cls = Hash.FSBBase.FSBPiBin
    monkeypatch.setattr(pi_cls, "size_bytes", 1)
    monkeypatch.setattr(pi_cls, "digits", 8)
    monkeypatch.setattr(pi_cls, "pi_fractional_digits", lambda self, n: "0" * 8)

    data = pi_cls().make_pi_bin()

    assert data == b"\x00"
    assert (tmp_path / "FSB_hash_pi.bin").read_bytes() == data
