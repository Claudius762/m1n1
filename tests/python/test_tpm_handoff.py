# SPDX-License-Identifier: MIT
"""Host tests for attach_tpm()'s /chosen/aura,tpm-base handoff.

Mu publishes TPM2 and MSFT0101 only when /chosen/aura,tpm-base holds exactly
eight little-endian bytes. The property must exist before start() uploads the
ADT, and a failed attach must publish nothing and leave no engine, profile or
partial state behind.
"""

import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "proxyclient"))

from m1n1 import hv as hv_module
from m1n1.adt import ADTNodeStruct, load_adt
from m1n1.hv import HV


BASE = 0x200800000
PROP = "aura,tpm-base"


def _node(name, props=None, children=None):
    values = {"name": name.encode() + b"\0", **(props or {})}
    return dict(
        property_count=len(values),
        child_count=len(children or []),
        properties=[
            dict(name=k, size=len(v), value=v) for k, v in values.items()
        ],
        children=children or [],
    )


def _adt(with_chosen=True):
    children = [_node("chosen")] if with_chosen else []
    raw = ADTNodeStruct.build(_node("device-tree", children=children))
    return load_adt(raw)


def _raw_chosen_prop(adt):
    root = ADTNodeStruct.parse(adt.build())
    for child in root.children:
        props = {p.name: p for p in child.properties}
        name = props.get("name")
        if name is not None and name.value.rstrip(b"\0") == b"chosen":
            prop = props.get(PROP)
            if prop is None:
                return None
            return prop.size, prop.value
    raise AssertionError("chosen node missing from rebuilt ADT")


class FakeDirtyMaps:
    def __init__(self):
        self.zones = []

    def set(self, zone):
        self.zones.append(zone)


class FakeProxy:
    def __init__(self, map_result=0):
        self.map_result = map_result
        self.maps = []

    def hv_map_tpm(self, base, mode):
        self.maps.append((base, mode))
        return self.map_result


class FakeProfile:
    def __init__(self, host, path):
        self.host = host
        self.path = path
        self.dir = None

    def open(self, create=False):
        self.host.events.append(("profile_open", self.path, create))
        if self.host.open_error is not None:
            raise self.host.open_error
        self.dir = str(self.path)
        return self

    def close(self):
        self.host.events.append(("profile_close", self.path))
        if self.host.close_error is not None:
            raise self.host.close_error


class FakeSwtpmEngine:
    def __init__(self, host, profile_dir):
        self.host = host
        self.profile_dir = profile_dir

    def start(self):
        self.host.events.append(("engine_start", self.profile_dir))
        if self.host.start_error is not None:
            raise self.host.start_error

    def stop(self):
        self.host.events.append(("engine_stop", self.profile_dir))
        if self.host.stop_error is not None:
            raise self.host.stop_error

    def send(self, cmd):
        raise AssertionError("attach_tpm() must not send TPM commands")


class FakeHost:
    def __init__(self):
        self.events = []
        self.open_error = None
        self.start_error = None
        self.probe_error = None
        self.stop_error = None
        self.close_error = None
        self.engines = []

    def TpmProfile(self, path):
        return FakeProfile(self, path)

    def SwtpmEngine(self, profile_dir):
        engine = FakeSwtpmEngine(self, profile_dir)
        self.engines.append(engine)
        return engine

    def probe(self, engine):
        self.events.append(("probe", engine.profile_dir))
        if self.probe_error is not None:
            raise self.probe_error


class CallerEngine:
    def __init__(self):
        self.profile_dir = "caller-owned"
        self.stop_calls = 0

    def stop(self):
        self.stop_calls += 1


def _make_hv(adt=None):
    hv = object.__new__(HV)
    hv.started = False
    hv.adt = adt if adt is not None else _adt()
    hv.mmio_maps = {}
    hv.dirty_maps = FakeDirtyMaps()
    hv.tpm_dev = None
    hv.tpm_engine = None
    hv.tpm_profile = None
    hv.tpm_base = None
    hv.p = FakeProxy()
    return hv


def _host(host):
    return mock.patch.object(hv_module, "load_tpm_host", return_value=host)


class TpmHandoffTests(unittest.TestCase):
    def test_publishes_explicit_eight_byte_little_endian_base(self):
        for base in (0x10000000, BASE):
            with self.subTest(base=hex(base)):
                hv = _make_hv()
                self.assertEqual(hv.attach_tpm(base=base), base)
                self.assertEqual(
                    _raw_chosen_prop(hv.adt),
                    (8, struct.pack("<Q", base)),
                )
                self.assertEqual(hv.adt["/chosen"].getprop(PROP),
                                 struct.pack("<Q", base))
                self.assertEqual(hv.p.maps, [(base, 0)])
                self.assertIsNone(hv.tpm_dev)
                self.assertIsNone(hv.tpm_engine)
                self.assertIsNone(hv.tpm_profile)
                self.assertEqual(hv.tpm_base, base)
                zone, ident = next(iter(hv.mmio_maps))
                self.assertEqual(zone, range(base, base + 0x1000))
                self.assertEqual(ident, "TPM")

    def test_publishes_only_with_engine_and_sets_state(self):
        host = FakeHost()
        hv = _make_hv()
        with _host(host):
            self.assertEqual(
                hv.attach_tpm(base=BASE, profile="/tmp/tpm-p0"),
                BASE,
            )
        self.assertEqual(
            host.events,
            [
                ("profile_open", "/tmp/tpm-p0", False),
                ("engine_start", "/tmp/tpm-p0"),
                ("probe", "/tmp/tpm-p0"),
            ],
        )
        self.assertIs(hv.tpm_engine, host.engines[0])
        self.assertEqual(hv.tpm_profile.path, "/tmp/tpm-p0")
        self.assertIsNotNone(hv.tpm_dev)
        self.assertEqual(hv.p.maps, [(BASE, 1)])
        self.assertEqual(_raw_chosen_prop(hv.adt),
                         (8, struct.pack("<Q", BASE)))

    def test_create_flag_is_forwarded_to_the_profile(self):
        host = FakeHost()
        hv = _make_hv()
        with _host(host):
            hv.attach_tpm(base=BASE, profile="/tmp/fresh", create=True)
        self.assertEqual(host.events[0], ("profile_open", "/tmp/fresh", True))

    def test_default_base_uses_the_module_allocator(self):
        hv = _make_hv()
        with mock.patch.object(
            hv_module, "alloc_mmio_base", return_value=BASE
        ) as alloc:
            self.assertEqual(hv.attach_tpm(), BASE)
        alloc.assert_called_once_with(hv.adt, 0x1000)
        self.assertEqual(_raw_chosen_prop(hv.adt),
                         (8, struct.pack("<Q", BASE)))

    def test_no_free_mmio_window_fails_without_side_effects(self):
        hv = _make_hv()
        with mock.patch.object(
            hv_module, "alloc_mmio_base", return_value=None
        ):
            with self.assertRaisesRegex(ValueError, "no free MMIO window"):
                hv.attach_tpm()
        self.assertIsNone(_raw_chosen_prop(hv.adt))
        self.assertEqual(hv.p.maps, [])

    def test_refuses_after_start_without_side_effects(self):
        host = FakeHost()
        hv = _make_hv()
        hv.started = True
        with _host(host):
            with self.assertRaisesRegex(RuntimeError, "before hv.start"):
                hv.attach_tpm(base=BASE, profile="/tmp/tpm-p0")
        self.assertEqual(host.events, [])
        self.assertEqual(hv.p.maps, [])
        self.assertIsNone(_raw_chosen_prop(hv.adt))
        self.assertIsNone(hv.tpm_engine)
        self.assertIsNone(hv.tpm_profile)
        self.assertIsNone(hv.tpm_base)

    def test_missing_chosen_fails_closed_before_side_effects(self):
        host = FakeHost()
        hv = _make_hv(_adt(with_chosen=False))
        with _host(host):
            with self.assertRaisesRegex(RuntimeError, "/chosen"):
                hv.attach_tpm(base=BASE, profile="/tmp/tpm-p0")
        self.assertEqual(host.events, [])
        self.assertEqual(hv.p.maps, [])

    def test_invalid_base_is_refused_before_side_effects(self):
        for base in (0, 0x1001):
            with self.subTest(base=hex(base)):
                host = FakeHost()
                hv = _make_hv()
                with _host(host):
                    with self.assertRaisesRegex(
                        ValueError, "nonzero 4 KiB aligned"
                    ):
                        hv.attach_tpm(base=base, profile="/tmp/tpm-p0")
                self.assertEqual(host.events, [])
                self.assertEqual(hv.p.maps, [])
                self.assertIsNone(_raw_chosen_prop(hv.adt))

    def test_profile_open_failure_publishes_nothing_and_skips_engine(self):
        host = FakeHost()
        host.open_error = RuntimeError("corrupt TPM profile")
        hv = _make_hv()
        with _host(host):
            with self.assertRaisesRegex(RuntimeError, "corrupt TPM profile"):
                hv.attach_tpm(base=BASE, profile="/tmp/tpm-p0")
        self.assertEqual(
            host.events, [("profile_open", "/tmp/tpm-p0", False)]
        )
        self.assertEqual(hv.p.maps, [])
        self.assertIsNone(_raw_chosen_prop(hv.adt))
        self.assertIsNone(hv.tpm_engine)
        self.assertIsNone(hv.tpm_profile)

    def test_probe_failure_stops_engine_closes_profile_and_publishes_nothing(self):
        host = FakeHost()
        host.probe_error = RuntimeError("probe refused")
        hv = _make_hv()
        with _host(host):
            with self.assertRaisesRegex(RuntimeError, "probe refused"):
                hv.attach_tpm(base=BASE, profile="/tmp/tpm-p0")
        self.assertEqual(
            host.events,
            [
                ("profile_open", "/tmp/tpm-p0", False),
                ("engine_start", "/tmp/tpm-p0"),
                ("probe", "/tmp/tpm-p0"),
                ("engine_stop", "/tmp/tpm-p0"),
                ("profile_close", "/tmp/tpm-p0"),
            ],
        )
        self.assertEqual(hv.p.maps, [])
        self.assertIsNone(_raw_chosen_prop(hv.adt))
        self.assertIsNone(hv.tpm_dev)
        self.assertIsNone(hv.tpm_engine)
        self.assertIsNone(hv.tpm_profile)
        self.assertIsNone(hv.tpm_base)
        self.assertEqual(hv.mmio_maps, {})

    def test_engine_start_failure_closes_profile_and_publishes_nothing(self):
        host = FakeHost()
        host.start_error = RuntimeError("swtpm start failed")
        hv = _make_hv()
        with _host(host):
            with self.assertRaisesRegex(RuntimeError, "swtpm start failed"):
                hv.attach_tpm(base=BASE, profile="/tmp/tpm-p0")
        self.assertEqual(
            host.events,
            [
                ("profile_open", "/tmp/tpm-p0", False),
                ("engine_start", "/tmp/tpm-p0"),
                ("profile_close", "/tmp/tpm-p0"),
            ],
        )
        self.assertEqual(hv.p.maps, [])
        self.assertIsNone(_raw_chosen_prop(hv.adt))
        self.assertIsNone(hv.tpm_engine)
        self.assertIsNone(hv.tpm_profile)

    def test_map_failure_cleans_up_engine_and_profile(self):
        host = FakeHost()
        hv = _make_hv()
        hv.p = FakeProxy(map_result=-1)
        with _host(host):
            with self.assertRaisesRegex(Exception, "hv_map_tpm failed"):
                hv.attach_tpm(base=BASE, profile="/tmp/tpm-p0")
        self.assertEqual(
            host.events[-2:],
            [
                ("engine_stop", "/tmp/tpm-p0"),
                ("profile_close", "/tmp/tpm-p0"),
            ],
        )
        self.assertEqual(hv.p.maps, [(BASE, 1)])
        self.assertIsNone(_raw_chosen_prop(hv.adt))
        self.assertIsNone(hv.tpm_dev)
        self.assertIsNone(hv.tpm_engine)
        self.assertIsNone(hv.tpm_profile)
        self.assertEqual(hv.mmio_maps, {})

    def test_caller_engine_is_left_to_its_caller_on_failure(self):
        host = FakeHost()
        host.probe_error = RuntimeError("probe refused")
        engine = CallerEngine()
        hv = _make_hv()
        with _host(host):
            with self.assertRaisesRegex(RuntimeError, "probe refused"):
                hv.attach_tpm(base=BASE, engine=engine)
        self.assertEqual(engine.stop_calls, 0)
        self.assertEqual(hv.p.maps, [])
        self.assertIsNone(_raw_chosen_prop(hv.adt))
        self.assertIsNone(hv.tpm_engine)

    def test_cleanup_errors_do_not_mask_the_original_failure(self):
        host = FakeHost()
        host.probe_error = RuntimeError("probe refused")
        host.stop_error = RuntimeError("stop failed")
        host.close_error = RuntimeError("close failed")
        hv = _make_hv()
        with _host(host):
            with self.assertRaisesRegex(RuntimeError, "probe refused"):
                hv.attach_tpm(base=BASE, profile="/tmp/tpm-p0")
        self.assertIn(("engine_stop", "/tmp/tpm-p0"), host.events)
        self.assertIn(("profile_close", "/tmp/tpm-p0"), host.events)
        self.assertIsNone(_raw_chosen_prop(hv.adt))
        self.assertIsNone(hv.tpm_engine)
        self.assertIsNone(hv.tpm_profile)


    def test_verify_tpm_base_property_reads_uploaded_adt_bytes(self):
        hv = _make_hv()
        with self.assertRaisesRegex(RuntimeError, "aura,tpm-base"):
            hv.verify_tpm_base_property(BASE)
        hv.attach_tpm(base=BASE)
        self.assertEqual(hv.verify_tpm_base_property(BASE), BASE)

    def test_verify_tpm_base_property_rejects_wrong_encoding_and_base(self):
        hv = _make_hv()
        hv.attach_tpm(base=BASE)
        chosen = hv.adt["/chosen"]
        setattr(chosen, "aura,tpm_base", struct.pack("<I", BASE & 0xffffffff))
        with self.assertRaisesRegex(RuntimeError, "8-byte"):
            hv.verify_tpm_base_property(BASE)
        for bad in (0, BASE + 1, 0xfffffffffffff000):
            with self.subTest(base=hex(bad)):
                with self.assertRaises(ValueError):
                    hv.verify_tpm_base_property(bad)

    def test_run_guest_attaches_and_verifies_tpm_before_start(self):
        source = (REPO / "proxyclient" / "tools" / "run_guest.py").read_text(
            encoding="utf-8")
        for flag in ("--attach-tpm", "--tpm-profile", "--tpm-create"):
            self.assertIn(flag, source)
        attach = source.index("hv.attach_tpm(")
        verify = source.index("verify_tpm_base_property(")
        start = source.rindex("hv.start()")
        self.assertLess(attach, start)
        self.assertLess(verify, start)


if __name__ == "__main__":
    unittest.main()
