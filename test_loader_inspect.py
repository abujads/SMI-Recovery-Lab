import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from loader_inspect import inspect_bin
from logview import render_report

class OfflineLoaderTests(unittest.TestCase):
    def test_arbitrary_controller_size_and_hash(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'unrecognized.bin'
            for b in (b'SM2258XT'+bytes(123), b'unknown', b''):
                p.write_bytes(b)
                with patch('transport.scan_windows') as scan:
                    r=inspect_bin(p)
                    scan.assert_not_called()
                self.assertTrue(r['operation_ok'])
                self.assertEqual(r['loader_sha256'],hashlib.sha256(b).hexdigest())
                self.assertFalse(r['execution_attempted'])
                self.assertFalse(r['hardware_access_attempted'])
                self.assertIn('[OK]',render_report('Inspect',r))
    def test_marker_crosses_read_boundary(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'test.bin'; n=1024*1024-3
            p.write_bytes(bytes(n)+b'SM2258XT')
            r=inspect_bin(p)
            self.assertIn({'marker':'SM2258XT','first_offset':f'0x{n:X}'},r['marker_hints'])
    def test_unknown_layout_not_assumed(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'test.bin';p.write_bytes(bytes(66048))
            r=inspect_bin(p)
            self.assertIsNone(r['candidate_payload_bytes'])
            self.assertFalse(r['observed_layout_hint'])
    def test_known_layout_is_hint_only(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'test.bin';p.write_bytes(b'\xf1\x27'+bytes(62462))
            r=inspect_bin(p)
            self.assertTrue(r['observed_layout_hint'])
            self.assertEqual(r['candidate_payload_bytes'],61440)
            self.assertEqual(r['live_compatibility'],'Not established by offline inspection')
