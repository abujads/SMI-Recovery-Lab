import unittest,json
from pathlib import Path
from debug_trace import frames,masked_match
from logview import render_report
class TestTraceAudit(unittest.TestCase):
    def test_wrong_capture(self):
        with self.assertRaises(ValueError):frames(b'not a capture')
    def test_mask(self):
        x=bytes(512);y=x[:46]+b'SM2259XA'+x[54:]
        self.assertTrue(masked_match(y,x));self.assertFalse(masked_match(y[:-1]+b'X',x));self.assertFalse(masked_match(x,x))
    def test_evidence(self):
        a=json.loads(Path(__file__).with_name('debug-trace-evidence.json').read_text())['attempts']
        self.assertEqual(len(a),2);self.assertTrue(all(r['loader_first_sector_matches'] and r['parameter_first_sector_matches'] and not r['dbg_verified'] for r in a))
        self.assertNotEqual(a[0]['loader_sha256'],a[1]['loader_sha256'])
    def test_display(self):
        d=json.loads(Path(__file__).with_name('debug-trace-evidence.json').read_text())
        text=render_report('Prepare',dict(romdebug_preflight=True,operation_ok=True,layout=[],warning='No upload',trace_evidence=d))
        self.assertIn('DBG not verified',text);self.assertIn('RECORDED DEBUG EXECUTION AUDIT',text)
