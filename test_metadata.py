import tempfile
import unittest
from pathlib import Path
from metadata import inspect_metadata, compare_metadata, translator_evidence

class MetadataTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.a=Path(self.tmp.name)/'a.bin'; self.b=Path(self.tmp.name)/'b.bin'
    def test_sample(self):
        self.a.write_bytes(b'xx'+b'\0'*8+b'\xff'*4+b'z')
        r=inspect_metadata(self.a,4,2)
        self.assertEqual((r['complete_records'],r['trailing_bytes'],r['zero_records'],r['ff_records'],r['duplicate_sample_records']),(3,1,2,1,1))
        self.assertFalse(r['native_mapping_decoded'])
    def test_stride_sampling(self):
        self.a.write_bytes(bytes(range(100)))
        r=inspect_metadata(self.a,1,0,3)
        self.assertEqual([x['index'] for x in r['examples']],[0,49,99])
    def test_invalid(self):
        self.a.write_bytes(b'abc')
        for n in (0,4,65537):
            with self.assertRaises(ValueError):inspect_metadata(self.a,n)
    def test_compare(self):
        self.a.write_bytes(b'abcdefghij'); self.b.write_bytes(b'abcdEfghi')
        r=compare_metadata(self.a,self.b,4)
        self.assertEqual((r['identical_chunks'],r['changed_chunks'],r['changed_common_bytes'],r['unpaired_bytes']),(2,1,1,1))
        self.assertEqual(r['examples'][0]['first_difference_offset'],4)
    def test_same(self):
        self.a.write_bytes(b'abc');r=compare_metadata(self.a,self.a,2)
        self.assertEqual(r['sha256_a'],r['sha256_b']);self.assertEqual(r['changed_chunks'],0)

    def test_evidence(self):
        self.a.write_text('Firmware mode.... : DBG\nCreating translator\nSSD Start error\nLogical access is possible... : No\n')
        r=translator_evidence([self.a])['reports'][0]
        self.assertEqual(r['matched_line_counts']['translator'],1)
        self.assertEqual(r['matched_line_counts']['errors'],1)
        self.assertEqual(r['evidence']['logical_access'][0]['line'],4)
