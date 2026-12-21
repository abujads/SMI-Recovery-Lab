import tempfile, unittest, json, struct
from pathlib import Path
from mapping_import import build_from_export

class TestMappingImport(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name)
        self.data=self.p/'data.bin';self.data.write_bytes(b'A'*512+b'B'*512+b'C'*512)
        self.meta=self.p/'meta.bin';self.profile=self.p/'profile.json'
        self.cfg=dict(format='documented-fixed-record-v1',layout_reference='Synthetic test layout only',record_bytes=16,sector_bytes=512,total_sectors=4,sectors_per_record=1,byte_order='little',lba_field=[0,4],byte_offset_field=[4,4],sequence_field=[8,4],sequence_order='unsigned_nonwrapping',valid_field=[12,4],valid_value=1)
    def run_case(self,rows,output=None):
        self.meta.write_bytes(b''.join(struct.pack('<IIII',*r) for r in rows));self.profile.write_text(json.dumps(self.cfg));return build_from_export(self.meta,self.data,self.profile,output)
    def test_stale_and_missing(self):
        out=self.p/'out.img';r=self.run_case([(2,0,1,1),(2,512,2,1),(0,1024,3,1),(0,1024,3,1),(3,0,9,0)],out)
        self.assertEqual(r['stale_records'],1);self.assertEqual(r['duplicate_records'],1);self.assertEqual(r['missing_sectors'],2);self.assertEqual(out.read_bytes(),b'C'*512+bytes(512)+b'B'*512+bytes(512))
    def test_conflict(self):
        out=self.p/'out.img';r=self.run_case([(0,0,1,1),(0,512,1,1)],out);self.assertFalse(r['operation_ok']);self.assertFalse(out.exists())
    def test_bounds(self):
        with self.assertRaises(ValueError):self.run_case([(4,0,1,1)])
    def test_overlap(self):
        self.cfg['sectors_per_record']=2;r=self.run_case([(0,0,1,1),(1,0,2,1)]);self.assertFalse(r['operation_ok'])
    def test_requires_sequence_semantics(self):
        self.cfg.pop('sequence_order');
        with self.assertRaises(ValueError):self.run_case([(0,0,1,1)])
