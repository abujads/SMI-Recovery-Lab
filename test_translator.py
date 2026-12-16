import csv
import tempfile
import unittest
from pathlib import Path
from translator import reconstruct
from logview import render_report

class TranslatorTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.p=Path(self.temp.name);self.src=self.p/'chip.bin';self.src.write_bytes(b'A'*512+b'B'*512+b'C'*512)
        self.map=self.p/'map.csv';self.out=self.p/'result.img'
    def mapping(self,*rows):
        with self.map.open('w',newline='') as f:
            w=csv.writer(f);w.writerow(('lba','sector_count','source','offset'));w.writerows(rows)
    def test_reorder_duplicates_and_holes(self):
        self.mapping((3,1,'chip.bin',0),(1,1,'chip.bin',1024),(1,1,'chip.bin',1024))
        r=reconstruct(self.map,512,5,self.out)
        self.assertEqual(self.out.read_bytes(),bytes(512)+b'C'*512+bytes(512)+b'A'*512+bytes(512))
        self.assertEqual((r['mapped_sectors'],r['missing_sectors'],r['duplicate_rows'],r['gap_ranges']),(2,3,1,3))
        self.assertEqual(r['coverage_percent'],40)
        with open(r['coverage_path'],newline='') as f:rows=list(csv.DictReader(f))
        self.assertEqual([row['status'] for row in rows],['MISSING_ZERO_PLACEHOLDER','MAPPED','MISSING_ZERO_PLACEHOLDER','MAPPED','MISSING_ZERO_PLACEHOLDER'])
        self.assertEqual(self.src.read_bytes(),b'A'*512+b'B'*512+b'C'*512)
    def test_overlap(self):
        self.mapping((0,2,'chip.bin',0),(1,2,'chip.bin',512))
        r=reconstruct(self.map,512,4,self.out)
        self.assertFalse(r['operation_ok']);self.assertFalse(self.out.exists());self.assertEqual(r['mapped_sectors'],3)
        self.assertIn('[FAILED]',render_report('Translator',r))
    def test_bounds(self):
        for row in [(0,4,'chip.bin',0),(4,1,'chip.bin',0),(0,0,'chip.bin',0),(-1,1,'chip.bin',0),(0,1,'chip.bin',1025)]:
            self.mapping(row)
            with self.assertRaises(ValueError):reconstruct(self.map,512,4,self.out)
            self.assertFalse(self.out.exists())
    def test_validation_only(self):
        self.mapping((0,3,'chip.bin',0));r=reconstruct(self.map,512,3)
        self.assertEqual(r['coverage_percent'],100);self.assertFalse(r['image_created'])
    def test_no_overwrite(self):
        self.mapping((0,1,'chip.bin',0));self.out.write_bytes(b'old')
        with self.assertRaises(FileExistsError):reconstruct(self.map,512,1,self.out)
        self.assertEqual(self.out.read_bytes(),b'old')
    def test_existing_coverage(self):
        self.mapping((0,1,'chip.bin',0));c=Path(str(self.out)+'.coverage.csv');c.write_text('old')
        with self.assertRaises(FileExistsError):reconstruct(self.map,512,1,self.out)
        self.assertFalse(self.out.exists());self.assertEqual(c.read_text(),'old')
    def test_4k_multi_source(self):
        (self.p/'a.bin').write_bytes(b'D'*4096);(self.p/'b.bin').write_bytes(b'E'*4096)
        self.mapping(('0x1',1,'a.bin',0),(0,1,'b.bin',0))
        r=reconstruct(self.map,4096,2,self.out)
        self.assertEqual(self.out.read_bytes(),b'E'*4096+b'D'*4096);self.assertEqual(r['source_files'],2)
    def test_invalid_csv(self):
        self.map.write_text('lba,offset\n0,0\n')
        with self.assertRaises(ValueError):reconstruct(self.map,512,1)
        self.mapping()
        with self.assertRaises(ValueError):reconstruct(self.map,512,1)
    def test_mapping_not_source(self):
        self.mapping((0,1,'map.csv',0))
        with self.assertRaisesRegex(ValueError,'cannot be a data source'):reconstruct(self.map,512,1)
    def test_invalid_geometry(self):
        self.mapping((0,1,'chip.bin',0))
        for sector,total in [(1024,1),(512,0),(512,1<<63)]:
            with self.assertRaises(ValueError):reconstruct(self.map,sector,total)
if __name__=='__main__':unittest.main()
