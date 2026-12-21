import tempfile,unittest
from pathlib import Path
from case_recovery import coverage_summary,recover_case

class TestCase(unittest.TestCase):
    def test_coverage(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'coverage.csv';p.write_text('byte_offset,byte_length,status,error\n0,512,read,\n512,512,zero_placeholder,x\n1024,512,not_acquired,x\n')
            r=coverage_summary(p,1024,512);self.assertEqual(r['unacquired_bytes'],512);self.assertFalse(r['all_ranges_present'])
            with self.assertRaises(ValueError):coverage_summary(p,512,512)
    def test_bad_coverage(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'coverage.csv';p.write_text('lba,sector_count,status\n1,1,MAPPED\n')
            with self.assertRaises(ValueError):coverage_summary(p,512,512)
    def test_sample_case(self):
        with tempfile.TemporaryDirectory() as t:
            out=Path(t)/'case';r=recover_case(Path(__file__).parent/'sample_recovery'/'demo_disk.img',out,512,True)
            self.assertTrue(r['operation_ok'],r);self.assertTrue((out/'case_report.json').is_file());self.assertEqual((out/'volume_001'/'00000001_HELLO.TXT').read_bytes(),b'hello')
