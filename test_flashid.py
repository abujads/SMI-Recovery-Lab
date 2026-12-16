import unittest
from flashid import parse_report,decode_candidate_response
class FlashTests(unittest.TestCase):
    def test_bank(self):
        r=parse_report('Controller : SM2259XA (SM2259XT2) in ROM Mode\nBank00: 0x98,0x3c,0x98,0xb3,0x76,0xe3,0x0,0x1 - sample')
        self.assertEqual(r['controller_family_hint'],'SM2259XT2');self.assertTrue(r['rom_mode_reported']);self.assertEqual(r['ids'][0]['full_id'],'983C98B376E30001');self.assertTrue(r['ids'][0]['catalog_matches'])
    def test_blank(self):self.assertTrue(parse_report('FlashID: 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff - none')['ids'][0]['empty_pattern'])
    def test_malformed(self):self.assertEqual(parse_report('Bank00: 0x1')['ids'],[])
    def test_alias(self):
        b=bytearray(512);b[46:54]=b'SM2259X3';self.assertEqual(decode_candidate_response(bytes(b))['known_alias'],'SM2259XT3')
    def test_reject(self):
        for b in (b'',bytes(512),b'\xff'*512):
            with self.assertRaises(ValueError):decode_candidate_response(b)
    def test_no_false_g(self):
        b=bytearray(512);b[46:54]=b'SM2259XA';self.assertEqual(decode_candidate_response(bytes(b))['known_alias'],'SM2259XT2')
    def test_error(self):self.assertTrue(any('failed' in x for x in parse_report('ATA: R1 failed! Error: 0x1')['warnings']))
