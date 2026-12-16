import unittest
from diagnostics import parse_log
class TestDiagnostics(unittest.TestCase):
    def test_pc(self):
        r=parse_log('Firmware mode........ : ROM\nMPISP code name..... : A\nCalling executable code.... : Ok\nFirmware mode...... : DBG\nCP table loading\nSSD Start error')
        self.assertEqual(r['tool'],'PC-3000'); self.assertEqual([x['value'] for x in r['fields']['Firmware mode']],['ROM','DBG']);self.assertEqual(r['loader_attempts'][0]['loader'],'A');self.assertTrue(any(x['text']=='SSD Start error' for x in r['events']))
    def test_mrt(self):
        r=parse_log('Firmware working mode : ...: ROM\nDefault Loader Name : ....: A\nLoad loader : .....: Fail');self.assertEqual(r['tool'],'MRT');self.assertEqual(r['loader_attempts'][0]['loader'],'A')
    def test_pages(self):
        r=parse_log('MPISP code name.... : A\nchannel: 0; chip: 0; block: 0x0000; page: 0x0001.... : Page is empty\nchannel: 0; chip: 0; block: 0x0000.... : E1 (Def Tbl)');self.assertEqual(r['physical_page_outcomes'],{'Page is empty':1});self.assertEqual(len(r['service_blocks']),1)
    def test_flashid(self):
        self.assertEqual(parse_log('v0.569a\nController : SM2259XA in ROM Mode')['tool'],'SMI Flash ID')
if __name__=='__main__':unittest.main()
