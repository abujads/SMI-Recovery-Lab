import unittest
from catalog import load_catalog,find_nand,loader_catalog
class CatalogTests(unittest.TestCase):
    def test_packages(self):self.assertEqual(len(load_catalog()['packages']),5)
    def test_exact(self):self.assertTrue(find_nand('98,3C,98,B3,76,E3')['matches'])
    def test_invalid(self):
        with self.assertRaises(ValueError):find_nand('98')
    def test_absent(self):self.assertEqual(find_nand('000000000000')['matches'],[])
    def test_hashes(self):
        for p in loader_catalog()['packages']:
            for r in p['resources']:
                self.assertEqual(bool(r['sha256']),r['content_verified'])
                self.assertFalse(r['validated_for_recovery'])
