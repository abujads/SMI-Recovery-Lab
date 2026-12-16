"""Offline search over supplied package inventory. No firmware execution."""
import json,re
from pathlib import Path

def load_catalog():
    return json.loads(Path(__file__).with_name('resource_catalog.json').read_text(encoding='utf8'))

def find_nand(nand_id):
    key=re.sub(r'[ ,:\-]', '',nand_id).upper()
    if not re.fullmatch(r'[0-9A-F]{12}',key):raise ValueError('Enter exactly six hexadecimal NAND ID bytes.')
    c=load_catalog()
    return {'nand_id':key,'matches':[r for r in c['flash_rows'] if r['nand_id']==key],'warning':c['warning']+' No match does not prove lack of support: only extracted databases are indexed.'}

def loader_catalog():
    c=load_catalog()
    return {'packages':[{'archive':p['archive'],'members_total':len(p['members']),'members_verified':sum(r['content_verified'] for r in p['members']),'resources':[r for r in p['members'] if r['role_hint'] in ('MPISP','ROMDEBUG','DGISP','FLASH_DB')]} for p in c['packages']], 'warning':c['warning']}
