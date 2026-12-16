"""External initialization handoff; standard IDENTIFY only, no loader operations."""
import re
from transport import probe_selected
from diagnostics import import_log
from catalog import find_nand
from recovery import regular, sha256

MODES = ('Unknown', 'ROM', 'MPISP', 'ROM Debug', 'Normal ISP')
CONTROLLERS = ('Unknown', 'SM2258', 'SM2258XT', 'SM2259XT', 'SM2259XT2', 'SM2259XT2G', 'SM2259XT3', 'SM2259XT3G')
TOOLS = ('Easy Tools', 'MRT', 'PC-3000', 'Other / unknown')

def attach(selected, method, controller, mode, tool, nand=''):
    if controller not in CONTROLLERS or mode not in MODES or tool not in TOOLS:
        raise ValueError('Invalid session metadata')
    nand = re.sub(r'[\s:\-]', '', nand).upper()
    if nand and not re.fullmatch(r'[0-9A-F]{12}', nand):
        raise ValueError('NAND ID must be six hexadecimal bytes or blank')
    result = {'external_session': True, 'reported_controller': controller,
              'reported_mode': mode, 'initialization_tool': tool,
              'reported_nand_id': nand or None, 'mode_independently_verified': False,
              'metadata_source': 'Operator entry; not independently verified',
              'loader_upload_attempted': False, 'reset_attempted': False,
              'warning': 'Standard IDENTIFY only. No vendor mailbox, loader, reset, physical NAND read or translator operation. Not a hardware write blocker.'}
    try:
        result['identity'] = probe_selected(selected, method)
        result['operation_ok'] = True
    except Exception as e:
        result.update(operation_ok=False, error=str(e))
    if nand:
        result['nand_catalog'] = find_nand(nand)
    return result

def import_evidence(paths):
    reports = []
    for path in paths:
        r = import_log(path)
        fields = r.get('fields', {})
        ids = []
        for k in ('Chips id', 'Chip id', 'NAND ID', 'Flash ID'):
            for row in fields.get(k, []):
                s = re.sub(r'^0x', '', row['value'], flags=re.I).upper()
                if re.fullmatch(r'[0-9A-F]{12,16}', s) and s[:12] not in ids:
                    ids.append(s[:12])
        for row in r.get('report', {}).get('ids', []):
            if not row.get('empty_pattern') and row['id6'] not in ids:
                ids.append(row['id6'])
        r['nand_catalog_candidates'] = [find_nand(x) for x in ids]
        reports.append(r)
    return {'external_reports': reports, 'report_count': len(reports),
            'warning': 'Imported tool-reported results only. Reports may describe different devices; no session identity or successful data access is inferred.'}

def inventory_exports(paths):
    rows = []
    for path in paths:
        p = regular(path)
        size = p.stat().st_size
        rows.append({'file': p.name, 'bytes': size, 'sha256': sha256(p), 'source_path': str(p)})
    return {'exported_resources': rows, 'warning': 'File inventory only. CP, SA, ISP and translator formats are not decoded by this operation. Original files are not modified.'}
