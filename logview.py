"""Pure display formatting; reports remain unchanged for JSON export."""
from datetime import datetime
import re

LABELS = {'lba48':'48-bit LBA', 'sectors':'Total sectors', 'logical_sector_bytes':'Logical sector size', 'reported_capacity_bytes':'Reported capacity', 'capacity_bytes':'Windows capacity', 'probe_allowed':'Active probe allowed', 'boot':'Boot disk', 'system':'System disk', 'bus':'Interface', 'model':'Model', 'serial':'Serial number', 'firmware':'Firmware revision', 'device':'Device path', 'transport':'Transport', 'scsi_status':'SCSI status', 'ata_status':'ATA status', 'ata_error':'ATA error', 'cdb_hex':'SCSI CDB', 'unique_id':'Unique ID', 'path':'Path', 'source_sha256':'Source SHA-256', 'sha256':'SHA-256', 'id6':'NAND ID (6 bytes)', 'full_id':'Full NAND ID', 'rom_mode_reported':'ROM mode reported'}

def label(key):
    return LABELS.get(key, str(key).replace('_',' ').capitalize())

def scalar(key, value):
    if value is None: return 'Not available'
    if isinstance(value, bool): return 'Yes' if value else 'No'
    if key in ('reported_capacity_bytes','capacity_bytes') and isinstance(value, (int,float)):
        return f'{value:,} bytes  ({value/1048576:,.2f} MiB / {value/1e9:,.3f} GB)'
    if key=='logical_sector_bytes' and isinstance(value,int): return f'{value:,} bytes'
    if key=='scsi_status' and isinstance(value,int): return f'0x{value:02X}' + (' (GOOD)' if value==0 else '')
    if key=='cdb_hex' and isinstance(value,str): return ' '.join(value[i:i+2].upper() for i in range(0,len(value),2))
    if isinstance(value,int): return f'{value:,}'
    return str(value)

def field(key,value,indent=0):
    return ' '*indent + f'{label(key):.<32} : {scalar(key,value)}'

def tree(value, indent=0):
    lines=[]
    prefix=' '*indent
    if isinstance(value,dict):
        for k,v in value.items():
            if k in ('identify_hex','raw_flash_hex','raw_info_hex','raw_mpinfo_hex','last_handshake_hex'): continue
            if isinstance(v,(dict,list)):
                lines.append(prefix+label(k)+ (f' ({len(v)} items)' if isinstance(v,list) else '') + ':')
                lines.extend(tree(v,indent+2))
            elif k=='warning': lines.append(prefix+'[NOTE] '+scalar(k,v))
            else: lines.append(field(k,v,indent))
    elif isinstance(value,list):
        if not value: lines.append(prefix+'None')
        for i,v in enumerate(value,1):
            if isinstance(v,(dict,list)):
                lines.append(prefix+f'-- Entry {i} --'); lines.extend(tree(v,indent+2))
            else: lines.append(prefix+f'{i}. {scalar("",v)}')
    else: lines.append(prefix+scalar('',value))
    return lines

def mode_hint(model):
    if not isinstance(model,str): return None
    if re.match(r'^SM59XT[23]A\s*-',model,re.I): return 'ROM-like identity (model hint only)'
    if model.upper()=='SM2256AB-XX-YYYYYYYY': return 'MPISP-like identity (model hint only)'
    return None

def manual_upload_status(report):
    """Interpret recorded events only; never authorize further device access."""
    if not report.get('manual_mpisp'):
        return None
    events = report.get('commands', [])
    def returned(stage):
        return sum(e.get('stage') == stage and e.get('direction') == 'OUT'
                   and not e.get('error') and e.get('completion') != 'not established'
                   for e in events)
    if report.get('operation_ok'):
        return 'MPISP verified'
    if report.get('mpisp_signature_verified'):
        return 'MPISP signature verified; final IDENTIFY check incomplete or failed'
    if returned('Execute MPISP sequence') >= 2:
        return 'Execution transfers returned; running MPISP not verified'
    if report.get('execution_attempted'):
        return 'Execution attempted; completion and device state uncertain'
    if returned('Transfer 120-sector MPISP payload'):
        return 'Payload transfer returned; execution not attempted'
    if report.get('loader_transfer_attempted'):
        return 'Transfer preparation attempted; payload completion not established'
    return 'Loader transfer not attempted'

def render_report(operation, value, ok=True, timestamp=None):
    timestamp=timestamp or datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    lines=[f'[{timestamp}] {operation}', '='*74]
    if not ok: return '\n'.join(lines+['[ERROR] '+str(value),'[FAILED] Operation failed.',''])+'\n'
    if isinstance(value,dict) and value.get('translator_reconstruction'):
        lines.append('OFFLINE TRANSLATOR — EXPLICIT DECODED LBA MAP')
        lines.extend(tree({k:v for k,v in value.items() if k not in ('translator_reconstruction','operation_ok','error')}))
    elif isinstance(value,dict) and value.get('external_session'):
        lines.append('EXTERNAL INITIALIZATION — OPERATOR REPORTED')
        lines.extend(tree({k:v for k,v in value.items() if k not in ('identity','nand_catalog','error','operation_ok','external_session')}))
        if value.get('identity'):
            lines.append('\nLIVE STANDARD ATA IDENTIFY')
            lines.extend(tree(value['identity']))
        if value.get('nand_catalog'):
            lines.append('\nNAND CATALOG CANDIDATES (NOT LOADER VALIDATION)')
            lines.extend(tree(value['nand_catalog']))
    elif isinstance(value,dict) and value.get('offline_loader_inspection'):
        lines.append('CONTROLLER-INDEPENDENT BIN INSPECTION — OFFLINE ONLY')
        for k in ('loader','loader_bytes','loader_sha256','observed_layout_hint','candidate_payload_bytes','live_compatibility','hardware_access_attempted','loader_transfer_attempted','execution_attempted','reset_issued'):
            lines.append(field(k,value[k]))
        lines.append('ASCII marker hints (first occurrence):')
        for marker in value['marker_hints']:
            lines.append(f"  {marker['marker']} @ {marker['first_offset']}")
        if not value['marker_hints']:lines.append('  None detected; file inspection still completed.')
        lines.append('[NOTE] '+value['warning'])
    elif isinstance(value,dict) and value.get('operation_ok') is False and 'rom_profile_checks' in value:
        lines.append('LIVE ATA IDENTIFY / ROM PROFILE VALIDATION')
        lines.extend(tree(value['live_identify']))
        hint=mode_hint(value['live_identify'].get('model'))
        if hint: lines.append(field('Mode hint',hint))
        lines.append('')
        for check in value['rom_profile_checks']:
            lines.append(('[OK] ' if check['passed'] else '[ERROR] ')+check['field']+f": actual={check['actual']} | expected={check['expected']}")
        lines.append(field('mailbox_attempted',value['mailbox_attempted']))
        lines.extend(tree({k:v for k,v in value.items() if k not in {'live_identify','identify_hex','rom_profile_checks','mailbox_attempted','operation_ok','error'}}))
        lines.append('[INFO] Full live IDENTIFY response is available in Raw HEX.')
    elif isinstance(value,dict) and 'identify_hex' in value:
        lines.append('ATA IDENTIFY DEVICE (0xEC)')
        for key in ('device','transport','model','serial','firmware','reported_capacity_bytes','sectors','logical_sector_bytes','lba48','scsi_status','ata_status','ata_error','cdb_hex'):
            if key in value: lines.append(field(key,value[key]))
        hint=mode_hint(value.get('model'))
        if hint: lines.append(field('Mode hint',hint))
        lines.append('[INFO] Raw IDENTIFY bytes are available in the Raw HEX tab.')
        if isinstance(value.get('windows_disk'),dict):
            lines.extend(['','WINDOWS ENUMERATION (may reflect an earlier identity)'])
            lines.extend(tree(value['windows_disk']))
        for k,v in value.items():
            if k not in {'identify_hex','device','transport','model','serial','firmware','reported_capacity_bytes','sectors','logical_sector_bytes','lba48','scsi_status','ata_status','ata_error','cdb_hex','windows_disk','warning'}: lines.extend(tree({k:v}))
        if value.get('warning'): lines.append('[NOTE] '+value['warning'])
    elif isinstance(value,dict) and value.get('two_stage'):
        lines.append('DIRECT TWO-STAGE SMI LOADER INITIALIZATION')
        for k in ('stage','loader','loader_sha256','parameter_sha256','parameter_upload_enabled','parameter_transfer_attempted','parameter_source','comparison_reference','original_model','original_serial','original_firmware','original_firmware_family','parameter_nand_id','reset_required','reset_issued','loader1_verified','debug_transfer_attempted','parameter_first_sector_verified','loader_first_sector_verified','execution_attempted','dbg_verified','device'):
            if k in value: lines.append(field(k,value[k]))
        if value.get('current_identify'):
            lines.extend(['','CURRENT IDENTIFY'])
            for k in ('model','firmware','reported_capacity_bytes'):
                if k in value['current_identify']:lines.append(field(k,value['current_identify'][k]))
        if value.get('staged_readback'):
            d=value['staged_readback'];lines.extend(['','STAGED SECTOR COMPARISON'])
            for k in ('response_type','handshake_index','actual_bytes','expected_bytes','controller_signature','difference_count','length_matches','masked_match','actual_sha256','expected_sha256'):
                if k in d:lines.append(field(k,d[k]))
            for x in d['first_differences']:lines.append(f"  {x['offset']}: expected {x['expected']} / actual {x['actual']}")
            lines.append('[INFO] Full actual and expected sectors in Raw HEX and JSON. Signature insertion bytes 0x2E–0x35 excluded from difference count.')
        if 'reset_identify' in value:
            lines.append(''); lines.append('POST-RESET ATA IDENTIFY')
            for k in ('model','firmware','reported_capacity_bytes','logical_sector_bytes','transport'):
                if k in value['reset_identify']:lines.append(field(k,value['reset_identify'][k]))
        if value.get('post_load_identify'):
            lines.append('');lines.append('POST-EXECUTION ATA IDENTIFY')
            for k in ('model','firmware','reported_capacity_bytes'):
                if k in value['post_load_identify']:lines.append(field(k,value['post_load_identify'][k]))
        if value.get('loader1_diagnostics') and not value['loader1_diagnostics'].get('operation_ok'):
            lines.append('[NOTE] '+value['loader1_diagnostics'].get('error','Loader 1 preflight did not complete'))
        if value.get('commands'):
            lines.append('');lines.append('LOADER 2 COMMAND TRACE')
            for i,e in enumerate(value['commands'],1):
                lines.append(f"  {i:02d}  {e.get('stage','?')} | {e.get('direction','?')} | ATA {e.get('ata_status')} | SCSI {e.get('scsi_status')}")
        lines.append('[INFO] Full preflight metadata and command details in JSON.')
        if value.get('reset_required'):lines.append('[NOTE] Loader 1 verified only; no debug transfer yet.')
        if value.get('warning'):lines.append('[NOTE] '+value['warning'])
    elif isinstance(value,dict) and value.get('romdebug_preflight'):
        lines.append('ROM DEBUG PREPARATION — NO DEBUG UPLOAD')
        for k in ('stage','package','original_firmware','original_firmware_family','parameter_nand_id','loader_tag','loader_bytes','payload_bytes','payload_sha256','parameter_bytes','parameter_sha256','captured_parameter_match','captured_payload_match','debug_upload_enabled'):
            if k in value:lines.append(field(k,value[k]))
        lines.append('');lines.append('OBSERVED PARAMETER LAYOUT')
        for row in value['layout']:lines.append(f"  {row['offset']} : {row['source']}")
        if 'parameter_comparison' in value:
            lines.extend(['','LIVE VS PACKAGE PARAMETER COMPARISON']);lines.extend(tree(value['parameter_comparison']))
        if 'trace_evidence' in value:
            lines.extend(['','RECORDED DEBUG EXECUTION AUDIT (OFFLINE)'])
            for i,a in enumerate(value['trace_evidence']['attempts'],1):
                lines.append(f"  Attempt {i}: loader data frame {a['loader_frame']}; trigger frame {a['trigger_frame']}")
                lines.append(f"    Parameter first sector match: {scalar('',a['parameter_first_sector_matches'])}; loader first sector match: {scalar('',a['loader_first_sector_matches'])}")
                lines.append(f"    Subsequent SCSI inquiry: {a['post_trigger_inquiry']}")
                lines.append('    Execution acknowledgment: not captured; DBG not verified')
            lines.append('[NOTE] '+value['trace_evidence']['conclusion'])
        if 'parameter_byte_differences' in value:
            lines.append('[INFO] Individual differing offsets and values are included in the JSON export.')
        lines.append('[NOTE] '+value['warning'])
        lines.append('[INFO] Resource fingerprints and full live trace in JSON.')
    elif isinstance(value,dict) and 'primary_records' in value:
        lines.append('MPISP CONTROLLER INFORMATION')
        for k in ('device','transport','mode','controller_signature','stage','primary_count','secondary_count','parameter_tag','parameter_nand_id','original_firmware'):
            if k in value:lines.append(field(k,value[k]))
        for key,names in value.get('catalog_matches',{}).items():
            lines.append('NAND ID: '+key)
            for name in names:lines.append('  Candidate: '+name)
        for group in ('primary_records','secondary_records'):
            lines.append('');lines.append(label(group).upper())
            for rec in value[group]:lines.append(f"  Slot {rec['slot']:02d} @ {rec['offset']}: "+' '.join(rec['full_id'][i:i+2] for i in range(0,16,2)))
        if value.get('geometry_candidates'):
            lines.append('');lines.append('GEOMETRY CANDIDATES (unverified field meanings)')
            for key,rec in value['geometry_candidates'].items():lines.append(field(key,f"{rec['value']:,} (0x{rec['value']:X}, response offset {rec['offset']})"))
            lines.append('[NOTE] '+value['geometry_note'])
        if 'original_model' in value:
            lines.extend(['','ORIGINAL MPINFO METADATA'])
            for k in ('original_model','original_serial','original_firmware','original_firmware_family','mpinfo_nand_description','mpinfo_sha256'):
                lines.append(field(k,value[k]))
            lines.append('[NOTE] '+value['mpinfo_note'])
        lines.append('[NOTE] Repeated NAND records do not prove physical die count.')
        lines.append('[INFO] Full command trace and available raw responses in JSON and Raw HEX.')
        lines.append('[NOTE] '+value['warning'])
    elif isinstance(value,dict) and value.get('manual_mpisp'):
        lines.append('MANUAL LOADER 1 — MPISP')
        lines.append(field('Upload outcome',manual_upload_status(value)))
        for k in ('device','transport','stage','controller_profile','controller_signature','loader_filename','loader_bytes','loader_sha256','payload_bytes','capture_match','firmware_revision_check','nand_id_allowlist','loader_transfer_attempted','staged_first_sector_verified','execution_attempted','mpisp_signature_verified'):
            if k in value:lines.append(field(k,value[k]))
        for key in value.get('nand_ids',[]):lines.append('NAND ID: '+key)
        if value.get('live_identify'):
            lines.append('');lines.append('PRE-LOAD IDENTIFY');lines.extend(tree(value['live_identify']))
        if value.get('post_load_identify'):
            lines.append('');lines.append('POST-LOAD IDENTIFY');lines.extend(tree(value['post_load_identify']))
        if value.get('commands'):
            lines.extend(['','COMMAND TRACE'])
            for i,e in enumerate(value['commands'],1):
                lines.append(f"  {i:02d}  {e.get('stage','?')} | {e.get('direction','?')} | {e.get('transfer_bytes',0)} bytes | ATA {e.get('ata_status')} | SCSI {e.get('scsi_status')}")
        lines.append('[INFO] Full response and command details in JSON.')
        if value.get('execution_attempted') and not value.get('operation_ok'):
            lines.append('[NOTE] A post-execution error is not proof that the loader failed. Do not repeat the upload based on this log alone.')
        lines.append('[NOTE] '+value['warning'])
    elif isinstance(value,dict) and 'bank_records' in value:
        lines.append('SMI NAND FLASH IDENTIFICATION')
        for k in ('device','device_model','transport','controller_signature','profile','populated_records','empty_records'):
            if k in value:lines.append(field(k,value[k]))
        for record in value['bank_records']:
            lines.append(f"Bank {record['bank_slot']:02d} @ {record['offset']} : "+' '.join(record['full_id'][i:i+2] for i in range(0,16,2)))
        for key in value['unique_ids']:
            records=[r for r in value['bank_records'] if r['id6']==key]
            lines.append('')
            lines.append(f'NAND ID {key} — {len(records)} populated records')
            for m in records[0]['catalog_matches']:lines.append('  Candidate: '+m['name'])
            if not records[0]['catalog_matches']:lines.append('  No matching indexed database entry')
        if value.get('commands'):
            lines.append('');lines.append('COMMAND TRACE')
            for i,e in enumerate(value['commands'],1):
                lines.append(f"  {i:02d}  {e.get('direction','?'):22s}  {(e.get('transfer_bytes') or 0):5d} bytes  ATA {e.get('ata_status')}  SCSI {e.get('scsi_status')}")
        lines.append('[INFO] Full response in Raw HEX; full command trace in JSON.')
        lines.append('[NOTE] '+value['warning'])
    elif isinstance(value,dict) and 'drives' in value:
        lines.append(f'Drives detected: {len(value["drives"])}')
        for d in value['drives']:
            lines.extend(['',f'PhysicalDrive{d["number"]}  |  {d.get("bus","Unknown")}  |  '+ ('Probe allowed' if d.get('probe_allowed') else 'Protected / unsupported')])
            lines.extend(tree({k:v for k,v in d.items() if k!='number'},2))
        if value.get('warning'): lines.append('[NOTE] '+value['warning'])
    else: lines.extend(tree(value))
    if isinstance(value,dict) and value.get('operation_ok') is False:
        if value.get('manual_mpisp') and value.get('execution_attempted'):
            lines.extend(['[ERROR] '+str(value.get('error','Unknown failure')), '[NOTE] '+manual_upload_status(value)+'. Workflow stopped; no success claim.', ''])
        else:
            lines.extend(['[ERROR] '+str(value.get('error','Unknown failure')),'[FAILED] Operation stopped.',''])
    else: lines.extend(['[OK] Operation completed.',''])
    return '\n'.join(lines)+'\n'

def render_hex(value):
    if not isinstance(value,dict): return 'No raw response for this operation.'
    if value.get('external_session') and 'identity' in value: return render_hex(value['identity'])
    if 'staged_readback' in value:
        d=value['staged_readback']
        return 'ACTUAL STAGED RESPONSE\n'+render_hex({'raw_flash_hex':d['actual_hex']}).replace('XT2 ROM Flash ID','Actual',1)+'\n\nEXPECTED STAGED SECTOR\n'+render_hex({'raw_flash_hex':d['expected_hex']}).replace('XT2 ROM Flash ID','Expected',1)
    if 'live_diagnostics' in value:return render_hex(value['live_diagnostics'])
    if 'raw_mpinfo_hex' in value:
        previous=render_hex({k:v for k,v in value.items() if k!='raw_mpinfo_hex'})
        return previous+'\n\nMPINFO METADATA\n'+render_hex({'raw_flash_hex':value['raw_mpinfo_hex']}).replace('XT2 ROM Flash ID','MPINFO',1)
    if 'raw_info_hex' in value and 'raw_flash_hex' in value:
        return 'MPISP F020 FLASH ID\n'+render_hex({'raw_flash_hex':value['raw_flash_hex']}).replace('XT2 ROM Flash ID','MPISP Flash ID',1)+'\n\nMPISP F004 DRIVE INFO\n'+render_hex({'raw_flash_hex':value['raw_info_hex']}).replace('XT2 ROM Flash ID','MPISP Drive Info',1)
    if value.get('last_handshake_hex'):
        sections=[]
        if value.get('raw_flash_hex'):sections.append(render_hex({'raw_flash_hex':value['raw_flash_hex']}))
        sections.append('LAST HANDSHAKE RESPONSE\n'+render_hex({'identify_hex':value['last_handshake_hex']}))
        return '\n\n'.join(sections)
    key='raw_flash_hex' if 'raw_flash_hex' in value else 'identify_hex'
    if not isinstance(value.get(key),str): return 'No raw IDENTIFY response for this operation.'
    try: raw=bytes.fromhex(value[key])
    except ValueError: return 'Invalid hexadecimal response.'
    lines=[f'{"XT2 ROM Flash ID" if key=="raw_flash_hex" else "ATA IDENTIFY"} raw response — {len(raw)} bytes','Offset    '+' '.join(f'{i:02X}' for i in range(16))+'  ASCII','-'*76]
    for i in range(0,len(raw),16):
        b=raw[i:i+16]; lines.append(f'{i:08X}  '+ ' '.join(f'{x:02X}' for x in b).ljust(47)+'  '+''.join(chr(x) if 32<=x<=126 else '.' for x in b))
    return '\n'.join(lines)
