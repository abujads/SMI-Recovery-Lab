"""Controller-independent local file inspection. No device access or execution."""
from pathlib import Path
import hashlib
import stat

MARKERS = (b'SM2258XT', b'SM2258AA', b'SM2258', b'SM2259XA', b'SM2259XT', b'SM2259', b'DigitalT', b'MPISP', b'ROMDEBUG')


def inspect_bin(path):
    p = Path(path)
    h = hashlib.sha256()
    first = b''
    tail = b''
    total = 0
    found = {}
    overlap = max(map(len, MARKERS)) - 1
    with p.open('rb') as f:
        import os
        before = os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError('Select a regular local BIN file')
        while True:
            block = f.read(1024 * 1024)
            if not block:
                break
            first = (first + block[:1024])[:1024]
            h.update(block)
            window = tail + block
            for marker in MARKERS:
                if marker not in found:
                    pos = window.find(marker)
                    if pos >= 0:
                        found[marker] = total - len(tail) + pos
            total += len(block)
            tail = window[-overlap:]
        after = os.fstat(f.fileno())
    if total != before.st_size or before.st_mtime_ns != after.st_mtime_ns or before.st_size != after.st_size:
        raise ValueError('File changed during inspection; select a stable copy')
    layout_hint = total in (62464, 66048) and (first[:2] == b'\xf1\x27' or first[16:18] == b'\xf1\x27')
    return dict(offline_loader_inspection=True, operation_ok=True, loader=p.name,
                loader_bytes=total, loader_sha256=h.hexdigest(),
                header_hex=first[:64].hex(),
                marker_hints=[{'marker':m.decode('ascii'), 'first_offset':f'0x{found[m]:X}'} for m in MARKERS if m in found],
                observed_layout_hint=layout_hint,
                candidate_payload_bytes=total-1024 if layout_hint else None,
                live_compatibility='Not established by offline inspection',
                hardware_access_attempted=False, loader_transfer_attempted=False,
                execution_attempted=False, reset_issued=False,
                warning='File inspection only. No filename, controller marker, NAND ID, revision or known loader hash is required. Layout and ASCII markers are informational, not compatibility proof. Live upload checks are unchanged.')
