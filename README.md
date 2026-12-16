# SMI Recovery Lab

An independent, research-oriented SSD firmware diagnostics and data recovery toolkit for Silicon Motion (SMI) controllers.

The primary objective is to develop an affordable SSD data recovery solution with firmware-level diagnostics, NAND access, Service Area analysis, virtual translator reconstruction and logical data extraction, similar in functionality to professional SSD recovery platforms.

**Current version:** v0.24 — Experimental Development

## Project Objectives

- SSD firmware-level data recovery.
- Controller and NAND identification.
- ROM, MPISP and ROM Debug mode diagnostics.
- Manual firmware loader management.
- Service Area (SA) analysis.
- CP module identification and decoding.
- Bad-block and reassigned-block table analysis.
- Flash Translation Layer (FTL) reconstruction.
- Virtual translator construction.
- Physical and logical sector access.
- Data imaging and file extraction.

## Target Controllers

| Controller | Development status |
|---|---|
| SM2258 | Research |
| SM2258XT | Experimental |
| SM2259XT | Experimental |
| SM2259XT2 | Partial diagnostic support |
| SM2259XT2G | Research |
| SM2259XT3 | Planned |
| SM2259XT3G | Planned |
| SM2263XT | Future development |
| SM2267XT | Future development |

Controller listing does not imply complete firmware recovery support.

## Current Features

- Windows physical-drive detection.
- ATA IDENTIFY diagnostics.
- USB-to-SATA communication.
- NAND identification database.
- Firmware BIN inspection.
- External MPISP and ROM Debug initialization handoff.
- Import and analysis of PC-3000 and MRT diagnostic logs.
- SA and CP resource inventory.
- Logical image acquisition.
- Unreadable sector handling.
- MBR and GPT partition detection.
- Mapping-based logical image reconstruction.
- FAT12, FAT16 and FAT32 file extraction.
- Optional NTFS extraction.
- JPEG, PNG and PDF signature carving.
- Diagnostic logging and JSON export.

## Primary Development Goal — Virtual Translator Reconstruction

The main purpose of this project is to recover data from SSDs that cannot initialize their original Flash Translation Layer due to firmware or metadata corruption.

The intended virtual translator workflow includes:

1. Identify the SSD controller.
2. Detect NAND IDs and physical geometry.
3. Establish ROM Debug access.
4. Read Service Area resources.
5. Identify and decode CP modules.
6. Analyze bad-block and reassigned-block tables.
7. Identify logical and physical page addresses.
8. Decode FTL mapping metadata.
9. Resolve obsolete, relocated and duplicate pages.
10. Construct a virtual translator.
11. Provide logical LBA access.
12. Recover and extract user data.

Native SMI metadata decoding and automatic virtual translator construction are currently under development.

## System Requirements

### Software

- Windows 10 or Windows 11.
- Python 3.
- Tkinter.
- Administrator privileges for physical-drive access.
- Git (optional).
- Wireshark and USBPcap for protocol research (optional).
- pytsk3 for additional filesystem extraction (optional).

### Hardware

- SATA SSD with a supported or research-target SMI controller.
- USB-to-SATA adapter supporting ATA pass-through.
- Direct SATA connection where supported.
- Separate storage device for recovered data and disk images.
- Experimental SSDs for firmware testing.

Specialized commercial data recovery hardware is not required for offline analysis or standard logical imaging.

## Installation

1. Clone or download the repository.
2. Install Python 3.
3. Extract the project files.
4. Run `START-WINDOWS.bat` as administrator.

For optional filesystem support:

```bash
python -m pip install pytsk3
```

## Development Roadmap

### Phase 1 — Device Communication

- [x] Physical-drive enumeration
- [x] ATA IDENTIFY
- [x] USB SATA communication
- [x] Diagnostic logging
- [ ] Expanded native SATA communication

### Phase 2 — Firmware Diagnostics

- [x] NAND ID database
- [x] Firmware BIN inspection
- [x] External ROM Debug handoff
- [ ] Universal SMI loader support
- [ ] Controller-specific service interface integration
- [ ] Automatic NAND geometry detection

### Phase 3 — Service Area and Firmware Resources

- [ ] Native Service Area reading
- [ ] CP module reading
- [ ] CP module structure decoding
- [ ] ISP resource analysis
- [ ] Bad-block table decoding
- [ ] Reassigned-block table decoding
- [ ] Firmware metadata redundancy handling

### Phase 4 — NAND Processing

- [ ] Physical NAND reading
- [ ] Channel, CE, LUN and plane management
- [ ] NAND page metadata analysis
- [ ] ECC processing
- [ ] XOR and scrambling analysis
- [ ] NAND interleaving reconstruction

### Phase 5 — Virtual Translator

- [x] Mapping-based logical reconstruction engine
- [x] Duplicate mapping detection
- [x] Mapping conflict detection
- [ ] Native SMI FTL metadata decoding
- [ ] Automatic logical-to-physical mapping discovery
- [ ] Sequence-number analysis
- [ ] Virtual translator reconstruction
- [ ] Virtual LBA access
- [ ] Translator reconstruction for corrupted SSD firmware

### Phase 6 — Data Extractor

- [x] Logical disk imaging
- [x] Read-error handling
- [x] MBR and GPT detection
- [x] FAT filesystem extraction
- [x] Basic RAW file carving
- [ ] Advanced NTFS recovery
- [ ] exFAT recovery
- [ ] Deleted-file recovery
- [ ] Multi-pass imaging
- [ ] Automatic bad-sector timeout management
- [ ] Recovery session resume
- [ ] Virtual translator integration

## Technical Research Areas

- ATA and SCSI pass-through.
- Silicon Motion controller architecture.
- NAND flash memory organization.
- Firmware metadata structures.
- Flash Translation Layer algorithms.
- NAND wear leveling.
- Garbage collection.
- Logical-to-physical address translation.
- Error correction and data integrity.
- Filesystem reconstruction.

## Contributions Welcome

Contributions are particularly welcome from:

- Embedded firmware engineers.
- SSD data recovery engineers.
- NAND flash specialists.
- Storage protocol developers.
- Python and C/C++ developers.
- Filesystem recovery developers.
- Firmware metadata researchers.

The highest-priority development requirement is native SMI Service Area and CP metadata decoding for virtual translator reconstruction.

Contributors can submit documented protocol information, authorized test resources, anonymized diagnostic logs, reproducible test cases, metadata format documentation and code improvements.

## Project Status

This software is experimental and under active development.

It is not currently a complete replacement for PC-3000 SSD, MRT SSD or other commercial data recovery platforms.

Native SMI translator rebuilding and physical NAND access remain primary development targets. Current logical recovery functionality requires an accessible logical address space or an already reconstructed disk image.

## Safety and Disclaimer

This project is intended for legitimate data recovery, storage research and educational purposes.

Firmware operations may cause permanent data loss or render storage devices inaccessible. Always use expendable test SSDs during development and maintain backups of important data.

The developers accept no responsibility for hardware damage, firmware corruption or data loss resulting from software use.

Third-party firmware, proprietary loaders and commercial software remain the intellectual property of their respective owners.

## License

Project licensing is to be established by the repository owner. Third-party components remain subject to their original licenses.

## Developer

**Abuhurairah**

SSD Data Recovery Engineer & Software Developer

**Intersoft Data Recovery Service & Training — India**
