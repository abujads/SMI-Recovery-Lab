# SMI Recovery Lab v0.27 — integrated experimental recovery edition

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0.html)

Windows desktop research utility. Python 3.10+ with Tkinter. No bundled firmware executables or loader binaries. Experimental loader operations may alter firmware or destroy data. Use expendable test SSDs only. Extract the ZIP and run START-WINDOWS.bat (administrator for physical disks only). For offline jobs run `py -3 gui.py` without elevation. This is not a hardware write blocker.


> **Latest release: v0.27 — Integrated Recovery** · [Download the GPL-licensed ZIP](https://github.com/abujads/SMI-Recovery-Lab/releases/download/Data_recovery_smi_v0.27/SMI-Recovery-Lab-v0.27-GPL.zip) · [Release notes](https://github.com/abujads/SMI-Recovery-Lab/releases/tag/Data_recovery_smi_v0.27) · [Report an issue](https://github.com/abujads/SMI-Recovery-Lab/issues)
>
> The `main` branch contains the v0.27 implementation. Use the attached release ZIP or `main` for v0.27; GitHub's automatically generated source archives for the existing release tag point to an earlier commit.

## v0.27 changes and scope

The v0.21 experimental loader modules and their original live checks have been restored unchanged. The main GUI now groups device initialization, exported CP/remap/translator research, and logical extraction. The Attach Initialized SSD dialog is removed. Loader 1 and Loader 2 are separate manual file-selection operations. No automatic power reset is added. The experimental Loader 2 backend still requires its XT2 profile; no SM2258/SM2258XT Loader 2 protocol is newly implemented. ROM Debug execution has not been independently confirmed. MPISP transfer and post-upload verification remain separate statuses. Existing system-disk, NAND and live-protocol checks are preserved. No new vendor commands were derived from the PC-3000 installation.

Live CP List, Reassigned Block Table reading and native translator construction remain unavailable. The export-analysis actions are labeled accordingly. The existing offline reconstruction and logical data extraction tools remain available. Do not interpret export inventory or log evidence as live metadata reading. No protected commercial resources or executable loader binaries are bundled.

The remaining sections describe the logical recovery route, which can still be used with externally obtained images or readable user LBAs. Prior-release notes describe those releases, not new capabilities.

## Actual recovery workflow

1. Initialize the SSD externally in Easy Tools, MRT or PC-3000. Verify logical user-area access, not just ROM Debug status. If needed, use the external tool to build its virtual translator and export its logical image. Closing the external tool may lose a virtual translator implemented inside that tool.
2. If Windows can independently read the original user LBAs, release the external tool without power cycling if supported. In this application Scan Drives, select the patient and use Identify Selected Drive. Standard IDENTIFY does not verify ROM Debug. The separate Attach Initialized SSD dialog has been removed. Never interpret the ROM placeholder as original capacity.
3. Acquire Logical SSD Image. Confirm the acquisition length against the original capacity. Live acquisition uses a read-only OS disk handle, normal OS reads and 1 MiB chunks, not vendor commands. Source is checked against current Windows enumeration and boot/system disks are blocked. Select a new output on a different local physical disk. The destination check rejects reparse-point directories and ambiguous volume mappings. Length must be 4096-byte aligned; a nonaligned tail is not acquired by this release. The user can select a smaller aligned length for a test. Do not disconnect any disks during acquisition.
4. The default read-error policy stops on the first failure. Optional skip mode records an entire unreadable chunk as zero placeholders and stops after eight consecutive failures. No automatic retries or resets. The image and adjacent coverage CSV report all acquired, missing and unacquired ranges. A failed/partial job is not complete recovery. The SHA-256 describes the output bytes including any placeholders, not unread original bytes. An I/O exception or power loss may leave partial files; do not treat them as complete. No resume or user cancel is implemented; Windows driver timeouts are outside application control. Use specialist hardware imaging for unstable media.
5. If an external tool already produced a raw logical image, skip live acquisition. Copy and Hash Image is optional. Use Inspect Logical Partitions, choose the correct logical sector size (512 or 4096), and note the partition byte offset. Primary MBR and GPT are supported; GPT header and table CRCs are checked. EBR chains, backup GPT recovery and damaged partition reconstruction are not implemented.
6. Extract FAT Files: enter the byte offset (0 for a standalone volume image), and select a healthy destination directory. Creates a new Recovered_... folder with a CSV manifest and SHA-256 hashes. Built-in FAT12/16/32 allocated-file extraction uses short names; directory structure is retained with numbered, sanitized names. Long names, deleted files and filesystem repair are not supported.
7. Extract NTFS / TSK Files: optional pytsk3 dependency. Install with `py -3 -m pip install pytsk3` if a compatible build is available. Some Windows versions require a compiler or a compatible prebuilt wheel; installation is not guaranteed. Supports allocated regular files and default data streams in filesystems supported by that pytsk3 build. The dependency is not bundled, and this path was not executed in the development environment. No deleted files, ADS, ACLs or encryption bypass.
8. Carve JPEG / PNG / PDF: scans a logical image for contiguous file candidates up to 32 MiB. PNG chunks are CRC-validated; JPEG/PDF candidates use signatures/end markers and can be incomplete or false positives. No fragmented-file reconstruction, original filenames, or general deleted-file recovery. Do not open recovered executables or documents from untrusted media without appropriate isolation.

Use separate healthy destination storage for every output. Never write to the patient or mount the patient read-write. Windows may independently issue commands or mount volumes; use a suitable hardware write blocker when compatible with the recovery workflow. Stable copies of inputs are recommended. Review coverage CSVs before trusting reconstructed files; zero placeholders may otherwise look like ordinary file data. Extraction does not automatically propagate acquisition coverage into individual file quality assessments.

## SMI research tools retained

- Standard IDENTIFY, NAND ID catalog lookup, import of PC-3000/MRT/Easy Tools text logs, SHA-256 inventory of exported SA/CP/ISP resources, sampled NAND dump analysis.
- Optional decoded-map validation and reconstruction: existing `translator.py` accepts a CSV with `lba,sector_count,source,offset` (offset in bytes). This is only for already decoded mappings and data. Not required for logical acquisition or extraction.
- Native SMI CP/SA reading, raw NAND acquisition, ECC/descrambling, NAND page mapping discovery, native translator rebuilding and independently verified ROM Debug execution are NOT implemented. SM2258/XT/XT2/XT3 labels are operator session labels, not independently implemented firmware protocols. Diagnostic logs do not include the binary native mappings needed to establish a decoder. A ROM Debug state alone is insufficient for logical acquisition.

## No-SSD smoke test

Open `sample_recovery/demo_disk.img` using Inspect Logical Partitions (512-byte sectors). Expected partition: LBA 1, byte offset 512, 100 sectors, FAT signature. Use Extract FAT Files at byte offset 512. Expected file `00000001_HELLO.TXT` contains exactly `hello`. Use carving on the same image: one CRC-valid PNG candidate. These are generated test data, not a customer's recovery. The older optional translator example is in `sample_translator/`.

## Test status

Run `py -3 -m unittest discover -v`. Linux development tests exercise the software algorithms with generated images; Windows physical-drive access, GUI interaction, real SSD exports and optional pytsk3 execution are unverified. This edition does not replace a hardware SSD recovery platform. Experimental upload operations are separate from standard logical imaging and can alter firmware or destroy data.

## v0.25 metadata research

- **Inspect SA / CP Binary**: choose a regular exported binary, record size and start offset. Reports a bounded, evenly spaced sample, exact file SHA-256, blank records, repeated records and constant prefix bytes. Geometry is supplied by the operator; no inferred native CP format.
- **Compare Metadata Copies**: reports differences at equal offsets, differing byte count, trailing unpaired bytes and hashes. Does not select a winning copy.
- **Translator Stage Evidence**: select external logs; displays separate matching evidence for DBG state, logical access, SA, CP, remapping, translator and error lines. Counts do not establish success. No patient logs are bundled.

These offline tools do not acquire SA/CP resources from a device or automatically decode FTL mappings. Existing v0.24 logical extraction and optional decoded-map reconstruction remain available. No additional vendor-specific live commands are included. Use actual authorized metadata exports to establish a future decoder; no synthetic format is represented as native SMI.

## v0.26 consolidated research edition

**Import Documented Binary Map / Build From Documented Binary Map**: import a regular binary metadata export using a separately documented fixed-record JSON layout and already decoded data file. The importer generates its own temporary map; no hand-written CSV needed. It resolves stale entries only when the documented sequence field is explicitly unsigned and non-wrapping; equal-sequence different addresses and overlapping logical extents are rejected. It does not infer native SMI fields or support sequence rollover, raw NAND ECC, scrambling, channel interleaving or encryption. `sample_mapping_export/` is a synthetic demonstration, not a usable SMI layout. Select its layout.json, mapping.bin and decoded_data.bin. Expected image: 4 sectors, 2 mapped, one stale record. For a real export a documented layout and decoded data are required.

**Recover Logical Image Case**: choose an existing logical image and correct sector size. Creates a new case directory with input SHA-256, partition inspection, automated allocated FAT extraction, optional carving and case_report.json. If an adjacent .coverage.csv exists, validates its ordered contiguous ranges and reports missing and unacquired bytes; otherwise coverage is unknown. It does not validate the provenance of the coverage report or propagate missing sectors into individual file confidence. Non-FAT volumes are explicitly skipped; use the existing optional TSK operation separately. A completed extraction is not evidence that all original data was recovered. Source images must be stable, regular files. Use a separate healthy destination.

**v0.26 release boundary (historical):** native SMI Service Area acquisition, CP format decoding, physical NAND acquisition and native controller virtual translator construction remain unavailable. No independent ROM Debug loader or live vendor command replay is added. The full PC-3000/MRT equivalent has not been implemented. This is the consolidated research release, not a production-ready recovery system. No proprietary loader files or customer dumps are intentionally included. Windows hardware, GUI interaction and pytsk3 runtime remain untested.

## Contributing

Contributions, reproducible bug reports, and documented research are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for testing and data-handling guidelines.

## License

Copyright (C) 2026 Abuhurairah.

The original SMI Recovery Lab source code is licensed under the GNU General Public License, version 3 (GPL-3.0-only). See [LICENSE](LICENSE). Third-party firmware, loaders, tools and other materials remain subject to their respective rights and licenses.
