# SMI Recovery Lab v0.24 — Recovery and extraction edition

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0.html)

> **Latest release: [SMI Recovery Lab v0.27 — Integrated Recovery](https://github.com/abujads/SMI-Recovery-Lab/releases/tag/Data_recovery_smi_v0.27).** Download the licensed v0.27 source ZIP from the release page. The source files on `main` currently reflect v0.24; the release package contains the newer implementation. Native CP/RBT reading and native translator rebuilding remain experimental research goals, not verified live features.

Windows desktop research utility. Python 3.10+ with Tkinter. No bundled firmware executables or loader binaries. Extract the ZIP and run START-WINDOWS.bat (administrator for physical disks only). For offline jobs run `py -3 gui.py` without elevation. This is not a hardware write blocker.

## Actual recovery workflow

1. Initialize the SSD externally in Easy Tools, MRT or PC-3000. Verify logical user-area access, not just ROM Debug status. If needed, use the external tool to build its virtual translator and export its logical image. Closing the external tool may lose a virtual translator implemented inside that tool.
2. If Windows can independently read the original user LBAs, release the external tool without power cycling if supported. In this application Scan Drives, select the patient and optionally Attach Initialized SSD. The mode and NAND ID are operator-reported; standard IDENTIFY does not verify ROM Debug. Never interpret the ROM placeholder as original capacity.
3. Acquire Logical SSD Image. Confirm the acquisition length against the original capacity. Live acquisition uses a read-only OS disk handle, normal OS reads and 1 MiB chunks, not vendor commands. Source is checked against current Windows enumeration and boot/system disks are blocked. Select a new output on a different local physical disk. The destination check rejects reparse-point directories and ambiguous volume mappings. Length must be 4096-byte aligned; a nonaligned tail is not acquired by this release. The user can select a smaller aligned length for a test. Do not disconnect any disks during acquisition.
4. The default read-error policy stops on the first failure. Optional skip mode records an entire unreadable chunk as zero placeholders and stops after eight consecutive failures. No automatic retries or resets. The image and adjacent coverage CSV report all acquired, missing and unacquired ranges. A failed/partial job is not complete recovery. The SHA-256 describes the output bytes including any placeholders, not unread original bytes. An I/O exception or power loss may leave partial files; do not treat them as complete. No resume or user cancel is implemented; Windows driver timeouts are outside application control. Use specialist hardware imaging for unstable media.
5. If an external tool already produced a raw logical image, skip live acquisition. Copy and Hash Image is optional. Use Inspect Logical Partitions, choose the correct logical sector size (512 or 4096), and note the partition byte offset. Primary MBR and GPT are supported; GPT header and table CRCs are checked. EBR chains, backup GPT recovery and damaged partition reconstruction are not implemented.
6. Extract FAT Files: enter the byte offset (0 for a standalone volume image), and select a healthy destination directory. Creates a new Recovered_... folder with a CSV manifest and SHA-256 hashes. Built-in FAT12/16/32 allocated-file extraction uses short names; directory structure is retained with numbered, sanitized names. Long names, deleted files and filesystem repair are not supported.
7. Extract NTFS / TSK Files: optional pytsk3 dependency. Install with `py -3 -m pip install pytsk3` if a compatible build is available. Some Windows versions require a compiler or a compatible prebuilt wheel; installation is not guaranteed. Supports allocated regular files and default data streams in filesystems supported by that pytsk3 build. The dependency is not bundled, and this path was not executed in the development environment. No deleted files, ADS, ACLs or encryption bypass.
8. Carve JPEG / PNG / PDF: scans a logical image for contiguous file candidates up to 32 MiB. PNG chunks are CRC-validated; JPEG/PDF candidates use signatures/end markers and can be incomplete or false positives. No fragmented-file reconstruction, original filenames, or general deleted-file recovery. Do not open recovered executables or documents from untrusted media without appropriate isolation.

Use separate healthy destination storage for every output. Never write to the patient or mount the patient read-write. Windows may independently issue commands or mount volumes; use a suitable hardware write blocker when compatible with the recovery workflow. Stable copies of inputs are recommended. Review coverage CSVs before trusting reconstructed files; zero placeholders may otherwise look like ordinary file data. Extraction does not automatically propagate acquisition coverage into individual file quality assessments.

## SMI research tools retained

- Standard IDENTIFY, external initialization handoff, NAND ID catalog lookup, import of PC-3000/MRT/Easy Tools text logs, SHA-256 inventory of exported SA/CP/ISP resources, sampled NAND dump analysis.
- Optional decoded-map validation and reconstruction: existing `translator.py` accepts a CSV with `lba,sector_count,source,offset` (offset in bytes). This is only for already decoded mappings and data. Not required for logical acquisition or extraction.
- Native SMI CP/SA reading, raw NAND acquisition, ECC/descrambling, NAND page mapping discovery, native translator rebuilding and independent loader execution are NOT implemented. SM2258/XT/XT2/XT3 labels are operator session labels, not independently implemented firmware protocols. Diagnostic logs do not include the binary native mappings needed to establish a decoder. A ROM Debug state alone is insufficient for logical acquisition.

## No-SSD smoke test

Open `sample_recovery/demo_disk.img` using Inspect Logical Partitions (512-byte sectors). Expected partition: LBA 1, byte offset 512, 100 sectors, FAT signature. Use Extract FAT Files at byte offset 512. Expected file `00000001_HELLO.TXT` contains exactly `hello`. Use carving on the same image: one CRC-valid PNG candidate. These are generated test data, not a customer's recovery. The older optional translator example is in `sample_translator/`.

## Test status

Run `py -3 -m unittest discover -v`. Linux development tests exercise the software algorithms with generated images; Windows physical-drive access, GUI interaction, real SSD exports and optional pytsk3 execution are unverified. This edition does not replace a hardware SSD recovery platform. No firmware injection or destructive operations are provided.

## License

Copyright (C) 2026 Abuhurairah.

The original SMI Recovery Lab source code is licensed under the GNU General Public License, version 3 (GPL-3.0-only). See [LICENSE](LICENSE) for the full terms.

Third-party firmware, loaders, tools and other materials are not relicensed by this notice and remain subject to their respective rights and licenses. Users must obtain any required external tools and firmware lawfully.
