# Flash ID static analysis — v0.569a
Source: user supplied smi_flash_id-v0.569a.zip, smi_flash_id_ata.exe, SHA-256 66be6aa62d5a8539a7f8e7e4bbf36ce8be89a9a4e8a99ee37647a8a9a3a4af50. PE32 x86, image base 0x400000, stripped. Static disassembly using GNU objdump; no execution.

## Observations (virtual addresses)
- IAT 0x40e024 = DeviceIoControl. 0x405673/0x405679 use 0x4D02C; 0x4058c3/0x4058c9 use 0x4D030. Alternate SCSI route at 0x405e9b–0x405ed9 uses 0x4D004. ATA direct/buffered and SCSI pass-through paths are present.
- 0x4025c0 uses ATA opcode 0x20 (READ SECTORS); 0x402650 uses opcode 0x30 (WRITE SECTORS). 0x405aa4 sets data-out flag 4. The presence of a write path is proven; its exact activation conditions are not established. Do not assume the ATA utility is read-only.
- 0x402740–0x40291b performs a sequence of five 512-byte reads (calls 0x402773, 0x4027cd, 0x402824, 0x40287b, 0x4028d5), checks ATA error bit, and returns early on failures. Inferred taskfile fields from stack argument order and transport routine: opcode 20, device E0, features 00, count 01, high/mid/low respectively 00/00/AA, 00/AA/00, 00/00/55, 00/55/00, 00/55/AA. These are observations, not an approved hardware recipe. The sequence appears stateful; on a normal drive these are ordinary reads, and their meaning on an SMI drive must be tested.
- 0x403858–0x40386f copies 8 bytes at response offset 0x2e. At 0x4038b5–0x4038ce it checks SM or Di prefixes. Exact signatures compared at 0x403907, 0x40393f, 0x403979: DigitalT (SM2258), SM2259XA (SM2259XT2), SM2259X3 (SM2259XT3). These aliases do not establish XT2G/XT3G identity. ROM mode text appended separately at 0x4039a3–0x4039d5. The response buffer and branch must be verified against a real trace; no assumption that this is an IDENTIFY response.
- Strings at 0x410b1c and 0x410bfc show BankNN and FlashID print formats with 8 bytes. Preserve all eight, search first six only as a catalog hint.
- 0x40336b appears to issue SMART ENABLE (B0/D8); 0x403399 SMART READ DATA (B0/D0). Not a purely passive tool.

## Next experiment
Use a sacrificial drive on native SATA. Record full report and, if available, ATA taskfiles plus payloads for normal and ROM mode separately. Record controller marking, NAND marking and physical drive number; save raw responses and timings. Do not run third-party utility against a customer drive merely to collect logs. No command replay is enabled in this release. Need hardware confirmation, correct mode gates, full response parsing and no-write audit before enabling a native Flash ID probe.
