# Recovery initialization after ROM Debug

User-specified workflow, corroborated in supplied logs: after initial loader and debug initialization, read microchip information and SSD parameters, then load the reassigned/relocation block table and CP list. PC-3000 XT2G log lines 47–74 and 195–231 report successful reassigned block table loading but reset failures around CP loading/translator creation. MRT XT2 log lines 47–61 reports relocation table failure and explicit default CP-list fallback, followed by translator failure. Default CP list success therefore does not establish translator readiness.

Planned state transitions (not implemented as hardware operations):
1. ROM identification, Flash ID, manually selected MPISP and original ISP metadata.
2. Reset to ROM, supply debug BIN and NAND-matched parameter resources. Establish actual DBG state before proceeding.
3. Read microchip information and parameters, preserve raw responses and actual NAND geometry.
4. Load reassigned block table (preserve originals, no persistent updates). Record read status and validity independently.
5. Read CP list from device. If demonstrably absent, allow a compatible default CP list supplied by operator, with provenance. Transport failure, corruption, or an unknown response must not silently be treated as absence. Distinguish device CP from default CP; verify compatibility, do not write default into patient NAND.
6. Read SA / metadata and validate page addressing and ECC.
7. Only attempt virtual translator if required dependencies are available and validated; never mark success solely because default CP loaded.

No validated command sequence or default CP file format has yet been established. No CP or relocation-table device operations or translator reconstruction are implemented in v0.13.

# Manual debug experiment v0.13

The Upload ROM Debug (Lab) action accepts user-selected 66,048-byte XT2 debug containers with the observed header layouts and SM2259XA signature. The SHA-256 is logged for provenance, not used as a revision allowlist. Select a ZIP containing the observed parameter/CID/seed resources, with the same FYMTC2 NAND ID. Existing XT2 ROM and four-bank checks remain. No typed confirmation; warning dialog only. This is a limited experiment on expendable media, not support for all NAND families or loader formats. The recorded debug transfer returned to ROM; this release does not establish a successful DBG signature, nor automatically issue further commands after an unexpected disconnect. Use fresh ROM mode after obtaining MPINFO; direct MPISP-to-DBG transfer was not established. The existing MPISP uploader is unchanged. A failed result after execution is intentionally reported even if IDENTIFY responds in an unknown state. Never retry automatically.

## v0.14 operator sequence
Loader 1 MPISP -> verify signature and original MPINFO/parameters -> guided controller reset to ROM -> same USB bridge re-identification -> existing experimental Loader 2 upload -> DBG verification required. PC-3000 log lines 19–39 reports a reset between the loaders. The current USB reset is manual, not a guessed vendor opcode. Direct in-place MPISP-to-DBG upload is not established. No automatic follow-on CP/relocation operations.

## v0.15 correction (supersedes reset steps above)

User requires Loader 1 -> active MPISP -> Loader 2 in place, with no software or physical reset between stages. The new GUI action uses `two_stage.live_stage2` on the same open USB handle for preflight and the experimental transfer. ROM staging commands are a hypothesis for MPISP, not a confirmed successful protocol. No reset, reconnection, retry, or fallback is performed. Loader execution could itself change state or disconnect the device. CP and reassigned block table operations remain pending a verified DBG session and validated commands.

### v0.17 workflow override
Loader 2 now accepts only the selected debug BIN in the main GUI. Separate parameter staging is skipped, not silently replaced with guessed bytes. Existing MPISP metadata is read and the same-session loader readback is required. No reset or retry. This is a controlled experiment, not evidence that configuration parameters are unnecessary or that the ROM-mode transfer format works in MPISP mode. CP and reassigned block table operations remain pending.
