# Sample Inputs for USB-Sentinel Guard

Drop this folder's contents (or point a scan at this whole folder) into the
Scanner tab of the dashboard, or run it from the CLI:

    python sentinel_cli.py scan --path sample_inputs

Every file's expected verdict, verified against the current scanner:

| File                      | Expected  | Risk  | Why |
|---------------------------|-----------|-------|-----|
| empty_placeholder.txt     | CLEAN     | 0     | 0-byte file (regression test for the empty-file false positive) |
| benign_readme.txt         | CLEAN     | 0     | Prose mentioning "cmd" (regression test for the LNK_SUSPICIOUS_TARGET false positive) |
| benign_config.ini         | CLEAN     | 0     | `open=default_handler.dll` (regression test for the AUTORUN_EXEC false positive) |
| vacation_notes.txt        | CLEAN     | 0     | Ordinary text, general sanity check |
| invoice.pdf.exe           | FLAGGED   | 100   | Double-extension disguise + hidden PowerShell content |
| eicar_test.txt            | FLAGGED   | 100   | Industry-standard EICAR antivirus test string (harmless, universally detected) |
| autorun.inf               | FLAGGED   | 100   | Classic USB worm auto-execution payload |
| install_helper.vbs        | FLAGGED   | 100   | WScript.Shell dropper running a hidden PowerShell command |
| svchost.exe                | FLAGGED   | 55    | Suspicious USB-worm filename + high-risk extension |
| encrypted_payload.bin     | FLAGGED   | 45    | High-Shannon-entropy blob (packed/encrypted payload heuristic) |

None of these files do anything if double-clicked or opened — they're plain
text (or random bytes) named/shaped to trip specific heuristics, the same
approach already used in `test_usb_drive/` and `tests/test_sentinel.py`.
