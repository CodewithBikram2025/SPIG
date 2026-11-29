# SPIG Final_3: what changed

Built from your `SPIG_Final_2.zip`. Your C files were only re-formatted (2-space style), so the fixes were carried over and the C files are formatted the same way. `.clang-format` now has `SortIncludes: Never` so the formatter cannot move `<windows.h>` below other Windows headers again.

Rebuild all three parts together (watcher, `quarantine.exe`, scanner): the messages between them changed.

## Earlier fixes, re-applied
Hash chain (watcher hash, scanner hash, orchestrator gate, `quarantine.exe` re-hash), `quarantine.exe` limited to real quarantine entries, rename through the open handle, symlink/junction rejection, more image types, skipped layer is never SAFE, fail closed = hold (only a real MALICIOUS detection destroys), size caps, decoder job limits, `assert` removed, tests.

## New in this version
| # | Bug | Fix | Files |
|---|---|---|---|
| 1 | **Release loop.** A clean file was moved back into the watched folder, so the watcher quarantined it again, forever. | Clean files go to `C:\ProgramData\SPIG\release`. `quarantine.exe --release` rejects any other destination. | policy.py, orchestrator.py, main.py, quarantine.c |
| 2 | **Unscanned files.** Files already in the watched folder at startup, or dropped while the event buffer overflowed, were never scanned. | `sweep_existing_files()` at startup and after an overflow. | watcher.c |
| 3 | **Real photos were flagged MALICIOUS.** A bare `MZ` or `#!` appears by chance in almost every JPEG over about 100 KB (all four synthetic photos I generated contained both). | Only a real PE header (`MZ` + `e_lfanew` + `PE\0\0`) or a real shebang line counts. | structural.rs, polyglot.rs, metadata.rs |
| 4 | JPEG/WebP entropy limits (7.85 / 7.95) sat inside the normal range for photos (measured 7.87 to 7.95), and entropy alone could mark a file MALICIOUS. | Limits 7.98 / 7.995, and entropy alone is at most SUSPICIOUS. Default PNG threshold 7.5 to 7.98. | entropy.rs, main.py, orchestrator.py |
| 5 | Any PNG over 1000:1 was MALICIOUS, so a blank or flat image was destroyed. | Over 1000:1 is MALICIOUS only if the declared size is also over 256 MiB; otherwise SUSPICIOUS. Default ratio threshold 100 to 1000. | entropy.rs, main.py, orchestrator.py |
| 6 | A second JPEG after the main image (phone multi-picture files) was MALICIOUS. | SUSPICIOUS (held for review). | polyglot.rs |
| 7 | A malformed JPEG made the polyglot layer return ERROR instead of still looking for a hidden ZIP. | It keeps its partial results and still scans for signatures. | polyglot.rs |
| 8 | Registry lockdown ran on every start, ignoring the "opt-in" in `run_spig.bat`. | Only with `SPIG_LOCKDOWN=1`. Rollback values are saved before changing a value; settings that were never applied no longer make restore fail. A setting that did not do what its name said (`PreventIndexingImages_Policy`) was removed. | orchestrator.py, registry_lockdown.py |
| 9 | `run_spig.bat` passed `D:\SPIG\config.json`, a file that does not exist, with key names the code does not read. | Removed; drive-C check added. | run_spig.bat |
| 10 | `build_all.bat`: if VS 2022 was missing, the fallback generators failed ("generator does not match"). | The CMake `build` folder is deleted before each attempt. | build_all.bat |
| 11 | MSVC `/WX` would turn any stray warning into a build failure; this code was only verified with MinGW. | `/WX` removed for MSVC. | CMakeLists.txt |
| 12 | The `executable_in_metadata.jpg` sample carried a bare `MZ`. | It now carries a real PE header, so the demo still shows what it claims. | simulator.py |

## Verified here (Linux, not Windows)
- Rust: 16 unit tests pass (`cargo test`). The five simulator samples through the real scanner binary: `valid_safe.jpg` is SAFE; the other four are MALICIOUS.
- Python: 10 tests pass (`pytest`).
- C: `watcher.c` and `quarantine.c` compile and link with MinGW (`-Wall -Werror`, the project's own flags).
- Not re-checked this time: `cargo check --target x86_64-pc-windows-gnu`. This session could not download that Rust target. `decoder.rs` and the other Windows-only Rust code are unchanged from the version that passed that check.

## Not verified: test on Windows first
1. `.\build_all.bat` prints "SPIG build complete" (if not, send the first error line; MSVC itself has not seen this code).
2. `valid_safe.jpg` dropped in `watch\` ends up in `C:\ProgramData\SPIG\release\`, and does NOT come back into `watch\`.
3. The other four samples are held or destroyed, never released.
4. Start SPIG with a file already in `watch\`: it is quarantined.
5. `quarantine.exe --release <uuid-path> C:\temp\x.jpg <uuid>` is rejected.

## Still open
- The sandboxed decoder is not started suspended and has no restricted token or Low integrity level (a short unconfined window before it joins the Job Object). I did not change this without a Windows machine to test it on.
- JPEGs with data after the final end marker are rejected as MALICIOUS by the structural layer, which can delete a legitimate phone photo.
- Symlinks are reported but left in place.
- `ReadDirectoryChangesW` is handled in one thread; a very large burst is covered by the overflow rescan, not by parallel processing.
