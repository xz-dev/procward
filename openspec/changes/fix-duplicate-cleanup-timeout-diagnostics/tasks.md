## 1. Establish the failing end-to-end case

- [x] 1.1 Recheck the call sites in the design's audit table against the implementation checkout. Trace uses of diagnostic results, discarded notice writes, task flushing and terminal/lifecycle acknowledgements. Record each potential replay decision and its evidence; keep unrelated issues separate.
- [x] 1.2 Add an isolated test-only build of the real Unix CLI and wire it into the relevant test build steps. Verify that the anchor re-execs that binary, that both reporting roles can reach the probe, and that normal and packaged binaries have no runtime fault switch.
- [x] 1.3 Extend `tests/boundary.rs` with a denied-survivor case using a regular file. Record successful write and wait expiration outside stderr. Before the fix, demonstrate two complete timeout lines with late confirmation, one with prompt confirmation and one with the same delay after confirmation. Check exit 125 and survivor identities independently of the line count.
- [x] 1.4 Add Linux pipe controls. Prove a failed reopen takes the worker path and reproduces the duplicate before the fix, while a successful nonblocking reopen produces one line without mutating inherited flags. Require the expected path evidence and bounded completion.

## 2. Assign a single reporter for the shared expiry

- [x] 2.1 Make the owner responsible for reporting an expiry under a shared policy while it is alive. Preserve the anchor's bounded attempt after owner loss, including loss during grace. Exercise lease closure, queued resume data, interrupted reads and failed policy publication; verify no false confirmation or new cleanup interval.
- [x] 2.2 Retire the post-write `T` record, its reader state and the cross-process reported flag together. Replace the obsolete marker test with reporting-role cases. Verify final policy draining, progress inheritance, fallback cleanup and the separate signal-death diagnostic still work.
- [x] 2.3 Preserve the typed timeout through task completion and render it only once, including when control draining fails. Verify the writer still has its original bounded wait and no caller retries because confirmation is unknown. Rerun the same E2E probe and require one line, exit 125 and positive fault evidence on every injected case.

## 3. Protect related behaviour

- [x] 3.1 Exercise owner loss and anchor loss before and during cleanup. Verify one timeout report from the surviving role on writable stderr, original deadline accounting, terminal restoration where applicable and no invented timeout when takeover succeeds.
- [x] 3.2 Cover the task endpoint with a draining controller: check one `X 23`, then `E 125` and EOF without `C` on expiry. Contrast a genuine primary exit 125 with successful cleanup and ensure identical payload text is not suppressed. Preserve unrelated control errors.
- [x] 3.3 Check quiet/debug combinations, a blocked or closed stderr, `TOSTOP`, and nested ownership. Verify fatal eligibility, distinct warning visibility, no repeated write attempts or indefinite waits, and unchanged command bytes and statuses.

## 4. Validate and document

- [x] 4.1 Run `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings` and compile binaries, examples and tests with `--no-run` for tests. Verify normal build outputs remain separate from the instrumented CLI.
- [x] 4.2 Run the focused Linux boundary, task and terminal cases through `python3 ci/vm-test.py --kernel "$kernel"` in forced-fallback and cgroup modes. Require distinct guest boot and complete results without rescue, OOM or unexpected survivors. Count real cgroup success separately from timeout coverage.
- [ ] 4.3 Verify the native Unix cases on FreeBSD (including ARM64) and macOS through the existing test entry points. Record target, actual path, line count, exit and any missing coverage. Check the Windows build and existing Job tests if shared diagnostic code changes; do not infer runtime results from cross-compilation.
- [x] 4.4 Update `docs/contract.md` and `docs/development.md` with the reporting rule, best-effort boundary and reproducible E2E procedure. Review `skills/procward/SKILL.md` and `skills/procward-dev/SKILL.md` against the diff, update affected guidance or record why it stays unchanged, and run `openspec validate fix-duplicate-cleanup-timeout-diagnostics --strict`.
