# Fuzzing (plan)

Status: **planned, not implemented.** To be added when the parsers change
(e.g. match-on-chip or HSREQ/HCREQ handling), or before a wider release.

## Why

`driver/cvproto.c` parses frames from USB inside `fprintd`, which runs as root.
The chip is not authenticated, so a malicious USB device posing as `0a5c:5801`
can run the handshake itself and send any frame, including encrypted ones
([security.md](security.md#malicious-usb-device)). The unit tests in
`driver/tests/test-cvproto.c` cover known cases (including the two integer
overflows fixed on 2026-12-06); a fuzzer looks for the cases nobody thought of.

The parsing code is small, so a fuzzer covers it quickly. A few minutes after
each parser change are enough; it does not need to run continuously.

## Stage 1: parsers (small, no changes to production code)

- `driver/tests/fuzz-cvproto.c`, built only with a new meson option
  `-Dfuzz=true` (clang, `-fsanitize=fuzzer,address,undefined`); it includes
  `cvproto.c` like the unit test does.
- `LLVMFuzzerTestOneInput` uses the first input byte to pick a mode:
  - **raw:** the rest goes straight to `param_get` (every index up to a limit)
    and `cv_fir_pixels`;
  - **encrypted:** the harness wraps the rest in a valid secure frame (fixed
    test AES key, header, correct HMAC for the counter, PKCS#7 block), runs
    `decrypt_resp`, then `param_get` on the result. Raw bytes would never pass
    the HMAC check. This matches the threat model: a malicious device knows the
    session key because it runs the handshake itself.
  - Header fields (`total len`, `param blob length`) come from the input too,
    so the length checks are fuzzed, not just the payload.
- Seed corpus generated in code from valid frames (`param_u32`, `param_buf`, a
  synthetic FIR header). **Never** use captured frames or FIR records: they
  are biometric data (see [security.md](security.md)).
- Run by hand after parser changes, e.g. 5 minutes:

  ```bash
  CC=clang meson setup build-fuzz driver -Dfuzz=true
  ninja -C build-fuzz && build-fuzz/fuzz-cvproto -max_total_time=300 corpus/
  ```

  Keep `corpus/` and crash files out of the repository (or commit only the
  generated seeds).

## Stage 2: the whole frame flow (needs a small refactor)

- Put the three USB calls (`bulk OUT`, `interrupt IN`, `bulk IN`) behind
  function pointers in `CvCtx`, with GUsb as the default implementation.
- The harness feeds a sequence of frames from the input to `transact`,
  `cv_call` and `cv_capture`: prompt frames (kind 0/1), final frames, oversized
  and truncated frames, plaintext replies.
- Worth doing once the protocol layer grows; today stage 1 covers almost all
  parsing code.
