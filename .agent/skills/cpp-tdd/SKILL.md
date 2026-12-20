---
name: cpp-tdd
description: >-
  C/C++ Test-Driven Development workflow for RenkuOS Reverse Venus (renku-venus).
  Enforces the Red-Green-Refactor loop, hypothesis-driven debugging, DRY/KISS/SOLID
  refactoring discipline, and verification using the renku-venus host ASan/UBSan/TSan
  suite, shell security tests, and QEMU Mode B2 guest harness.
---

# C/C++ Test-Driven Development (TDD)

This skill guides the agent to follow strict Test-Driven Development principles when implementing C/C++ features, fixing bugs, or refactoring code in **RenkuOS Reverse Venus (`renku-venus`)**.

## When This Skill Is Used

Invoke this skill whenever adding a new C/C++ component, changing wire protocol / SHM / VMM / guest daemon / add-on behavior, fixing bugs or security findings (`SEC-XX`), or writing tests. Every behavior change must be backed by reproducible automated tests before production code is written.

## Core TDD Workflow (Red-Green-Refactor)

```text
       +---------------------------------------------+
       |  1. RED: Write a failing test for desired   |
       |     behavior or bug reproduction            |
       +----------------------+----------------------+
                              |
                              v
       +---------------------------------------------+
       |  2. GREEN: Implement minimal production     |
       |     code required to pass the test          |
       +----------------------+----------------------+
                              |
                              v
       +---------------------------------------------+
       |  3. REFACTOR: Apply DRY, KISS & SOLID,      |
       |     verify lifetimes, atomics & zero leaks  |
       +---------------------------------------------+
```

### 1. RED Phase (Write Failing Test First)
- Identify the target contract, wire invariant, security boundary, or bug scenario.
- Choose the narrowest `renku-venus` harness that exercises the real contract:
  - **Protocol, ring, client transport, Vulkan ICD, KMS, concurrency, Mesa winsys, VMM host logic, boot probe, audio routing**: Standalone C/C++ test under `tests/` (`venus_boot_probe_test.c`, `venus_audio_route_test.c`, `venus_transport_test.c`, `venus_vk_icd_test.c`, `venus_kms_m4_test.c`, `venus_perf_concurrency_test.c`, `venus_vmm_host_sec_test.c`, `venus_mesa_sec_test.c`, `venus_guestd_sec_test.c`).
  - **Shell supervisors & CLI scripts (`vmm/gpu_microvm/venus-*`)**: `tests/venus_scripts_sec_test.sh`.
  - **Guest kernel module (`guest/kmod/renku_venus.c`), PID-1 `guest_init.c`, seccomp, or `guest/linux_microvm_*.config`**: `tests/venus_guest_kmod_sec_test.c` and QEMU Mode B2 via `./scripts/venus-security-ci.sh --mode strict --guest-image-dir <dir>`.
  - **Haiku-only C++ add-ons / NVMM host paths (`addons/`, `vmm/gpu_microvm/vmm_nvmm.c`)**: `tests/venus_host_cpp_sec_test.cpp`, `tests/venus_vmm_nvmm_sec_test.c`, `tests/venus_audio_smoke_test.cpp`, and `tests/Jamfile`.
- Build and run the test target to verify that it **fails for the expected reason**.
- **Rule**: Never write production code until a failing test has been demonstrated.

### 2. GREEN Phase (Make It Pass)
- Write the minimal, cleanest production code required to satisfy the failing test.
- Match surrounding C11 / C++ / Haiku coding style and avoid unrelated changes.
- Re-run the new test and existing relevant tests (`make all && make check-security`) to verify all pass cleanly.

### 3. REFACTOR Phase (Clean & Verify)
- Refactor production and test code to enforce:
  - **DRY**: Eliminate duplicated wire bounds checks, magic constants, and repeated validation.
  - **KISS**: Simplify branching, remove speculative complexity, keep control flow obvious.
  - **SOLID**: Keep functions and headers single-responsibility, interfaces minimal, and dependencies cleanly separated for host testability.
- Verify memory safety (ASan/UBSan/LSan), thread safety (TSan for concurrent ring/guestd paths), error-path cleanup, and wire ABI `static_assert` invariants.
- Re-run tests after refactoring to confirm everything stays green.

## Hypothesis-Driven Bug Debugging Workflow

When fixing bugs, divergences, or regressions:

1. **Formulate a Hypothesis**: Before touching production code, clearly state the suspected root cause and failure mechanism.
2. **Write a Validating Test (RED)**: Write a focused test asserting the failing condition under that hypothesis.
   - **If RED**: Hypothesis confirmed -> proceed to implement the minimal production fix.
   - **If GREEN**: Hypothesis falsified -> delete the invalid test (unless it adds genuine independent coverage), formulate a new hypothesis, and repeat.
3. **Fix and Verify (GREEN)**: Implement the minimal fix, verify the new test turns green, confirm no regressions in `make check-security`, and keep the regression test.

## Testing Guidelines for `renku-venus`

- **Sanitizers On by Default**: Build host C tests with `-fsanitize=address,undefined -fno-omit-frame-pointer -O1 -g -Wall -Wextra`; run concurrent `venus_guestd` checks under `-fsanitize=thread` as in `scripts/venus-security-ci.sh`.
- **Focused & Deterministic Tests**: Use Mesa Lavapipe (`VK_DRIVER_FILES=.../lvp_icd*.json`) for reproducible headless Vulkan/KMS E2E runs; avoid arbitrary sleeps where socket/fence/futex waits make assertions deterministic.
- **Explicit Assertions**: Check exact `VENUS_ERR_*` / `VkResult` / `errno` return codes, boundary sizes, `UINT32_MAX`/`SIZE_MAX` wraparound cases, malformed wire headers, and cleanup paths.
- **Resource Cleanup**: Tests must close FDs, unmap SHM/areas, remove temporary sockets/dirs, and reap child `venus_guestd` processes even on failure paths.
- **Honest Verification Reporting**: Clearly distinguish what ran under Linux host Mode C (`make check-security`), QEMU Mode B2 (specify which vendor kernel image), and Haiku/NVMM Mode A or real GPU passthrough hardware.
