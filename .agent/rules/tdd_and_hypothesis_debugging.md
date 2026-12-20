---
trigger: always_on
description: Enforces Test-Driven Development (Red-Green-Refactor) for all new code and Hypothesis-Driven Debugging when diagnosing or fixing bugs, divergences, or regressions in renku-venus.
---

# TDD & Hypothesis-Driven Debugging Rule

All new code and bug fixes in `renku-venus` must follow strict Test-Driven Development (Red-Green-Refactor) and scientific hypothesis-driven debugging.

## 1. Strict Red-Green-Refactor (New Features & Behavior Changes)

1. **RED — Write a Failing Test First:**
   - Before writing production code, write a focused automated test describing the desired behavior using the narrowest `renku-venus` harness:
     - **Pure logic, wire protocol, transport, Vulkan ICD, KMS, Mesa winsys, VMM host logic, audio routing, or security invariants:** C/C++ test under `tests/` (`venus_*_test.c`, `venus_*_sec_test.c`, `venus_host_cpp_sec_test.cpp`) run under ASan/UBSan/TSan via `scripts/venus-security-ci.sh` or `make -C guest check`.
     - **CLI & supervisor shell scripts (`venus-microvm-launch`, `venus-gpu`, `venus-color`):** Shell test in `tests/venus_scripts_sec_test.sh`.
     - **Guest kernel module (`renku_venus.ko`), PID-1 `guest_init`, seccomp, or vendor kernel configs:** QEMU Mode B2 TCG verification via `./scripts/venus-security-ci.sh --mode strict --guest-image-dir <dir>`.
   - Build and run the test to verify it fails for the expected reason.
   - **Rule:** Never write production code until a failing test has been demonstrated (unless a path genuinely cannot be isolated in a test, in which case state why explicitly before proceeding).

2. **GREEN — Implement the Minimal Production Code:**
   - Write the smallest, cleanest production change required to make the failing test pass.
   - Re-run the new test and `make check-security` (or the relevant suite) to confirm all pass cleanly.

3. **REFACTOR — Clean, Simplify & Verify:**
   - Refactor production and test code for clarity, maintainability, and strict adherence to **DRY, KISS, and SOLID** principles.
   - Verify shared-memory safety, resource lifetimes, lock/atomic ordering, seccomp compatibility, and zero regressions across affected targets and tests.

## 2. Hypothesis-Driven Debugging (Bugs, Divergences & Regressions)

When diagnosing or fixing any bug, divergence, or regression:

1. **Formulate a Clear Hypothesis:**
   - Before touching production code, clearly state the suspected root cause and exact failure mechanism.
   - Avoid guessing or making speculative edits based on reading code alone.

2. **Write a Validating Test (Target RED):**
   - Author a focused test isolating the hypothesized faulty behavior and run it.
   - **If RED:** The hypothesis is confirmed — proceed to implement the minimal fix.
   - **If GREEN:** The hypothesis is falsified — delete the test (unless it adds meaningful independent coverage), formulate a new hypothesis, and repeat.

3. **Implement Minimal Fix (Target GREEN):**
   - Apply the minimal production fix required to turn the validating test green.
   - Re-run affected tests (`make check-security` / Mode B2 as applicable) to verify zero regressions and keep the regression test as part of the change.
