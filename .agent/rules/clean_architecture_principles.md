---
trigger: always_on
description: Enforces DRY, KISS, and SOLID software engineering principles for all new and modified code in renku-venus while respecting RenkuOS/Haiku style and scope rules.
---

# Clean Architecture Principles (DRY, KISS & SOLID)

All new and modified code in `renku-venus` must adhere to **DRY**, **KISS**, and **SOLID** principles while matching surrounding C11 / C++ / Haiku coding style and keeping diffs focused (no unrelated refactors).

## DRY (Don't Repeat Yourself)
- Maintain a single source of truth for wire protocol constants, `static_assert` struct layouts (`include/graphics/venus/`), ring/arena invariants, validation rules, and kernel/guest config defaults.
- Extract cohesive helper functions or shared headers instead of duplicating validation or cleanup logic across host (`lib/`, `vmm/`, `addons/`) and guest (`guest/`) boundaries.
- Avoid premature abstraction: do not force unrelated layers into a shared generic framework just because two snippets look superficially similar.

## KISS (Keep It Simple, Stupid)
- Prefer the smallest, clearest, most direct design that solves the actual requirement.
- Avoid speculative generality, unnecessary layers of indirection, clever macro tricks, and over-engineering — especially in lock-free ring hot paths, `guest_init.c`, `renku_venus.ko`, and POSIX shell scripts.
- Prefer standard C11/POSIX primitives and existing RenkuOS/Haiku idioms (`MutexLocker`, `BReference`, `CObjectDeleter`, `static_assert`) over inventing custom frameworks.

## SOLID
- **Single Responsibility (SRP):** Keep each header, translation unit, and function focused on one clear job (e.g., separate wire parsing, transport framing, KMS/Vulkan execution, and policy checks).
- **Open/Closed (OCP):** Structure vendor or backend variation cleanly through profiles, tables, or narrow C seams (`dlopen` entry points in `addons/`, vendor kernel fragments in `guest/`) rather than sprawling conditionals.
- **Liskov Substitution (LSP):** Add-on adapters (`VenusHWInterface`, `VenusAudioNode`, `VenusVideoBridge`), Vulkan ICD entry points, and Mesa `vn_renderer` hooks must strictly honor base contracts, return codes, locking preconditions, and lifetime guarantees.
- **Interface Segregation (ISP):** Keep wire headers, C ABI seams, and internal structs minimal so callers do not pull in unrelated platform headers or locks.
- **Dependency Inversion (DIP):** Decouple pure protocol/policy/boot-probe logic from concrete NVMM/DRM/PCI I/O through narrow testable seams so logic can be verified under host Linux ASan/UBSan/TSan.
