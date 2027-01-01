// SPDX-License-Identifier: MIT

use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
    let c_dir = repo_root.join("vmm").join("gpu_microvm");
    let include_dir = repo_root.join("include");

    println!("cargo:rerun-if-changed=src/shim.c");
    println!(
        "cargo:rerun-if-changed={}",
        c_dir.join("venus_pci_dev.c").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        c_dir.join("venus_pci_dev.h").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        c_dir.join("venus_capture_policy.c").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        c_dir.join("venus_capture_policy.h").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        c_dir.join("pci_bus.c").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        c_dir.join("boot_probe.c").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        c_dir.join("boot_probe.h").display()
    );

    let mut build = cc::Build::new();
    build
        .std("c11")
        .warnings(false)
        .include(&include_dir)
        .include(&c_dir)
        .file(c_dir.join("venus_pci_dev.c"))
        .file(c_dir.join("venus_capture_policy.c"))
        .file(c_dir.join("pci_bus.c"))
        .file(c_dir.join("boot_probe.c"))
        .file(manifest_dir.join("src/shim.c"));

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "haiku" {
        build.define("_GNU_SOURCE", None);
    } else {
        build.define("_DEFAULT_SOURCE", None);
        if let Ok(extra_inc) = env::var("RENKU_EXTRA_C_INCLUDES") {
            for inc in extra_inc.split(':').filter(|s| !s.is_empty()) {
                build.include(inc);
            }
        }
    }

    build.compile("venus_gpu_microvm_c");
}
