//! Compiles the Blueprint templates in `ui/` to GtkBuilder XML with `blueprint-compiler`, then bundles them into the
//! resource that `vc_app::init` registers (`docs/architecture.md`, "the GTK app").

use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let ui = out.join("ui");
    println!("cargo::rerun-if-changed=ui");
    let mut blueprints: Vec<PathBuf> = std::fs::read_dir("ui")
        .expect("ui/ holds the templates")
        .map(|e| e.expect("ui/ is readable").path())
        .filter(|p| p.extension().is_some_and(|e| e == "blp"))
        .collect();
    blueprints.sort();
    for b in &blueprints {
        println!("cargo::rerun-if-changed={}", b.display());
    }
    let status = Command::new("blueprint-compiler")
        .arg("batch-compile")
        .arg(&ui)
        .arg("ui")
        .args(&blueprints)
        .status()
        .expect("blueprint-compiler runs (Debian: apt install blueprint-compiler)");
    assert!(status.success(), "blueprint-compiler failed: {status}");
    glib_build_tools::compile_resources(&[&ui], "ui/resources.gresource.xml", "vc-app.gresource");
}
