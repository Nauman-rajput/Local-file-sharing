use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=resources.rc");
    println!("cargo:rerun-if-changed=public/logo.ico");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR not set"));
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_env == "gnu" {
        let obj_path = out_dir.join("localdrop_res.o");
        let candidates = ["llvm-windres", "windres", "x86_64-w64-mingw32-windres"];
        let mut compiled = false;
        let mut last_err = String::new();

        for tool in candidates {
            let status = Command::new(tool)
                .args(["resources.rc", "-O", "coff", "-o"])
                .arg(&obj_path)
                .status();
            match status {
                Ok(s) if s.success() => {
                    compiled = true;
                    break;
                }
                Ok(s) => {
                    last_err = format!("{} exited with status {}", tool, s);
                }
                Err(e) => {
                    last_err = format!("{} failed to spawn: {}", tool, e);
                }
            }
        }

        if !compiled {
            panic!(
                "Failed to compile Windows icon/version resources (resources.rc): {}",
                last_err
            );
        }

        println!("cargo:rustc-link-arg={}", obj_path.display());
    } else if target_env == "msvc" {
        let res_path = out_dir.join("localdrop_res.res");
        let status = Command::new("rc.exe")
            .arg(format!("/fo{}", res_path.display()))
            .arg("resources.rc")
            .status()
            .expect("Failed to spawn rc.exe to compile Windows icon/version resources");
        if !status.success() {
            panic!("rc.exe failed with status {}", status);
        }
        println!("cargo:rustc-link-arg={}", res_path.display());
    }
}
