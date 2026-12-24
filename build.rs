// Puts the git commit the binary is built from into `irtex --version` and audit.log, so two builds
// of the same version can be told apart. On Windows it also gives irtex.exe its version
// information (Properties, Details: product, description, version, copyright).
fn main() {
    let id = std::process::Command::new("git")
        .args(["describe", "--always", "--dirty", "--abbrev=7", "--exclude", "*"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=IRTEX_BUILD={id}");
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/index");
    println!("cargo:rerun-if-changed=.git/refs/heads");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        windows_version_info(&id);
    }
}

// The VERSIONINFO resource, compiled with windres (MinGW) or rc.exe (MSVC). Without either the
// build goes on without it and says so.
fn windows_version_info(build: &str) {
    use std::path::PathBuf;
    use std::process::Command;
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    let num = |k: &str| env(k).parse::<u16>().unwrap_or(0);
    let (ma, mi, pa) = (
        num("CARGO_PKG_VERSION_MAJOR"),
        num("CARGO_PKG_VERSION_MINOR"),
        num("CARGO_PKG_VERSION_PATCH"),
    );
    let ver = env("CARGO_PKG_VERSION");
    let out = PathBuf::from(env("OUT_DIR"));
    let rc = out.join("irtex.rc");
    let text = format!(
        r#"#include <winver.h>
1 VERSIONINFO
FILEVERSION {ma},{mi},{pa},0
PRODUCTVERSION {ma},{mi},{pa},0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS VOS_NT_WINDOWS32
FILETYPE VFT_APP
FILESUBTYPE 0x0L
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "Mario Krbot"
      VALUE "FileDescription", "IRTEX incident response triage for web access logs"
      VALUE "FileVersion", "{ver} (build {build})"
      VALUE "InternalName", "irtex"
      VALUE "LegalCopyright", "Copyright (c) 2026 Mario Krbot. MIT License."
      VALUE "OriginalFilename", "irtex.exe"
      VALUE "ProductName", "IRTEX"
      VALUE "ProductVersion", "{ver}"
      VALUE "Comments", "https://github.com/xqtrai/irtex"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#
    );
    if std::fs::write(&rc, text).is_err() {
        println!("cargo:warning=could not write the Windows version resource");
        return;
    }
    let msvc = env("CARGO_CFG_TARGET_ENV") == "msvc";
    let (obj, ok) = if msvc {
        let res = out.join("irtex.res");
        let ok = Command::new("rc.exe")
            .args(["/nologo", "/fo"])
            .arg(&res)
            .arg(&rc)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        (res, ok)
    } else {
        let o = out.join("irtex_res.o");
        let target = env("TARGET");
        let mut tools = vec![];
        if let Ok(w) = std::env::var("WINDRES") {
            tools.push(w);
        }
        tools.push(format!("{}-w64-mingw32-windres", target.split('-').next().unwrap_or("x86_64")));
        tools.push("windres".into());
        let ok = tools.iter().any(|t| {
            Command::new(t)
                .arg(&rc)
                .args(["-O", "coff", "-o"])
                .arg(&o)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        });
        (o, ok)
    };
    if ok {
        println!("cargo:rustc-link-arg-bins={}", obj.display());
    } else {
        println!("cargo:warning=no resource compiler (windres or rc.exe): irtex.exe is built without version information");
    }
}
