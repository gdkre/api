use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=GDK_BACKEND_DIR");
    println!("cargo:rerun-if-env-changed=DOCS_RS");
    if env::var_os("CARGO_FEATURE_LINK_TIME").is_none() || env::var_os("DOCS_RS").is_some() {
        return;
    }
    let target = env::var("TARGET").expect("Cargo must set TARGET");
    assert!(
        target == "x86_64-pc-windows-msvc",
        "The link-time feature currently requires x86_64-pc-windows-msvc"
    );
    let directory = PathBuf::from(env::var_os("GDK_BACKEND_DIR").expect(
        "Set GDK_BACKEND_DIR to your licensed GDK SDK directory containing gdk_backend.dll and gdk_backend.dll.lib",
    ));
    for name in ["gdk_backend.dll", "gdk_backend.dll.lib"] {
        let path = directory.join(name);
        assert!(
            path.is_file(),
            "Required licensed SDK file is missing: {}",
            path.display()
        );
        println!("cargo:rerun-if-changed={}", path.display());
    }
    let directory = directory.canonicalize().expect("Invalid GDK_BACKEND_DIR");
    println!("cargo:rustc-link-search=native={}", directory.display());
}
