//! Points `rust-embed` at the dashboard build (`web/build`), or at a placeholder page when
//! the frontend hasn't been built, so `cargo build` works without Node.

use std::{env, fs, path::PathBuf};

fn main() {
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let web = root.join("web/build");
    let dir = if web.join("index.html").is_file() {
        println!("cargo:rerun-if-changed=web/build");
        web
    } else {
        // Re-run once `web/build` appears.
        println!("cargo:rerun-if-changed=web");
        let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("web-placeholder");
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("index.html"), PLACEHOLDER).unwrap();
        out
    };
    println!("cargo:rustc-env=FERRYMAN_WEB_DIR={}", dir.display());
}

const PLACEHOLDER: &str = "<!doctype html><meta charset=utf-8><title>Ferryman</title>\
<h1>Ferryman</h1><p>This binary was built without the dashboard. Run \
<code>npm --prefix web ci &amp;&amp; npm --prefix web run build</code> and rebuild.</p>\n";
