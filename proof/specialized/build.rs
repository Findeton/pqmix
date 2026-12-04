use sha2::{Digest, Sha384};
use std::{
    fs,
    path::{Path, PathBuf},
};
fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    for item in fs::read_dir(dir).expect("read circuit sources") {
        let p = item.expect("source entry").path();
        if p.is_dir() {
            collect(&p, out)
        } else if p.extension().and_then(|x| x.to_str()) == Some("rs") {
            out.push(p)
        }
    }
}
fn profile(kind: &str, primary: &[&str]) -> String {
    let mut paths: Vec<PathBuf> = [
        "Cargo.lock",
        "Cargo.toml",
        "build.rs",
        "src/lib.rs",
        "../relation/src/lib.rs",
        "../relation/src/envelope.rs",
        "src/circuit.rs",
        "src/argument.rs",
        "src/symmetric.rs",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    paths.extend(primary.iter().map(PathBuf::from));
    collect(Path::new("src/symmetric"), &mut paths);
    paths.sort();
    let mut h = Sha384::new();
    h.update(b"pqmix/specialized/boolean-source-profile/v1\0");
    h.update(kind.as_bytes());
    for p in paths {
        let n = p.to_str().expect("UTF-8 source filename");
        let b = fs::read(&p).expect("read circuit");
        h.update((n.len() as u32).to_be_bytes());
        h.update(n.as_bytes());
        h.update((b.len() as u64).to_be_bytes());
        h.update(b);
        println!("cargo:rerun-if-changed={n}");
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}
fn main() {
    println!("cargo:rerun-if-changed=src/symmetric");
    println!(
        "cargo:rustc-env=PQMIX_CAST_PROFILE={}",
        profile("cast", &["src/cast.rs", "src/mlkem.rs"])
    );
    println!(
        "cargo:rustc-env=PQMIX_BATCH_PROFILE={}",
        profile("batch", &["src/batch.rs", "src/cast.rs"])
    );
}
