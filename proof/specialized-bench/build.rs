use sha2::{Digest, Sha384};
use std::{env, fs, path::PathBuf};

// The release keeps its in-place route private. Compile its existing two
// function bodies verbatim, adding an accessor only in this diagnostic.
fn main() {
    let path = "../specialized/src/batch.rs";
    println!("cargo:rerun-if-changed={path}");
    let source = fs::read_to_string(path).expect("read frozen batch source");
    let begin = source
        .find("fn network<T, S: Copy>(")
        .expect("frozen network definition");
    let end = source
        .find("pub fn route_digests(")
        .expect("frozen route boundary");
    let body = &source[begin..end];
    let guard = &source[source.find("fn supported(").expect("range guard")
        ..source
            .find("/// Exact switch count")
            .expect("range guard boundary")];
    assert_eq!(body.matches("fn route_in_place(").count(), 1);
    let digest = Sha384::digest(body.as_bytes());
    let code=format!("use pqmix_relation as rel;\nuse pqmix_specialized::{{Bit,Circuit}};\nuse pqmix_specialized::batch::{{DigestWires,switch_count}};\ntype Result<T>=std::result::Result<T,&'static str>;\n{guard}\n{body}\npub(super) fn measured(c:&mut Circuit, rows:&mut [DigestWires],controls:&[Bit])->Result<()> {{ route_in_place(c,rows,controls) }}\n");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out.join("unchanged_route.rs"), code).expect("write benchmark-only accessor");
    println!("cargo:rustc-env=PQMIX_BENCH_ROUTE_SHA384={digest:x}");
}
