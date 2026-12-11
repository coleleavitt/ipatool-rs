//! Unicorn's C code (`atomic128.h`) calls `__atomic_compare_exchange_16`, which GCC leaves to
//! libatomic. Linking through gcc sometimes hides that; through clang (and wild or lld) the
//! symbol is undefined, so link libatomic explicitly on Linux.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        println!("cargo:rustc-link-lib=atomic");
    }
}
