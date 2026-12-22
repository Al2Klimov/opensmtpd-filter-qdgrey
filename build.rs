// SPDX-License-Identifier: GPL-3.0-or-later

use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=wrapper.h");

    let hiredis = pkg_config::Config::new()
        .probe("hiredis")
        .expect("hiredis not found via pkg-config");
    let crypto = pkg_config::Config::new()
        .probe("libcrypto")
        .expect("libcrypto not found via pkg-config");

    let mut builder = bindgen::Builder::default()
        .header("wrapper.h")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .allowlist_function("redisConnect")
        .allowlist_function("redisConnectUnix")
        .allowlist_function("redisReconnect")
        .allowlist_function("redisCommandArgv")
        .allowlist_function("freeReplyObject")
        .allowlist_function("redisFree")
        .allowlist_function("EVP_Digest")
        .allowlist_function("EVP_sha256")
        .allowlist_type("redisContext")
        .allowlist_type("redisReply")
        .allowlist_var("REDIS_REPLY_.*")
        .allowlist_var("EVP_MAX_MD_SIZE");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("openbsd") {
        builder = builder
            .allowlist_function("pledge")
            .allowlist_function("unveil");
    }

    for path in hiredis.include_paths.iter().chain(&crypto.include_paths) {
        builder = builder.clang_arg(format!("-I{}", path.display()));
    }

    builder
        .generate()
        .expect("unable to generate bindings")
        .write_to_file(PathBuf::from(env::var("OUT_DIR").unwrap()).join("bindings.rs"))
        .expect("unable to write bindings");
}
