use std::env;
use std::error::Error;

use vergen_gitcl::{Emitter, GitclBuilder};

fn main() -> Result<(), Box<dyn Error>> {
    // VERGEN_GIT_SHA and VERGEN_GIT_BRANCH for the `version` command.
    let git = GitclBuilder::default().sha(true).branch(true).build()?;
    Emitter::default().add_instructions(&git)?.emit()?;

    // Decide by the *target* OS (CARGO_CFG_TARGET_*), not by cfg!() which
    // describes the host and would break cross-compilation.
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let is_unix = env::var("CARGO_CFG_TARGET_FAMILY")
        .unwrap_or_default()
        .split(',')
        .any(|family| family == "unix");
    if is_unix && os != "macos" && os != "ios" {
        link_nss();
    }
    Ok(())
}

/// Link the NSS backend against libnss3, libnssutil3 and libnspr4.
///
/// The FFI declarations are written by hand (src/platform/nss/ffi.rs), so no
/// NSS headers are needed to build, only the shared libraries. pkg-config
/// (nss.pc from nss-devel or libnss3-dev) is preferred; without it we fall back
/// to the unversioned libraries that the NSS runtime packages install on every
/// mainstream distribution.
fn link_nss() {
    println!("cargo:rerun-if-env-changed=NSS_LIB_DIR");
    if let Ok(dir) = env::var("NSS_LIB_DIR") {
        println!("cargo:rustc-link-search=native={dir}");
        link_nss_plain();
        return;
    }

    // CERT_GetCertificateDer() appeared in NSS 3.44.
    if pkg_config::Config::new()
        .atleast_version("3.44")
        .probe("nss")
        .is_err()
    {
        println!(
            "cargo:warning=pkg-config did not find nss >= 3.44; linking -lnss3 -lnssutil3 \
             -lnspr4 from the default library path. Install nss-devel (Fedora/RHEL) or \
             libnss3-dev (Debian/Ubuntu) to silence this."
        );
        link_nss_plain();
    }
}

fn link_nss_plain() {
    for lib in ["nss3", "nssutil3", "nspr4"] {
        println!("cargo:rustc-link-lib=dylib={lib}");
    }
}
