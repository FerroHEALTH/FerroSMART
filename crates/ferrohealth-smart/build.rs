// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! Sets the `resource_server` cfg when the `resource-server` feature is on,
//! on every target but the browser's.
//!
//! The browser (`wasm32-unknown-unknown`) builds only the SMART on openEHR
//! scope grammar and the JWS algorithm set; the manifest leaves the resource
//! server's dependencies out there, and this cfg leaves out the modules that
//! use them (no specification governs this: our own design).

#[expect(
    clippy::disallowed_methods,
    reason = "a build script reads the target and the features Cargo names in its environment"
)]
fn main() {
    println!("cargo::rustc-check-cfg=cfg(resource_server)");
    let browser = matches!(
        (
            std::env::var("CARGO_CFG_TARGET_ARCH").as_deref(),
            std::env::var("CARGO_CFG_TARGET_OS").as_deref(),
        ),
        (Ok("wasm32"), Ok("unknown"))
    );
    let resource_server = std::env::var_os("CARGO_FEATURE_RESOURCE_SERVER").is_some();
    if resource_server && !browser {
        println!("cargo::rustc-cfg=resource_server");
    }
}
