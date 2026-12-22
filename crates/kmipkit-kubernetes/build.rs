//! The provider interface of the Secrets Store CSI Driver, from its own
//! `service.proto`: compiled by protox, so that no `protoc` is needed.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-changed=proto/service.proto");
    let files = protox::compile(["proto/service.proto"], ["proto"])?;
    tonic_prost_build::configure().compile_fds(files)?;
    Ok(())
}
