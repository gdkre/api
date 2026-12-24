//! Standalone process: initialize a license before using the linked GDK backend.
//! Run: cargo run --example headless_pipeline --features cloud -- <binary>
use gdk_api::{Error, Session, cloud::CloudClient, licensing};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("Usage: headless_pipeline <binary>")?;
    let license = std::env::var_os("GDK_LICENSE_FILE").ok_or("Set GDK_LICENSE_FILE")?;
    licensing::initialize(license)?;
    let session = Session::new()?;

    let mut binary = session.open(&path)?;
    binary.analyze()?;
    let functions = binary.functions()?;
    for function in &functions {
        println!(
            "{:#x} {} ({} bytes)",
            function.address, function.name, function.size
        );
    }
    if let Some(function) = functions.first() {
        for instruction in binary.disassemble(function.address)? {
            println!("{:#x}: {instruction}", instruction.address);
        }
    }

    // The backend copies memory, so the original buffer can be dropped.
    let mut memory = session.from_bytes(std::fs::read(path)?)?;
    memory.analyze()?;
    println!("From memory: {} functions", memory.functions()?.len());

    // Cloud authentication is separate from the local GDK license.
    // GDK_BINARY_ID must identify a binary already uploaded to GDK_WORKSPACE.
    let cloud = CloudClient::new(
        "https://gdk.re",
        std::env::var("GDK_PROJECT_API_KEY")?,
        std::env::var("GDK_WORKSPACE")?,
    )?;
    let binary_id = std::env::var("GDK_BINARY_ID")?;
    let analysis = cloud.analyze(&binary_id)?;
    if let Some(function) = analysis.functions.first() {
        let address = function.address.parse()?;
        match cloud.decompile(&binary_id, address) {
            Ok(result) => println!("{}", result.code),
            // The current server provides analysis/disassembly; decompilation is pending.
            Err(Error::Unsupported | Error::CloudUnavailable) => {
                eprintln!("Cloud decompilation is unavailable on this server.");
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}
