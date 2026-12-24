//! GDK_API_KEY is the only authentication input; no plugin host is involved.
#[cfg(not(feature = "native"))]
use gdk_api::Error;
use gdk_api::Result;
use gdk_api::account::AccountClient;

fn main() -> Result<()> {
    let account = AccountClient::from_env()?;
    if let Some(binary) = std::env::args_os().nth(1) {
        #[cfg(feature = "native")]
        {
            account.activate_native()?;
            let session = gdk_api::Session::new()?;
            let mut binary = session.open(std::path::PathBuf::from(binary))?;
            binary.analyze()?;
            for function in binary.functions()? {
                println!("{:#x} {}", function.address, function.name);
            }
        }
        #[cfg(not(feature = "native"))]
        {
            let executable = std::env::var_os("GDK_EXECUTABLE").ok_or(Error::InvalidRequest)?;
            let data = std::env::var_os("GDK_DATA_DIR").unwrap_or_else(|| "gdk-data".into());
            let binary = gdk_api::headless::HeadlessClient::open(
                std::path::Path::new(&executable),
                std::path::Path::new(&binary),
                std::path::Path::new(&data),
            )?
            .into_binary();
            println!(
                "{}: {} functions",
                binary.info()?.name,
                binary.functions(Default::default())?.total
            );
        }
    } else {
        for project in account.projects()? {
            println!("{} {}", project.id, project.name);
        }
    }
    if let (Ok(workspace), Ok(binary)) = (
        std::env::var("GDK_WORKSPACE"),
        std::env::var("GDK_BINARY_ID"),
    ) {
        let cloud = gdk_api::cloud::CloudClient::from_env(workspace)?;
        for function in cloud.analyze(&binary)?.functions {
            println!("{} {}", function.address, function.name);
        }
    }
    Ok(())
}
