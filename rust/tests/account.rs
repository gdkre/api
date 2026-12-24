#![cfg(feature = "cloud")]

use gdk_api::Error;
use gdk_api::account::AccountClient;
use std::io::{Read, Write};
use std::net::TcpListener;

fn credential() -> String {
    format!("gdk_api_{}.{}", "1".repeat(32), "s".repeat(43))
}

fn serve(status: &str, body: &str, extra: &str) -> (String, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("Local HTTP listener");
    let origin = format!(
        "http://{}",
        listener.local_addr().expect("Listener address")
    );
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}",
        body.len()
    );
    let task = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("Accept request");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("Read deadline");
        let mut request = Vec::new();
        let mut bytes = [0; 4096];
        while !request.windows(4).any(|v| v == b"\r\n\r\n") {
            let count = stream.read(&mut bytes).expect("Read request");
            assert_ne!(count, 0);
            request.extend_from_slice(&bytes[..count]);
        }
        stream
            .write_all(response.as_bytes())
            .expect("Write response");
        String::from_utf8(request).expect("HTTP text")
    });
    (origin, task)
}

#[test]
fn account_key_authenticates_typed_project_requests() {
    let (origin, task) = serve(
        "200 OK",
        r#"[{"id":"project-1","name":"Pipeline","ownerId":"account-1","organizationId":null,"visibility":"private"}]"#,
        "",
    );
    let account = AccountClient::try_new(&origin, credential()).expect("Account client");
    assert_eq!(account.projects().expect("Projects")[0].name, "Pipeline");
    let request = task.join().expect("HTTP server");
    assert!(request.starts_with("GET /api/v1/projects "));
    assert!(
        request
            .to_lowercase()
            .contains(&format!("authorization: bearer {}", credential()))
    );
    assert!(!request.to_lowercase().contains("cookie:"));
}

#[test]
fn authentication_limits_and_unsupported_errors_are_distinct() {
    for (status, expected) in [
        ("401 Unauthorized", Error::PermissionDenied),
        ("403 Forbidden", Error::PermissionDenied),
        ("429 Too Many Requests", Error::LimitExceeded),
        ("501 Not Implemented", Error::Unsupported),
    ] {
        let (origin, task) = serve(status, "{}", "");
        let account = AccountClient::try_new(&origin, credential()).expect("Account client");
        assert!(matches!(account.projects(), Err(error) if error == expected));
        task.join().expect("HTTP server");
    }
}

#[test]
fn credentials_are_not_redirected_or_accepted_in_origins() {
    let (origin, task) = serve("302 Found", "{}", "Location: https://other.invalid/\r\n");
    let account = AccountClient::try_new(&origin, credential()).expect("Account client");
    assert!(matches!(account.projects(), Err(Error::CloudUnavailable)));
    task.join().expect("HTTP server");
    for origin in [
        "https://user@gdk.re",
        "https://gdk.re/path",
        "https://gdk.re?token=bad",
    ] {
        assert!(AccountClient::try_new(origin, credential()).is_err());
    }
    assert!(AccountClient::try_new("https://gdk.re", "license-file".into()).is_err());
}

#[test]
fn cloud_analysis_is_typed_and_unavailable_operations_are_explicit() {
    let (origin, task) = serve(
        "200 OK",
        r#"{"head":null,"kind":"binary","data":{"imageBase":"4096","bitness":64,"entryPoint":null,"sections":[],"functions":[]}}"#,
        "",
    );
    let cloud = gdk_api::cloud::CloudClient::new(&origin, credential(), "workspace-1".into())
        .expect("Cloud client");
    assert_eq!(
        cloud
            .analyze("binary-1")
            .expect("Typed analysis")
            .image_base,
        "4096"
    );
    assert!(
        task.join()
            .expect("HTTP server")
            .starts_with("POST /api/v1/projects/analyze ")
    );
    let (origin, task) = serve("422 Unprocessable Entity", "{}", "");
    let cloud = gdk_api::cloud::CloudClient::new(&origin, credential(), "workspace-1".into())
        .expect("Cloud client");
    assert!(matches!(
        cloud.decompile("binary-1", 4096),
        Err(Error::Unsupported)
    ));
    task.join().expect("HTTP server");
}
