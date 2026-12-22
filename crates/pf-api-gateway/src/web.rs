// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Serves the admin web application.
//!
//! The application has to come from the same origin as the API, because the
//! sign-in cookie is not sent anywhere else. Serving it here makes that true
//! for every deployment.
//!
//! The files are public: they hold no data, and users need them before they
//! can sign in. They are read once at startup, so that a request never reaches
//! the file system.
//!
//! **NIST 800-53 Rev 5:** AC-3, SC-18 — Mobile Code

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, OriginalUri};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};

const INDEX: &str = "/index.html";

/// Paths that belong to the API, where an unknown one is an error rather than
/// a page of the application.
const NOT_PAGES: [&str; 2] = ["/api", "/enroll"];

/// Sent with every file. The rest of the content security policy is in the page
/// itself, which cannot set `frame-ancestors`.
const HEADERS: [(HeaderName, &str); 4] = [
    (header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'"),
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (header::REFERRER_POLICY, "no-referrer"),
    // Browsers ignore this one over plain HTTP.
    (header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"),
];

/// One file of the web application.
#[derive(Debug)]
struct File {
    content: Bytes,
    /// The same content, if the build also left a `.gz` file. Compressing it
    /// for every request would let anybody keep the CPU busy (SC-5).
    gzip: Option<Bytes>,
    media_type: &'static str,
}

/// The files of the web application.
#[derive(Debug)]
pub struct WebApp {
    /// By URL path.
    files: HashMap<String, File>,
}

impl WebApp {
    /// Read the output of `npm run build` from `dir`. Hidden files and source
    /// maps are left out.
    ///
    /// # Errors
    ///
    /// Returns an error if a file cannot be read or has an unknown type, or if
    /// there is no `index.html`.
    pub fn load(dir: &Path) -> io::Result<Self> {
        let mut files = HashMap::new();
        read_dir(dir, "", &mut files)?;
        if !files.contains_key(INDEX) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "there is no index.html",
            ));
        }
        Ok(Self { files })
    }

    /// The file for a URL path. Pages exist only in the browser, so their
    /// addresses all get `index.html`.
    fn find(&self, path: &str) -> Option<(&str, &File)> {
        if let Some((name, file)) = self.files.get_key_value(path) {
            return Some((name, file));
        }
        let reserved = NOT_PAGES.iter().any(|prefix| {
            path.strip_prefix(prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        });
        let last = path.rsplit('/').next().unwrap_or_default();
        if reserved || last.contains('.') {
            return None;
        }
        self.files
            .get_key_value(INDEX)
            .map(|(name, file)| (name.as_str(), file))
    }
}

fn read_dir(dir: &Path, url: &str, files: &mut HashMap<String, File>) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let unusable = |why: &str| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {why}", path.display()),
            )
        };
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| unusable("not a usable name"))?;
        let extension = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default();
        if name.starts_with('.') || matches!(extension, "map" | "gz") {
            continue;
        }
        let url = format!("{url}/{name}");
        if path.is_dir() {
            read_dir(&path, &url, files)?;
            continue;
        }
        let media_type = match extension {
            "html" => "text/html; charset=utf-8",
            "js" => "text/javascript; charset=utf-8",
            "css" => "text/css; charset=utf-8",
            "json" => "application/json",
            "txt" => "text/plain; charset=utf-8",
            "svg" => "image/svg+xml",
            "png" => "image/png",
            "ico" => "image/x-icon",
            "woff2" => "font/woff2",
            _ => return Err(unusable("unknown file type")),
        };
        let gzip = match std::fs::read(path.with_file_name(format!("{name}.gz"))) {
            Ok(content) => Some(content.into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let file = File {
            content: std::fs::read(&path)?.into(),
            gzip,
            media_type,
        };
        files.insert(url, file);
    }
    Ok(())
}

/// Answers every request that no route matches.
pub(crate) async fn serve(
    Extension(app): Extension<Option<Arc<WebApp>>>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let found = app
        .as_ref()
        .filter(|_| matches!(method, Method::GET | Method::HEAD))
        .and_then(|app| app.find(uri.path()));
    let Some((name, file)) = found else {
        return StatusCode::NOT_FOUND.into_response();
    };

    // The build puts a hash of the content in the names of these files.
    let cache = if name.starts_with("/assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let gzip = file.gzip.as_ref().filter(|_| accepts_gzip(&headers));
    let mut response = gzip.unwrap_or(&file.content).clone().into_response();
    let headers = response.headers_mut();
    if gzip.is_some() {
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    // CORS adds to this header, so it is not replaced here.
    headers.append(header::VARY, HeaderValue::from_static("accept-encoding"));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(file.media_type),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    for (header, value) in HEADERS {
        headers.insert(header, HeaderValue::from_static(value));
    }
    response
}

/// Whether the client lists gzip. One that gives it a weight, such as `q=0`,
/// gets the plain file, which is always correct.
fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|coding| coding.trim().eq_ignore_ascii_case("gzip"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory that is deleted at the end of the test.
    struct Dir(std::path::PathBuf);

    impl Dir {
        fn with(files: &[(&str, &str)]) -> Self {
            let dir = std::env::temp_dir().join(format!("pf-web-test-{}", uuid::Uuid::new_v4()));
            for (name, content) in files {
                let path = dir.join(name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, content).unwrap();
            }
            Self(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn pages_get_the_index_and_unknown_files_nothing() {
        let dir = Dir::with(&[
            ("index.html", "page"),
            ("assets/app-1.js", "code"),
            ("assets/app-1.js.gz", "small"),
            ("assets/app-1.js.map", "source"),
            (".env", "secret"),
        ]);
        let app = WebApp::load(&dir.0).unwrap();
        let find = |path: &str| app.find(path).map(|(_, file)| file.content.clone());

        for page in ["/", "/index.html", "/login/callback", "/users/0000000000"] {
            assert_eq!(find(page).unwrap(), "page", "{page}");
        }
        assert_eq!(find("/assets/app-1.js").unwrap(), "code");
        for missing in [
            "/assets/old.js",
            "/assets/app-1.js.gz",
            "/assets/app-1.js.map",
            "/.env",
            "/../../etc/passwd.txt",
            "/api",
            "/api/v1/nothing",
            "/enroll/login",
        ] {
            assert!(find(missing).is_none(), "{missing}");
        }
        // Only whole segments are reserved.
        assert_eq!(find("/apiary").unwrap(), "page");
    }

    #[test]
    fn a_directory_without_the_application_is_an_error() {
        assert!(WebApp::load(&Dir::with(&[("other.html", "")]).0).is_err());
        assert!(WebApp::load(&Dir::with(&[("index.html", ""), ("a.exe", "")]).0).is_err());
        assert!(WebApp::load(Path::new("/nonexistent/printforge")).is_err());
    }
}
