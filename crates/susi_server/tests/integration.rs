//! Integration tests for the susi licensing system.
//!
//! These tests spin up the **real** `susi-server` binary (the one produced by
//! the current `cargo build` invocation via [`env!("CARGO_BIN_EXE_susi-server")`])
//! and exercise the full client → server → client round-trip using both the
//! Rust [`susi_client::LicenseClient`] and the C++ `PackageTest` binary.
//!
//! # Running the tests
//!
//! ```text
//! cargo test --test integration
//! ```
//!
//! Each test allocates its own temporary directory and an ephemeral TCP port,
//! so tests can safely run in parallel.
//!
//! # Testing binary-signature enforcement
//!
//! [`test_require_signed_binary_enforcement`] adapts to the signing state of
//! the test runner binary at the time it executes:
//!
//! - **Unsigned binary** (default in development) → expects
//!   [`LicenseStatus::UnsignedBinary`].  No setup needed.
//! - **Signed binary** → expects [`LicenseStatus::Valid`].
//!
//! To exercise the signed path, create a test certificate once and then use
//! the helper script to build, sign, and run:
//!
//! **Windows**
//! ```powershell
//! # One-time setup (adds cert to CurrentUser\Root + TrustedPublisher)
//! .\scripts\create-test-codesign-cert.ps1
//!
//! # Build, sign the test binary, and run
//! .\scripts\sign-and-test.ps1
//!
//! # Tear down when finished
//! .\scripts\remove-test-codesign-cert.ps1
//! ```
//!
//! **macOS**
//! ```bash
//! # One-time setup
//! bash scripts/create-test-codesign-cert.sh
//!
//! # Build tests without running
//! cargo test --no-run --test integration
//!
//! # Sign the test binary (path printed by cargo above)
//! codesign -s "Susi Test Code Signing" --force \
//!     target/debug/deps/integration-<hash>
//!
//! # Run
//! cargo test --test integration
//! ```
//!
//! # C++ integration test
//!
//! When `conan` is detected at build time, `build.rs` compiles the C++ test
//! binary (`cpp/test_package/PackageTest`) and embeds its path in the
//! compile-time environment variable `SUSI_CPP_TEST_BIN`.
//! [`test_cpp_client_against_server`] then spawns that binary against the
//! same live server used by the Rust tests.
//!
//! If conan is absent or the C++ build fails, `SUSI_CPP_TEST_BIN` is unset
//! and the test is **skipped** (reported as `ignored` by the test runner).
//! The build script emits `cargo:warning` messages explaining what happened.
//!
//! # Server harness
//!
//! [`TestServer`] encapsulates the lifecycle of a server process:
//! spawn → wait-for-ready → run tests → kill on drop.
//! The default admin account (`admin` / `changeme`) is set up automatically;
//! [`TestServer::admin_token`] logs in and clears the forced-password-change
//! flag so that all admin API endpoints become accessible.

use std::process::{Child, Command};
use std::time::{Duration, Instant};

use reqwest::blocking::Client;
use serde_json::{json, Value};
use susi_client::{binary_signing, LicenseClient, LicenseStatus};
use susi_core::crypto::{generate_keypair, private_key_to_pem, public_key_to_pem};
use totp_rs::{Algorithm, Secret, TOTP};

// ---------------------------------------------------------------------------
// TestServer harness
// ---------------------------------------------------------------------------

/// A `susi-server` process managed for the duration of a single test.
///
/// The server is spawned against a fresh temporary directory (isolated SQLite
/// database, private key, and data directory) and an ephemeral TCP port.
/// Dropping the value kills the child process and deletes the temporary files.
struct TestServer {
    child: Child,
    /// Base URL, e.g. `http://127.0.0.1:54321`
    pub url: String,
    /// API base URL, e.g. `http://127.0.0.1:54321/api/v1`
    pub api_url: String,
    /// PEM-encoded public key matching the server's private key.
    pub public_key_pem: String,
    /// Kept alive so the temp dir is not deleted until the server is dropped.
    _dir: tempfile::TempDir,
}

impl TestServer {
    /// Spawn a server with a freshly-generated 2048-bit RSA keypair, wait
    /// until `/health` responds, and return the handle.
    fn start() -> Self {
        Self::start_with_env(&[])
    }

    /// Like `start`, with extra environment variables for the child process
    /// (e.g. STRIPE_WEBHOOK_SECRET to enable the webhook endpoint).
    fn start_with_env(envs: &[(&str, &str)]) -> Self {
        Self::start_in_dir(tempfile::tempdir().expect("temp dir"), envs)
    }

    /// Like `start_with_env`, against a caller-prepared data directory - used
    /// to exercise startup migrations over pre-seeded databases.
    fn start_in_dir(dir: tempfile::TempDir, envs: &[(&str, &str)]) -> Self {
        let (private_key, public_key) = generate_keypair(2048).expect("keygen");
        let private_pem = private_key_to_pem(&private_key).expect("private pem");
        let public_pem = public_key_to_pem(&public_key).expect("public pem");

        let key_path = dir.path().join("private.pem");
        let db_path = dir.path().join("licenses.db");
        std::fs::write(&key_path, &private_pem).expect("write key");

        let port = free_port();
        let url = format!("http://127.0.0.1:{}", port);
        let api_url = format!("{}/api/v1", url);

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_susi-server"));
        cmd.arg("--private-key").arg(&key_path)
            .arg("--db").arg(&db_path)
            .arg("--listen").arg(format!("127.0.0.1:{}", port))
            .arg("--data-dir").arg(dir.path());
        // Production seeds a random one-time admin password; pin it so the
        // harness can log in deterministically.
        cmd.env("SUSI_SEED_ADMIN_PASSWORD", "changeme");
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let child = cmd.spawn().expect("spawn susi-server");

        let server = TestServer {
            child,
            url: url.clone(),
            api_url,
            public_key_pem: public_pem,
            _dir: dir,
        };
        server.wait_ready();
        server
    }

    /// Poll `/health` until the server responds or 10 seconds elapse.
    fn wait_ready(&self) {
        let client = Client::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if Instant::now() > deadline {
                panic!("susi-server did not become ready within 10 s");
            }
            if client.get(format!("{}/health", self.url)).send().is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn http(&self) -> Client {
        Client::new()
    }

    /// Log in as the default `admin` user, clear the forced-password-change
    /// flag (required before any admin endpoint accepts requests), and return
    /// the JWT for use in subsequent calls.
    fn admin_token(&self) -> String {
        let client = self.http();

        let resp = client
            .post(format!("{}/auth/login", self.api_url))
            .json(&json!({"username": "admin", "password": "changeme"}))
            .send()
            .expect("login");
        assert!(
            resp.status().is_success(),
            "login failed: {}",
            resp.text().unwrap_or_default()
        );
        let token = resp.json::<Value>().expect("login json")["token"]
            .as_str()
            .expect("token field")
            .to_string();

        // Clearing must_change_password is required before admin endpoints work.
        // The change revokes the login token; adopt the fresh one it returns.
        let resp = client
            .post(format!("{}/auth/change-password", self.api_url))
            .bearer_auth(&token)
            .json(&json!({
                "current_password": "changeme",
                "new_password": "testpassword1"
            }))
            .send()
            .expect("change-password");
        let status = resp.status();
        let body = resp.text().unwrap_or_default();
        assert!(status.is_success(), "change-password failed: {}", body);
        let token = serde_json::from_str::<Value>(&body).expect("change-password json")["token"]
            .as_str()
            .expect("fresh token")
            .to_string();

        // Set up 2FA (required before admin endpoints accept requests).
        let resp = client
            .post(format!("{}/auth/setup-2fa", self.api_url))
            .bearer_auth(&token)
            .send()
            .expect("setup-2fa");
        assert!(
            resp.status().is_success(),
            "setup-2fa failed: {}",
            resp.text().unwrap_or_default()
        );
        let secret_b32 = resp.json::<Value>().expect("setup-2fa json")["secret"]
            .as_str()
            .expect("secret field")
            .to_string();

        let secret_bytes = Secret::Encoded(secret_b32).to_bytes().expect("decode secret");
        let totp = TOTP::new(Algorithm::SHA1, 6, 1, 30, secret_bytes,
            Some("Susi License Server".into()), "admin".into())
            .expect("totp");
        let totp_code = totp.generate_current().expect("generate totp");

        let resp = client
            .post(format!("{}/auth/verify-2fa", self.api_url))
            .bearer_auth(&token)
            .json(&json!({"totp_code": totp_code}))
            .send()
            .expect("verify-2fa");
        assert!(
            resp.status().is_success(),
            "verify-2fa failed: {}",
            resp.text().unwrap_or_default()
        );

        token
    }

    /// Log in a non-bootstrap account created with an explicit password.
    /// These accounts have no trusted device, but the default test server has
    /// no SMTP either, so the sign-in-code gate is off and a plain login
    /// returns a token directly.
    fn login_token(&self, username: &str, password: &str) -> String {
        let resp = self
            .http()
            .post(format!("{}/auth/login", self.api_url))
            .json(&json!({"username": username, "password": password}))
            .send()
            .expect("login");
        let body = resp.text().unwrap_or_default();
        serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|v| v["token"].as_str().map(str::to_string))
            .unwrap_or_else(|| panic!("login for {} returned no token: {}", username, body))
    }

    /// Bring a freshly created account up to a fully-privileged session:
    /// clear must_change_password and enrol TOTP, exactly as `admin_token`
    /// does for the bootstrap user.
    ///
    /// Without this an admin fails `require_admin_full` on the password-change
    /// and TOTP checks, so any "admin is forbidden" assertion would pass for
    /// the wrong reason and prove nothing about the gate under test.
    fn elevated_token(&self, username: &str, password: &str) -> String {
        let client = self.http();
        let token = self.login_token(username, password);
        let new_password = format!("{}-elevated", password);

        let resp = client
            .post(format!("{}/auth/change-password", self.api_url))
            .bearer_auth(&token)
            .json(&json!({"current_password": password, "new_password": new_password}))
            .send()
            .expect("change-password");
        let body = resp.text().unwrap_or_default();
        let token = serde_json::from_str::<Value>(&body)
            .expect("change-password json")["token"]
            .as_str()
            .expect("fresh token")
            .to_string();

        let resp = client
            .post(format!("{}/auth/setup-2fa", self.api_url))
            .bearer_auth(&token)
            .send()
            .expect("setup-2fa");
        let secret_b32 = resp.json::<Value>().expect("setup-2fa json")["secret"]
            .as_str()
            .expect("secret")
            .to_string();
        let secret_bytes = Secret::Encoded(secret_b32).to_bytes().expect("decode secret");
        let totp = TOTP::new(
            Algorithm::SHA1, 6, 1, 30, secret_bytes,
            Some("Susi License Server".into()), username.to_string(),
        )
        .expect("totp");
        let resp = client
            .post(format!("{}/auth/verify-2fa", self.api_url))
            .bearer_auth(&token)
            .json(&json!({"totp_code": totp.generate_current().expect("totp code")}))
            .send()
            .expect("verify-2fa");
        assert!(
            resp.status().is_success(),
            "verify-2fa for {}: {}",
            username,
            resp.text().unwrap_or_default()
        );
        token
    }

    /// Hand back the data directory so a caller can restart a server over the
    /// same database - the only way to exercise startup-time behaviour.
    fn into_dir(mut self) -> tempfile::TempDir {
        self.child.kill().ok();
        self.child.wait().ok();
        // Drop must not delete the directory we are returning.
        let dir = std::mem::replace(
            &mut self._dir,
            tempfile::tempdir().expect("placeholder temp dir"),
        );
        dir
    }

    /// Create a 30-day license via the admin API and return its license key.
    fn create_license(&self, token: &str, require_signed_binary: bool) -> String {
        let resp = self
            .http()
            .post(format!("{}/licenses", self.api_url))
            .bearer_auth(token)
            .json(&json!({
                "customer": "Test Corp",
                "days": 30,
                "features": ["imu_optical_fusion"],
                "require_signed_binary": require_signed_binary,
            }))
            .send()
            .expect("create license");
        assert_eq!(
            resp.status().as_u16(),
            201,
            "create license failed: {}",
            resp.text().unwrap_or_default()
        );
        resp.json::<Value>().expect("license json")["license_key"]
            .as_str()
            .expect("license_key")
            .to_string()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

/// Bind to port 0 to let the OS choose a free port, then immediately close
/// the listener.  The port number is returned for use by the test server.
/// There is a small TOCTOU window, but it is negligible for local tests.
fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind :0");
    l.local_addr().expect("local addr").port()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// These tests do not care about machine-binding, so they pin a synthetic
// fingerprint via `with_machine_code_override` - the same mechanism
// susi_client's own unit tests use.
//
// It must be the override and not `with_machine_code_cache`: the cache is a
// *fallback* consulted only when the hardware lookup fails, and it is
// overwritten with the real code whenever the lookup succeeds. Seeding the
// cache therefore only pins anything on a host where fingerprinting is broken
// (e.g. GitHub's ubuntu-latest, where /sys/block/<disk>/serial is empty) - on
// a machine with working WMI or disk serials every client would silently share
// the one real fingerprint instead.
const TEST_MACHINE_CODE: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// A distinct synthetic fingerprint per simulated machine. Must stay 64 hex
/// characters to satisfy `is_valid_machine_code`.
fn machine_code_for(code: char) -> String {
    code.to_string().repeat(64)
}


/// Full happy-path: activate a `require_signed_binary=false` license via the
/// server, then verify it locally through [`LicenseClient::activate`].
///
/// This is the baseline test that must pass on every machine without any
/// certificate setup.
#[test]
fn test_activate_and_refresh_unsigned_ok() {
    let server = TestServer::start();
    let token = server.admin_token();
    let license_key = server.create_license(&token, false);

    let license_path = server._dir.path().join("license.json");
    let client = LicenseClient::with_server(&server.public_key_pem, server.api_url.clone())
        .expect("LicenseClient")
        .with_machine_code_override(TEST_MACHINE_CODE);

    let status = client.activate(&license_path, &license_key, None);
    assert!(status.is_valid(), "expected Valid, got: {:?}", status);
    assert!(status.has_feature("imu_optical_fusion"));
    assert!(!status.has_feature("vehicular_fusion"));
}

/// Calling [`LicenseClient::verify_and_refresh`] after [`LicenseClient::activate`]
/// to renew the lease.  Both calls must return `Valid`.
#[test]
fn test_lease_renewal_via_server() {
    let server = TestServer::start();
    let token = server.admin_token();
    let license_key = server.create_license(&token, false);

    let license_path = server._dir.path().join("license.json");
    let client = LicenseClient::with_server(&server.public_key_pem, server.api_url.clone())
        .expect("LicenseClient")
        .with_machine_code_override(TEST_MACHINE_CODE);

    let status = client.activate(&license_path, &license_key, None);
    assert!(status.is_valid(), "first check: {:?}", status);

    let status = client.verify_and_refresh(&license_path, &license_key, None);
    assert!(status.is_valid(), "renewal: expected Valid, got: {:?}", status);
}

/// A machine whose lease has expired stays visible as history (stale, with a
/// last-seen timestamp) but stops counting toward the seat limit, so another
/// machine can claim the seat.
#[test]
fn test_expired_lease_kept_as_history_and_seat_freed() {
    let server = TestServer::start();
    let token = server.admin_token();

    let resp = server
        .http()
        .post(format!("{}/licenses", server.api_url))
        .bearer_auth(&token)
        .json(&json!({
            "customer": "Seat Test",
            "days": 30,
            "features": [],
            "max_machines": 1,
        }))
        .send()
        .expect("create license");
    assert_eq!(resp.status().as_u16(), 201);
    let license_key = resp.json::<Value>().expect("license json")["license_key"]
        .as_str()
        .expect("license_key")
        .to_string();

    // Two clients that must look like two genuinely different machines.
    let make_client = |code: char| {
        LicenseClient::with_server(&server.public_key_pem, server.api_url.clone())
            .expect("LicenseClient")
            .with_machine_code_override(machine_code_for(code))
    };

    let client_a = make_client('a');
    let path_a = server._dir.path().join("license_a.json");
    let status = client_a.activate(&path_a, &license_key, Some("Machine A"));
    assert!(status.is_valid(), "A activate: {:?}", status);

    // The single seat is taken - B is rejected.
    let client_b = make_client('b');
    let path_b = server._dir.path().join("license_b.json");
    let status = client_b.activate(&path_b, &license_key, Some("Machine B"));
    assert!(!status.is_valid(), "B must be blocked while A holds the seat");

    // Backdate A's lease directly in the DB - simulates a machine that
    // activated and then went quiet past the lease window.
    let conn = rusqlite::Connection::open(server._dir.path().join("licenses.db")).expect("db");
    conn.busy_timeout(Duration::from_secs(5)).expect("busy timeout");
    let past = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
    let n = conn
        .execute(
            "UPDATE machine_activations SET lease_expires_at = ?1",
            rusqlite::params![past],
        )
        .expect("backdate lease");
    assert_eq!(n, 1);
    drop(conn);

    // The seat is free now, so B activates fine.
    let status = client_b.activate(&path_b, &license_key, Some("Machine B"));
    assert!(status.is_valid(), "B after A's lease expiry: {:?}", status);

    // A's record is retained as stale history in the admin view.
    let lic = server
        .http()
        .get(format!("{}/licenses/{}", server.api_url, license_key))
        .bearer_auth(&token)
        .send()
        .expect("get license")
        .json::<Value>()
        .expect("license summary");
    assert_eq!(lic["active_machine_count"], 1);
    assert_eq!(lic["total_machine_count"], 2);
    let machines = lic["machines"].as_array().expect("machines");
    assert_eq!(machines.len(), 2);
    let stale = machines
        .iter()
        .find(|m| m["friendly_name"] == "Machine A")
        .expect("Machine A retained");
    assert_eq!(stale["lease_active"], false);
    assert!(!stale["last_seen_at"].as_str().unwrap_or("").is_empty());
    let active = machines
        .iter()
        .find(|m| m["friendly_name"] == "Machine B")
        .expect("Machine B present");
    assert_eq!(active["lease_active"], true);
}

/// A machine whose lease lapsed (idle past the lease window, never removed by
/// an admin) renews through `/verify` as long as a seat is free. It must not
/// be reported as deactivated.
#[test]
fn test_lapsed_lease_renews_via_verify() {
    let server = TestServer::start();
    let token = server.admin_token();
    let license_key = server.create_license(&token, false);

    let license_path = server._dir.path().join("license.json");
    let client = LicenseClient::with_server(&server.public_key_pem, server.api_url.clone())
        .expect("LicenseClient")
        .with_machine_code_override(TEST_MACHINE_CODE);
    let status = client.activate(&license_path, &license_key, None);
    assert!(status.is_valid(), "activate: {:?}", status);

    let conn = rusqlite::Connection::open(server._dir.path().join("licenses.db")).expect("db");
    conn.busy_timeout(Duration::from_secs(5)).expect("busy timeout");
    let past = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
    let n = conn
        .execute(
            "UPDATE machine_activations SET lease_expires_at = ?1",
            rusqlite::params![past],
        )
        .expect("backdate lease");
    assert_eq!(n, 1);
    drop(conn);

    let status = client.verify_and_refresh(&license_path, &license_key, None);
    assert!(
        matches!(status, LicenseStatus::Valid { .. }),
        "lapsed lease must renew on verify, got: {:?}",
        status
    );
    assert!(
        status.lease_expires().expect("lease") > chrono::Utc::now(),
        "renewed lease must be in the future"
    );
    assert!(license_path.exists(), "cached license must survive renewal");

    // A machine an admin removed stays rejected.
    let resp = server
        .http()
        .delete(format!(
            "{}/licenses/{}/machines/{}",
            server.api_url, license_key, TEST_MACHINE_CODE
        ))
        .bearer_auth(&token)
        .send()
        .expect("remove machine");
    assert!(resp.status().is_success(), "remove: {}", resp.status());
    let status = client.verify_and_refresh(&license_path, &license_key, None);
    assert!(
        matches!(status, LicenseStatus::Deactivated),
        "removed machine must be deactivated, got: {:?}",
        status
    );
}

/// When the server is unreachable after the license has been cached locally,
/// [`LicenseClient::verify_and_refresh`] falls back to the cached file and
/// still returns `Valid`.
///
/// The temp dir is kept alive independently of the server so the cached file
/// survives the server being killed.
#[test]
fn test_fallback_to_cached_file() {
    let dir = tempfile::tempdir().expect("temp dir");

    let (private_key, public_key) = generate_keypair(2048).expect("keygen");
    let private_pem = private_key_to_pem(&private_key).expect("private pem");
    let public_pem = public_key_to_pem(&public_key).expect("public pem");

    let key_path = dir.path().join("private.pem");
    let db_path = dir.path().join("licenses.db");
    std::fs::write(&key_path, &private_pem).unwrap();

    let port = free_port();
    let api_url = format!("http://127.0.0.1:{}/api/v1", port);

    let mut child = Command::new(env!("CARGO_BIN_EXE_susi-server"))
        .arg("--private-key").arg(&key_path)
        .arg("--db").arg(&db_path)
        .arg("--listen").arg(format!("127.0.0.1:{}", port))
        .arg("--data-dir").arg(dir.path())
        .env("SUSI_SEED_ADMIN_PASSWORD", "changeme")
        .spawn()
        .unwrap();

    // Wait for ready.
    let http = Client::new();
    let base = format!("http://127.0.0.1:{}", port);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if Instant::now() > deadline { panic!("server timeout"); }
        if http.get(format!("{}/health", base)).send().is_ok() { break; }
        std::thread::sleep(Duration::from_millis(50));
    }

    // Set up admin and create a license.
    let resp = http.post(format!("{}/auth/login", api_url))
        .json(&json!({"username": "admin", "password": "changeme"}))
        .send().unwrap();
    let token = resp.json::<Value>().unwrap()["token"].as_str().unwrap().to_string();
    let resp = http.post(format!("{}/auth/change-password", api_url))
        .bearer_auth(&token)
        .json(&json!({"current_password": "changeme", "new_password": "testpassword1"}))
        .send().unwrap();
    let token = resp.json::<Value>().unwrap()["token"].as_str().unwrap().to_string();

    let resp = http.post(format!("{}/auth/setup-2fa", api_url))
        .bearer_auth(&token).send().unwrap();
    let secret_b32 = resp.json::<Value>().unwrap()["secret"].as_str().unwrap().to_string();
    let secret_bytes = Secret::Encoded(secret_b32).to_bytes().unwrap();
    let totp = TOTP::new(Algorithm::SHA1, 6, 1, 30, secret_bytes,
        Some("Susi License Server".into()), "admin".into()).unwrap();
    http.post(format!("{}/auth/verify-2fa", api_url))
        .bearer_auth(&token)
        .json(&json!({"totp_code": totp.generate_current().unwrap()}))
        .send().unwrap();

    let resp = http.post(format!("{}/licenses", api_url))
        .bearer_auth(&token)
        .json(&json!({"customer": "Corp", "days": 30, "require_signed_binary": false}))
        .send().unwrap();
    let license_key = resp.json::<Value>().unwrap()["license_key"]
        .as_str().unwrap().to_string();

    // Prime the on-disk cache.
    let license_path = dir.path().join("license.json");
    let client = LicenseClient::with_server(&public_pem, api_url.clone())
        .unwrap()
        .with_machine_code_override(TEST_MACHINE_CODE);
    let status = client.activate(&license_path, &license_key, None);
    assert!(status.is_valid(), "initial: {:?}", status);

    // Kill server - dir (and cached file) remain alive.
    child.kill().ok();
    child.wait().ok();

    // A second client aimed at the now-dead server must fall back to the file.
    let client2 = LicenseClient::with_server(&public_pem, api_url)
        .unwrap()
        .with_machine_code_override(TEST_MACHINE_CODE);
    let status = client2.verify_and_refresh(&license_path, &license_key, None);
    assert!(status.is_valid(), "fallback: expected Valid from cache, got: {:?}", status);
}

/// Verifies end-to-end handling of `require_signed_binary = true`.
///
/// The test creates a license with the flag set, activates it via HTTP, and
/// confirms:
///
/// 1. The signed payload returned by the server carries
///    `"require_signed_binary": true`.
/// 2. Local verification returns [`LicenseStatus::UnsignedBinary`] when the
///    test runner binary is not code-signed (the default in development), or
///    [`LicenseStatus::Valid`] when it is signed.
///
/// To exercise the `Valid` branch, sign the test binary before running:
/// - **Windows**: `.\scripts\sign-and-test.ps1`
/// - **macOS**: `codesign -s "Susi Test Code Signing" --force <test-binary>`
#[test]
fn test_require_signed_binary_enforcement() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use cert_helpers::{make_ca_and_leaf, CaAndLeaf};

    let machine_code = TEST_MACHINE_CODE;

    // Fail closed: a server with no trusted CA configured must refuse to
    // activate a license that demands a signed binary - never skip the check.
    let server = TestServer::start();
    let token = server.admin_token();
    let license_key = server.create_license(&token, true);
    let resp = server
        .http()
        .post(format!("{}/activate", server.api_url))
        .json(&json!({"license_key": license_key, "machine_code": machine_code}))
        .send()
        .expect("activate without CA");
    assert_eq!(
        resp.status().as_u16(),
        503,
        "activation without a trusted CA must fail closed: {}",
        resp.text().unwrap_or_default()
    );

    // With a trusted CA and a chain that terminates at it, activation
    // succeeds and the signed payload carries the flag.
    let CaAndLeaf { ca_pem, leaf_der } = make_ca_and_leaf();
    let server = TestServer::start_with_trusted_ca(&ca_pem);
    let token = server.admin_token();
    let license_key = server.create_license(&token, true);
    let resp = server
        .http()
        .post(format!("{}/activate", server.api_url))
        .json(&json!({
            "license_key": license_key,
            "machine_code": machine_code,
            "signing_cert_chain": [STANDARD.encode(&leaf_der)],
        }))
        .send()
        .expect("activate");
    assert!(
        resp.status().is_success(),
        "activate failed: {}",
        resp.text().unwrap_or_default()
    );

    let signed: susi_core::SignedLicense = resp.json().expect("signed license json");

    // The payload (before local check) must carry the flag.
    let payload: Value =
        serde_json::from_str(&signed.license_data).expect("payload json");
    assert_eq!(
        payload["require_signed_binary"], true,
        "server payload must carry require_signed_binary=true"
    );

    // Local verification result depends on whether the test binary is signed.
    let client = LicenseClient::new(&server.public_key_pem)
        .expect("LicenseClient")
        .with_machine_code_override(TEST_MACHINE_CODE);
    let status = client.verify_signed(&signed);

    if binary_signing::is_binary_signed() {
        assert!(
            matches!(status, LicenseStatus::Valid { .. }),
            "signed binary: expected Valid, got: {:?}",
            status
        );
    } else {
        assert!(
            matches!(status, LicenseStatus::UnsignedBinary),
            "unsigned binary: expected UnsignedBinary, got: {:?}",
            status
        );
    }
}

/// The `require_signed_binary` field is persisted in the database and exposed
/// correctly in the admin `GET /licenses/{key}` response.
#[test]
fn test_require_signed_binary_in_api_response() {
    let server = TestServer::start();
    let token = server.admin_token();
    let key_true = server.create_license(&token, true);
    let key_false = server.create_license(&token, false);

    let http = server.http();

    let body: Value = http
        .get(format!("{}/licenses/{}", server.api_url, key_true))
        .bearer_auth(&token)
        .send().unwrap()
        .json().unwrap();
    assert_eq!(body["require_signed_binary"], true);

    let body: Value = http
        .get(format!("{}/licenses/{}", server.api_url, key_false))
        .bearer_auth(&token)
        .send().unwrap()
        .json().unwrap();
    assert_eq!(body["require_signed_binary"], false);
}

/// Lease duration and grace period can be changed via `PUT /licenses/{key}`,
/// and the next activation carries the new values.
#[test]
fn test_update_lease_settings() {
    let server = TestServer::start();
    let token = server.admin_token();
    let key = server.create_license(&token, false);
    let http = server.http();

    let body: Value = http
        .put(format!("{}/licenses/{}", server.api_url, key))
        .bearer_auth(&token)
        .json(&json!({"lease_duration_hours": 720, "lease_grace_hours": 48}))
        .send().unwrap()
        .json().unwrap();
    assert_eq!(body["lease_duration_hours"], 720);
    assert_eq!(body["lease_grace_hours"], 48);

    let signed: susi_core::SignedLicense = http
        .post(format!("{}/activate", server.api_url))
        .json(&json!({"license_key": key, "machine_code": TEST_MACHINE_CODE}))
        .send().unwrap()
        .json().unwrap();
    let payload: susi_core::LicensePayload = serde_json::from_str(&signed.license_data).unwrap();
    assert_eq!(payload.lease_grace_period, Some(48));
    let lease = payload.lease_expires.expect("lease set");
    let hours = (lease - chrono::Utc::now()).num_hours();
    assert!((719..=720).contains(&hours), "lease should be ~720 h, got {}", hours);

    // Other fields are left alone when omitted; 0 disables the lease.
    let body: Value = http
        .put(format!("{}/licenses/{}", server.api_url, key))
        .bearer_auth(&token)
        .json(&json!({"lease_duration_hours": 0}))
        .send().unwrap()
        .json().unwrap();
    assert_eq!(body["lease_duration_hours"], 0);
    assert_eq!(body["lease_grace_hours"], 48);

    let signed: susi_core::SignedLicense = http
        .post(format!("{}/activate", server.api_url))
        .json(&json!({"license_key": key, "machine_code": TEST_MACHINE_CODE}))
        .send().unwrap()
        .json().unwrap();
    let payload: susi_core::LicensePayload = serde_json::from_str(&signed.license_data).unwrap();
    assert!(payload.lease_expires.is_none(), "lease must be disabled");
}

/// `require_signed_binary` can be toggled via `PUT /licenses/{key}`.
///
/// After updating a license from `true` to `false`, the next activation must
/// return a signed payload with the flag cleared, and local verification must
/// succeed regardless of whether the binary is signed.
#[test]
fn test_update_require_signed_binary() {
    let server = TestServer::start();
    let token = server.admin_token();
    let key = server.create_license(&token, true);

    let http = server.http();

    // Flip to false via PUT.
    let body: Value = http
        .put(format!("{}/licenses/{}", server.api_url, key))
        .bearer_auth(&token)
        .json(&json!({"require_signed_binary": false}))
        .send().unwrap()
        .json().unwrap();
    assert_eq!(body["require_signed_binary"], false, "API response must reflect update");

    // Re-activate and inspect the fresh payload.
    let machine_code = TEST_MACHINE_CODE;
    let signed: susi_core::SignedLicense = http
        .post(format!("{}/activate", server.api_url))
        .json(&json!({"license_key": key, "machine_code": machine_code}))
        .send().unwrap()
        .json().unwrap();

    let payload: Value = serde_json::from_str(&signed.license_data).unwrap();
    assert_eq!(
        payload["require_signed_binary"], false,
        "updated payload must carry require_signed_binary=false"
    );

    // Local check: unsigned binary is now accepted.
    let client = LicenseClient::new(&server.public_key_pem)
        .unwrap()
        .with_machine_code_override(TEST_MACHINE_CODE);
    let status = client.verify_signed(&signed);
    assert!(status.is_valid(), "expected Valid after update, got: {:?}", status);
}

// ---------------------------------------------------------------------------
// CA pinning integration test
// ---------------------------------------------------------------------------

/// Helpers for building synthetic DER certificate chains without needing a real
/// signed binary.  Uses `rcgen` to create a CA cert and a leaf cert signed by it.
mod cert_helpers {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, KeyPair,
    };

    pub struct CaAndLeaf {
        pub ca_pem: String,
        pub leaf_der: Vec<u8>,
    }

    pub fn make_ca_and_leaf() -> CaAndLeaf {
        // CA certificate (self-signed)
        let mut ca_params = CertificateParams::new(vec![]).unwrap();
        ca_params.distinguished_name.push(DnType::CommonName, "Test CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        // Leaf certificate signed by the CA
        let mut leaf_params = CertificateParams::new(vec![]).unwrap();
        leaf_params.distinguished_name.push(DnType::CommonName, "Test Leaf");
        leaf_params.is_ca = IsCa::NoCa;
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        CaAndLeaf {
            ca_pem: ca_cert.pem(),
            leaf_der: leaf_cert.der().to_vec(),
        }
    }

    /// A self-signed cert that is NOT signed by the test CA.
    pub fn make_unrelated_cert_der() -> Vec<u8> {
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.distinguished_name.push(DnType::CommonName, "Attacker CA");
        let key = KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    }
}

impl TestServer {
    /// Start a server configured with `--trusted-signing-ca <ca_pem>`.
    fn start_with_trusted_ca(ca_pem: &str) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");

        let (private_key, public_key) = generate_keypair(2048).expect("keygen");
        let private_pem = private_key_to_pem(&private_key).expect("private pem");
        let public_pem = public_key_to_pem(&public_key).expect("public pem");

        let key_path = dir.path().join("private.pem");
        let db_path  = dir.path().join("licenses.db");
        let ca_path  = dir.path().join("trusted_ca.pem");
        std::fs::write(&key_path, &private_pem).expect("write key");
        std::fs::write(&ca_path, ca_pem).expect("write ca pem");

        let port = free_port();
        let url = format!("http://127.0.0.1:{}", port);
        let api_url = format!("{}/api/v1", url);

        let child = Command::new(env!("CARGO_BIN_EXE_susi-server"))
            .arg("--private-key").arg(&key_path)
            .arg("--db").arg(&db_path)
            .arg("--listen").arg(format!("127.0.0.1:{}", port))
            .arg("--data-dir").arg(dir.path())
            .arg("--trusted-signing-ca").arg(&ca_path)
            .env("SUSI_SEED_ADMIN_PASSWORD", "changeme")
            .spawn()
            .expect("spawn susi-server");

        let server = TestServer {
            child, url: url.clone(), api_url, public_key_pem: public_pem, _dir: dir,
        };
        server.wait_ready();
        server
    }
}

/// Verifies server-side CA pinning enforcement:
///
/// 1. No chain provided → 403
/// 2. Chain from an unrelated self-signed cert → 403
/// 3. Leaf cert signed by the trusted CA → 200
///
/// The test uses synthetically generated DER certificates (via `rcgen`) so it
/// works without a real code-signed binary.
#[test]
fn test_ca_pinning_enforcement() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use cert_helpers::{make_ca_and_leaf, make_unrelated_cert_der};

    let CaAndLeaf { ca_pem, leaf_der } = make_ca_and_leaf();
    use cert_helpers::CaAndLeaf;

    let attacker_der = make_unrelated_cert_der();

    let server = TestServer::start_with_trusted_ca(&ca_pem);
    let token = server.admin_token();
    let license_key = server.create_license(&token, true);
    let machine_code = TEST_MACHINE_CODE;

    let http = server.http();
    let activate_url = format!("{}/activate", server.api_url);

    // Case 1: no chain → 403
    let resp = http.post(&activate_url)
        .json(&serde_json::json!({
            "license_key": license_key,
            "machine_code": machine_code,
        }))
        .send()
        .expect("request");
    assert_eq!(resp.status().as_u16(), 403, "request without chain should be rejected");
    let body = resp.text().unwrap_or_default();
    assert!(body.contains("certificate chain required"), "got: {}", body);

    // Case 2: unrelated self-signed cert → 403
    let resp = http.post(&activate_url)
        .json(&serde_json::json!({
            "license_key": license_key,
            "machine_code": machine_code,
            "signing_cert_chain": [STANDARD.encode(&attacker_der)],
        }))
        .send()
        .expect("request");
    assert_eq!(resp.status().as_u16(), 403, "attacker cert should be rejected");
    let body = resp.text().unwrap_or_default();
    assert!(body.contains("trusted CA"), "got: {}", body);

    // Case 3: leaf signed by the trusted CA → 200
    let resp = http.post(&activate_url)
        .json(&serde_json::json!({
            "license_key": license_key,
            "machine_code": machine_code,
            "signing_cert_chain": [STANDARD.encode(&leaf_der)],
        }))
        .send()
        .expect("request");
    assert_eq!(
        resp.status().as_u16(), 200,
        "valid chain should be accepted: {}",
        resp.text().unwrap_or_default()
    );
}

// ---------------------------------------------------------------------------
// C++ client integration test
// ---------------------------------------------------------------------------

/// Runs the C++ `PackageTest` binary against a live server and verifies the
/// activate → offline-fallback round-trip from the C++ client's perspective.
///
/// # Skipping vs failing
///
/// - `conan` **not installed**: test is `ignored`.
/// - `conan` **installed** but C++ build failed: test **fails** with the
///   build error from `build.rs` (see `cargo:warning` output for details).
/// - C++ build **succeeded**: test runs normally.
///
/// Run `cargo build` with conan available to enable this test:
/// ```text
/// cargo test --test integration test_cpp_client_against_server -- --ignored
/// ```
/// or simply run the full suite (ignored tests are included with `--include-ignored`):
/// ```text
/// cargo test --test integration -- --include-ignored
/// ```
#[cfg_attr(not(susi_conan_available), ignore = "conan not installed")]
#[test]
fn test_cpp_client_against_server() {
    #[cfg(not(susi_cpp_built))]
    panic!(
        "conan is installed but C++ build failed: {}",
        option_env!("SUSI_CPP_BUILD_ERROR").unwrap_or("unknown reason - check cargo:warning output")
    );

    #[cfg(susi_cpp_built)]
    {
        let cpp_bin = env!("SUSI_CPP_TEST_BIN");

        let server = TestServer::start();
        let token = server.admin_token();

        // Create a license with require_signed_binary=false so the C++ test binary
        // (which is not code-signed in CI) can verify it successfully.
        let license_key = server.create_license(&token, false);

        // Write the public key to a temp file so the C++ binary can load it.
        let pub_key_path = server._dir.path().join("public.pem");
        std::fs::write(&pub_key_path, &server.public_key_pem).expect("write public key");

        let output = Command::new(cpp_bin)
            .arg("--server-url").arg(&server.api_url)
            .arg("--public-key-file").arg(&pub_key_path)
            .arg("--license-key").arg(&license_key)
            .output()
            .expect("spawn C++ test binary");

        // Always print what the binary wrote so failures are diagnosable.
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stdout.is_empty() { print!("{}", stdout); }
        if !stderr.is_empty() { eprint!("{}", stderr); }

        assert!(
            output.status.success(),
            "C++ PackageTest exited with {:?}",
            output.status.code()
        );
    }
}

// ---------------------------------------------------------------------------
// Admin invite flow
// ---------------------------------------------------------------------------

/// Admin-created user with an explicit `password` field (manual fallback):
/// account works immediately, no invitation is sent.
#[test]
fn test_create_user_with_explicit_password_skips_invite() {
    let server = TestServer::start();
    let token = server.admin_token();

    let resp = server
        .http()
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&token)
        .json(&json!({
            "username": "manual_alice",
            "email": "manual_alice@example.com",
            "role": "user",
            "password": "manualpw123",
        }))
        .send()
        .expect("create user");
    assert!(resp.status().is_success(), "create user: {}", resp.text().unwrap_or_default());
    let body = resp.json::<Value>().expect("create user json");
    assert_eq!(body["invitation_sent"], json!(false));

    // The user can immediately log in with that password.
    let resp = server
        .http()
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "manual_alice", "password": "manualpw123"}))
        .send()
        .expect("login");
    assert!(resp.status().is_success(), "login: {}", resp.text().unwrap_or_default());

    // The email address works as the login identifier too, resolving to the
    // same account.
    let resp = server
        .http()
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "manual_alice@example.com", "password": "manualpw123"}))
        .send()
        .expect("login by email");
    assert!(resp.status().is_success(), "login by email: {}", resp.text().unwrap_or_default());
    let body = resp.json::<Value>().expect("login json");
    assert_eq!(body["username"], json!("manual_alice"));

    // A second account with the same email (any case) is rejected, naming the
    // existing account - duplicate addresses used to create double accounts.
    let resp = server
        .http()
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&token)
        .json(&json!({
            "username": "manual_alice_two",
            "email": "Manual_Alice@Example.com",
            "role": "user",
            "password": "anotherpw123",
        }))
        .send()
        .expect("duplicate email create");
    assert_eq!(resp.status().as_u16(), 409, "duplicate email must 409");
    let body = resp.json::<Value>().expect("conflict json");
    assert!(
        body["error"].as_str().unwrap_or("").contains("manual_alice"),
        "conflict error should name the existing account: {}",
        body
    );
}

/// Self-serve account settings: rename with uniqueness guard and fresh-JWT
/// handover, email change with the one-account-per-address rule, and the
/// reset-password token guard.
#[test]
fn test_account_self_service_settings() {
    let server = TestServer::start();
    let admin = server.admin_token();

    for (name, email) in [
        ("selfserve_bob", "selfserve_bob@example.com"),
        ("selfserve_carol", "selfserve_carol@example.com"),
    ] {
        let resp = server
            .http()
            .post(format!("{}/auth/users", server.api_url))
            .bearer_auth(&admin)
            .json(&json!({"username": name, "email": email, "role": "user", "password": "userpw12345"}))
            .send()
            .expect("create user");
        assert!(resp.status().is_success(), "create {}: {}", name, resp.text().unwrap_or_default());
    }

    let resp = server
        .http()
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "selfserve_bob", "password": "userpw12345"}))
        .send()
        .expect("login");
    assert!(resp.status().is_success(), "login: {}", resp.text().unwrap_or_default());
    let bob_token = resp.json::<Value>().expect("login json")["token"]
        .as_str()
        .expect("token")
        .to_string();

    // Renaming to a taken username is rejected.
    let resp = server
        .http()
        .put(format!("{}/auth/me/username", server.api_url))
        .bearer_auth(&bob_token)
        .json(&json!({"new_username": "selfserve_carol"}))
        .send()
        .expect("rename conflict");
    assert_eq!(resp.status().as_u16(), 409, "taken username must 409");

    // Renaming to a free name succeeds and hands back a JWT bound to it.
    let resp = server
        .http()
        .put(format!("{}/auth/me/username", server.api_url))
        .bearer_auth(&bob_token)
        .json(&json!({"new_username": "selfserve_bob2"}))
        .send()
        .expect("rename");
    assert!(resp.status().is_success(), "rename: {}", resp.text().unwrap_or_default());
    let body = resp.json::<Value>().expect("rename json");
    assert_eq!(body["username"], json!("selfserve_bob2"));
    let fresh_token = body["token"].as_str().expect("fresh token").to_string();

    let resp = server
        .http()
        .get(format!("{}/auth/status", server.api_url))
        .bearer_auth(&fresh_token)
        .send()
        .expect("status");
    assert!(resp.status().is_success());
    assert_eq!(resp.json::<Value>().expect("status json")["username"], json!("selfserve_bob2"));

    // The old name no longer logs in; the new one does, same password.
    let resp = server
        .http()
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "selfserve_bob", "password": "userpw12345"}))
        .send()
        .expect("old-name login");
    assert_eq!(resp.status().as_u16(), 401, "old username must be gone");
    let resp = server
        .http()
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "selfserve_bob2", "password": "userpw12345"}))
        .send()
        .expect("new-name login");
    assert!(resp.status().is_success(), "new-name login: {}", resp.text().unwrap_or_default());
    assert_eq!(resp.json::<Value>().expect("login json")["username"], json!("selfserve_bob2"));

    // Email change: taking another account's address is rejected, keeping
    // (re-saving) your own is fine.
    let resp = server
        .http()
        .put(format!("{}/auth/me/email", server.api_url))
        .bearer_auth(&fresh_token)
        .json(&json!({"email": "selfserve_carol@example.com"}))
        .send()
        .expect("email conflict");
    assert_eq!(resp.status().as_u16(), 409, "taken email must 409");
    let resp = server
        .http()
        .put(format!("{}/auth/me/email", server.api_url))
        .bearer_auth(&fresh_token)
        .json(&json!({"email": "selfserve_bob@example.com"}))
        .send()
        .expect("email keep");
    assert!(resp.status().is_success(), "own email re-save: {}", resp.text().unwrap_or_default());

    // Reset-password guard is unchanged: an unknown token is rejected and
    // never returns a session.
    let resp = server
        .http()
        .post(format!("{}/auth/reset-password", server.api_url))
        .json(&json!({"token": "deadbeefdeadbeef", "new_password": "whatever123"}))
        .send()
        .expect("bogus reset");
    assert_eq!(resp.status().as_u16(), 401, "bogus reset token must 401");
}

/// Without SMTP configured, asking for the invite path (no password) returns
/// 503 with a clear hint rather than silently creating an unreachable user.
#[test]
fn test_create_user_without_password_requires_smtp() {
    let server = TestServer::start();
    let token = server.admin_token();

    let resp = server
        .http()
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&token)
        .json(&json!({
            "username": "invite_bob",
            "email": "invite_bob@example.com",
            "role": "user",
        }))
        .send()
        .expect("create user");
    assert_eq!(resp.status().as_u16(), 503);
    let body = resp.json::<Value>().expect("error json");
    assert!(
        body["error"].as_str().unwrap_or("").contains("Email is not configured"),
        "unexpected error: {}",
        body
    );

    // Verify no user row was created.
    let users = server
        .http()
        .get(format!("{}/auth/users", server.api_url))
        .bearer_auth(&token)
        .send()
        .expect("list users")
        .json::<Value>()
        .expect("users json");
    let arr = users.as_array().expect("users is array");
    assert!(!arr.iter().any(|u| u["username"] == "invite_bob"));
}

/// Resending an invitation when SMTP isn't configured surfaces the same 503.
#[test]
fn test_resend_invitation_requires_smtp() {
    let server = TestServer::start();
    let token = server.admin_token();

    server
        .http()
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&token)
        .json(&json!({
            "username": "manual_carol",
            "email": "manual_carol@example.com",
            "role": "user",
            "password": "manualpw123",
        }))
        .send()
        .expect("create user")
        .error_for_status()
        .expect("create user ok");

    let resp = server
        .http()
        .post(format!("{}/auth/users/manual_carol/resend-invitation", server.api_url))
        .bearer_auth(&token)
        .send()
        .expect("resend");
    assert_eq!(resp.status().as_u16(), 503);
}

/// End-to-end: a second product gets its own docs, reuses a version tag the
/// default product also uses, and the two stay isolated. Exercises the products
/// CRUD, the product-scoped doc routes, and the legacy (default-product) routes.
#[test]
fn test_product_scoped_docs_flow() {
    let server = TestServer::start();
    let token = server.admin_token();
    let http = server.http();

    // The default product is seeded and listed.
    let resp = http
        .get(format!("{}/products", server.api_url))
        .send()
        .expect("list products");
    assert_eq!(resp.status().as_u16(), 200);
    let body = resp.json::<Value>().expect("products json");
    let slugs: Vec<&str> = body["products"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["slug"].as_str().unwrap())
        .collect();
    assert!(slugs.contains(&"fusionhub"), "default product must be seeded");

    // Create a second product.
    let resp = http
        .post(format!("{}/products", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "slug": "lpvr", "name": "LPVR" }))
        .send()
        .expect("create product");
    assert_eq!(resp.status().as_u16(), 200, "create product: {}", resp.text().unwrap_or_default());

    // Author a page under lpvr / v1.0 via the product-scoped route.
    let resp = http
        .put(format!("{}/products/lpvr/docs/v1.0/pages/intro", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "LPVR Intro", "body_md": "# Hello LPVR" }))
        .send()
        .expect("upsert lpvr page");
    assert_eq!(resp.status().as_u16(), 200, "upsert: {}", resp.text().unwrap_or_default());

    // It shows up in lpvr's releases and reads back.
    let resp = http
        .get(format!("{}/products/lpvr/docs/releases", server.api_url))
        .send()
        .expect("lpvr releases");
    let body = resp.json::<Value>().expect("json");
    let tags: Vec<&str> = body["releases"].as_array().unwrap().iter()
        .map(|r| r["tag"].as_str().unwrap()).collect();
    assert_eq!(tags, vec!["v1.0"]);

    let resp = http
        .get(format!("{}/products/lpvr/docs/v1.0/pages/intro", server.api_url))
        .send()
        .expect("lpvr page");
    assert_eq!(resp.json::<Value>().unwrap()["body_md"].as_str().unwrap(), "# Hello LPVR");

    // The default product has NO docs yet - isolation holds on both the
    // product-scoped and the legacy routes.
    for url in [
        format!("{}/products/fusionhub/docs/releases", server.api_url),
        format!("{}/docs/releases", server.api_url),
    ] {
        let resp = http.get(&url).send().expect("fusionhub releases");
        let body = resp.json::<Value>().expect("json");
        assert!(body["releases"].as_array().unwrap().is_empty(), "{} must be empty", url);
    }

    // Reuse the same tag under the default product via the legacy route - the
    // composite (product, tag) key allows it, and the two pages are distinct.
    let resp = http
        .put(format!("{}/docs/v1.0/pages/intro", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "FH Intro", "body_md": "# Hello FusionHub" }))
        .send()
        .expect("upsert fusionhub page");
    assert_eq!(resp.status().as_u16(), 200, "legacy upsert: {}", resp.text().unwrap_or_default());

    let fh = http.get(format!("{}/docs/v1.0/pages/intro", server.api_url))
        .send().expect("fh page").json::<Value>().unwrap();
    let lpvr = http.get(format!("{}/products/lpvr/docs/v1.0/pages/intro", server.api_url))
        .send().expect("lpvr page").json::<Value>().unwrap();
    assert_eq!(fh["body_md"].as_str().unwrap(), "# Hello FusionHub");
    assert_eq!(lpvr["body_md"].as_str().unwrap(), "# Hello LPVR");

    // A product that still owns a release cannot be deleted.
    let resp = http
        .delete(format!("{}/products/lpvr", server.api_url))
        .bearer_auth(&token)
        .send()
        .expect("delete product");
    assert_eq!(resp.status().as_u16(), 409, "product with releases must not delete");
}

/// The feature catalog is seeded with the defaults, and admins can add, edit
/// and remove entries; a removal does not strip the feature from licenses.
#[test]
fn test_feature_catalog_crud() {
    let server = TestServer::start();
    let token = server.admin_token();
    let http = server.http();
    let url = format!("{}/features", server.api_url);
    let ids = || -> Vec<String> {
        http.get(&url).send().expect("list features").json::<Value>().unwrap()
            .as_array().unwrap().iter().map(|f| f["id"].as_str().unwrap().to_string()).collect()
    };

    assert_eq!(ids(), ["imu_optical_fusion", "vehicular_fusion", "differential_imu_fusion", "varjo_hmd"]);

    // Writes are admin-only.
    let resp = http.post(&url).json(&json!({ "id": "robotics", "label": "Robotics" })).send().unwrap();
    assert_eq!(resp.status().as_u16(), 401);

    let resp = http.post(&url).bearer_auth(&token)
        .json(&json!({ "id": "robotics", "label": "Robotics", "description": "Robot arm nodes" }))
        .send().unwrap();
    assert_eq!(resp.status().as_u16(), 200, "create: {}", resp.text().unwrap_or_default());
    assert_eq!(ids().last().unwrap(), "robotics");

    for (body, status) in [
        (json!({ "id": "robotics", "label": "Again" }), 409),
        (json!({ "id": "Bad Id", "label": "Bad" }), 400),
        (json!({ "id": "no_label", "label": " " }), 400),
    ] {
        let resp = http.post(&url).bearer_auth(&token).json(&body).send().unwrap();
        assert_eq!(resp.status().as_u16(), status, "{}", body);
    }

    let resp = http.put(format!("{}/robotics", url)).bearer_auth(&token)
        .json(&json!({ "label": "Robotics Suite", "description": "LeRobot" }))
        .send().unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let list = http.get(&url).send().unwrap().json::<Value>().unwrap();
    let robotics = list.as_array().unwrap().iter().find(|f| f["id"] == "robotics").unwrap();
    assert_eq!(robotics["label"], "Robotics Suite");
    assert_eq!(robotics["description"], "LeRobot");

    let resp = http.put(format!("{}/missing", url)).bearer_auth(&token)
        .json(&json!({ "label": "X" })).send().unwrap();
    assert_eq!(resp.status().as_u16(), 404);

    // A license keeps a feature after it leaves the catalog.
    let resp = http.post(format!("{}/licenses", server.api_url)).bearer_auth(&token)
        .json(&json!({ "customer": "Robo Corp", "days": 30, "features": ["robotics"] }))
        .send().unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let key = resp.json::<Value>().unwrap()["license_key"].as_str().unwrap().to_string();

    for (id, status) in [("robotics", 200), ("robotics", 404), ("varjo_hmd", 200)] {
        let resp = http.delete(format!("{}/{}", url, id)).bearer_auth(&token).send().unwrap();
        assert_eq!(resp.status().as_u16(), status, "delete {}", id);
    }
    assert_eq!(ids(), ["imu_optical_fusion", "vehicular_fusion", "differential_imu_fusion"]);

    let lic = http.get(format!("{}/licenses/{}", server.api_url, key)).bearer_auth(&token)
        .send().unwrap().json::<Value>().unwrap();
    assert_eq!(lic["features"], json!(["robotics"]));
}

/// A product-docs page saved with hidden=true is a draft: admin-only through
/// the API and the SSR path, absent from the sitemap and llms-full, carried
/// into a new release as a draft, and public once saved with hidden=false.
#[test]
fn test_doc_page_drafts() {
    let server = TestServer::start();
    let token = server.admin_token();
    let http = server.http();
    let put = |tag: &str, slug: &str, body: Value| {
        let resp = http.put(format!("{}/docs/{}/pages/{}", server.api_url, tag, slug))
            .bearer_auth(&token).json(&body).send().expect("put page");
        assert_eq!(resp.status().as_u16(), 200, "put {}/{}: {}", tag, slug, resp.text().unwrap_or_default());
    };
    put("v1.0", "intro", json!({ "title": "Intro", "body_md": "# Intro\n\nPublic intro." }));
    put("v1.0", "wip", json!({ "title": "Wip", "body_md": "# Wip\n\nSecret draft.", "hidden": true }));

    // Anonymous readers never see the draft; an admin sees it flagged.
    let list = http.get(format!("{}/docs/v1.0/pages", server.api_url)).send().expect("anon list").json::<Value>().unwrap();
    let slugs: Vec<&str> = list["pages"].as_array().unwrap().iter().map(|p| p["slug"].as_str().unwrap()).collect();
    assert!(slugs.contains(&"intro") && !slugs.contains(&"wip"), "anon list: {:?}", slugs);
    assert_eq!(http.get(format!("{}/docs/v1.0/pages/wip", server.api_url)).send().expect("anon get").status().as_u16(), 404);
    let list = http.get(format!("{}/docs/v1.0/pages", server.api_url)).bearer_auth(&token)
        .send().expect("admin list").json::<Value>().unwrap();
    let wip = list["pages"].as_array().unwrap().iter().find(|p| p["slug"] == "wip").expect("admin sees draft");
    assert_eq!(wip["hidden"], json!(true));
    let page = http.get(format!("{}/docs/v1.0/pages/wip", server.api_url)).bearer_auth(&token)
        .send().expect("admin get").json::<Value>().unwrap();
    assert_eq!(page["hidden"], json!(true));
    assert_eq!(page["body_md"], json!("# Wip\n\nSecret draft."));

    // Editing the draft without the flag keeps it a draft.
    put("v1.0", "wip", json!({ "title": "Wip", "body_md": "# Wip\n\nStill secret." }));
    let page = http.get(format!("{}/docs/v1.0/pages/wip", server.api_url)).bearer_auth(&token)
        .send().expect("admin get").json::<Value>().unwrap();
    assert_eq!(page["hidden"], json!(true), "an omitted flag must not publish");

    // A new release inherits the user pages, draft state included.
    put("v2.0", "other", json!({ "title": "Other", "body_md": "# Other\n\nv2 only." }));
    let page = http.get(format!("{}/docs/v2.0/pages/wip", server.api_url)).bearer_auth(&token)
        .send().expect("carried draft").json::<Value>().unwrap();
    assert_eq!(page["hidden"], json!(true), "a carried-over draft stays a draft");

    // The SSR path serves the draft as a noindex shell that still boots the
    // viewer, so an admin lands in it; the public page renders normally.
    let resp = http.get(format!("{}/docs/wip", server.url)).send().expect("ssr draft");
    assert_eq!(resp.status().as_u16(), 404);
    let html = resp.text().unwrap();
    assert!(html.contains("noindex") && html.contains("window.__SSR") && !html.contains("Secret draft"), "{}", html);
    let html = http.get(format!("{}/docs/intro", server.url)).send().expect("ssr public").text().unwrap();
    assert!(html.contains("Public intro."));

    // Neither the docs sitemap nor llms-full carries the draft.
    let xml = http.get(format!("{}/sitemap.xml", server.url)).send().unwrap().text().unwrap();
    assert!(xml.contains("/docs/intro") && !xml.contains("/docs/wip"), "{}", xml);
    let full = http.get(format!("{}/llms-full.txt", server.url)).send().unwrap().text().unwrap();
    assert!(full.contains("v2 only.") && !full.contains("Still secret."), "{}", full);

    // Publishing makes it public everywhere.
    put("v2.0", "wip", json!({ "title": "Wip", "body_md": "# Wip\n\nNow public.", "hidden": false }));
    let page = http.get(format!("{}/docs/v2.0/pages/wip", server.api_url)).send().expect("anon get").json::<Value>().unwrap();
    assert_eq!(page["hidden"], json!(false));
    let resp = http.get(format!("{}/docs/wip", server.url)).send().expect("ssr published");
    assert_eq!(resp.status().as_u16(), 200);
    let xml = http.get(format!("{}/sitemap.xml", server.url)).send().unwrap().text().unwrap();
    assert!(xml.contains("/docs/wip"), "{}", xml);
}

/// SEO surface for docs: server-rendered pages at path URLs, the docs sitemap
/// on the docs host, the llms.txt documentation section, and llms-full.txt.
#[test]
fn test_docs_seo_ssr_and_indexes() {
    let server = TestServer::start();
    let token = server.admin_token();
    let http = server.http();

    // Two releases: v1.0 (older) and v2.0 (latest). "guide" exists in both,
    // "old-only" only in v1.0.
    for (tag, slug, title, body) in [
        ("v1.0", "guide", "Guide", "# Guide\n[TOC]\n\nOld body."),
        ("v1.0", "old-only", "Old Only", "# Old Only\n\nGone in v2."),
        ("v2.0", "guide", "Guide", "# Guide\n[TOC]\n\nNew body. ![](shot.png) See [other](other-page)."),
    ] {
        let resp = http
            .put(format!("{}/docs/{}/pages/{}", server.api_url, tag, slug))
            .bearer_auth(&token)
            .json(&json!({ "title": title, "body_md": body }))
            .send()
            .expect("upsert page");
        assert_eq!(resp.status().as_u16(), 200, "upsert: {}", resp.text().unwrap_or_default());
    }

    // Creating v2.0 seeded it with v1.0's user pages; drop the copied
    // "old-only" so the latest release genuinely lacks it.
    let resp = http
        .delete(format!("{}/docs/v2.0/pages/old-only", server.api_url))
        .bearer_auth(&token)
        .send()
        .expect("delete seeded page");
    assert_eq!(resp.status().as_u16(), 200, "delete: {}", resp.text().unwrap_or_default());

    // SSR at the latest-release URL: rendered content, canonical, SPA boot
    // object; [TOC] stripped, relative targets rewritten.
    let resp = http.get(format!("{}/docs/guide", server.url)).send().expect("ssr latest");
    assert_eq!(resp.status().as_u16(), 200);
    let body = resp.text().unwrap();
    assert!(body.contains("New body."), "SSR must serve the latest release");
    assert!(body.contains("<link rel=\"canonical\" href=\"https://susi.lp-research.com/docs/guide\">"));
    assert!(body.contains("Guide - FusionHub Documentation</title>"));
    assert!(body.contains("window.__SSR="));
    assert!(!body.contains("<p>[TOC]</p>"), "[TOC] must be stripped from SSR content");
    assert!(body.contains("/api/v1/docs/v2.0/assets/shot.png"));
    assert!(body.contains("href=\"/docs/other-page\""));

    // A cross-page section link "/docs/{slug}/{heading-id}" serves the page
    // from the latest release and hands the anchor to the viewer.
    let resp = http.get(format!("{}/docs/guide/new-body", server.url)).send().expect("ssr section link");
    assert_eq!(resp.status().as_u16(), 200);
    let body = resp.text().unwrap();
    assert!(body.contains("New body.") && body.contains("\"anchor\":\"new-body\""), "{}", body);
    assert!(body.contains("<link rel=\"canonical\" href=\"https://susi.lp-research.com/docs/guide\">"));

    // A pinned release canonicalizes to the latest form when the page exists
    // there, and to itself when it does not.
    let body = http.get(format!("{}/docs/v1.0/guide", server.url)).send().unwrap().text().unwrap();
    assert!(body.contains("Old body."));
    assert!(body.contains("canonical\" href=\"https://susi.lp-research.com/docs/guide\""));
    let resp = http.get(format!("{}/docs/v1.0/old-only", server.url)).send().unwrap();
    let status = resp.status().as_u16();
    let body = resp.text().unwrap();
    let head_snippet: String = body.chars().take(600).collect();
    assert!(
        body.contains("canonical\" href=\"https://susi.lp-research.com/docs/v1.0/old-only\""),
        "status {} head: {}", status, head_snippet,
    );

    // Unknown slug is a 404 carrying the shell so the SPA still boots.
    let resp = http.get(format!("{}/docs/nope", server.url)).send().unwrap();
    assert_eq!(resp.status().as_u16(), 404);

    // Non-marketing host serves the docs sitemap, latest release only.
    let xml = http.get(format!("{}/sitemap.xml", server.url)).send().unwrap().text().unwrap();
    assert!(xml.contains("<loc>https://susi.lp-research.com/docs/guide</loc>"));
    assert!(!xml.contains("old-only"), "sitemap must only list the latest release");
    let robots = http.get(format!("{}/robots.txt", server.url)).send().unwrap().text().unwrap();
    assert!(robots.contains("Sitemap: https://susi.lp-research.com/sitemap.xml"));

    // llms.txt gains the documentation section; llms-full.txt carries the
    // full latest-release markdown.
    let llms = http.get(format!("{}/llms.txt", server.url)).send().unwrap().text().unwrap();
    assert!(llms.contains("## FusionHub Documentation"));
    assert!(llms.contains("https://susi.lp-research.com/docs/guide"));
    let full = http.get(format!("{}/llms-full.txt", server.url)).send().unwrap().text().unwrap();
    assert!(full.contains("New body."));
    assert!(!full.contains("Gone in v2."), "llms-full must only carry the latest release");
}

/// End-to-end self-serve licensing: admin assigns a license to a customer
/// account, the customer sees it via /my/licenses, exports a license file for
/// an offline machine, removes the machine again, and loses access once the
/// admin unassigns. Foreign licenses must stay invisible (404).
#[test]
fn test_license_user_self_serve_flow() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    // Customer account (explicit password - no SMTP in tests).
    client
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({
            "username": "cust@example.com",
            "email": "cust@example.com",
            "role": "user",
            "password": "custpass123",
        }))
        .send()
        .expect("create user")
        .error_for_status()
        .expect("create user ok");

    let resp = client
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "cust@example.com", "password": "custpass123"}))
        .send()
        .expect("customer login");
    assert!(resp.status().is_success(), "login: {}", resp.text().unwrap_or_default());
    let cust = resp.json::<Value>().expect("login json")["token"]
        .as_str()
        .expect("token")
        .to_string();

    // No licenses assigned yet.
    let mine = client
        .get(format!("{}/my/licenses", server.api_url))
        .bearer_auth(&cust)
        .send()
        .expect("my licenses")
        .json::<Value>()
        .expect("my licenses json");
    assert_eq!(mine.as_array().expect("array").len(), 0);

    // Create one license assigned at creation time and one foreign license.
    let resp = client
        .post(format!("{}/licenses", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({
            "customer": "Cust Corp",
            "days": 30,
            "features": ["imu_optical_fusion"],
            "assign_to": ["cust@example.com"],
        }))
        .send()
        .expect("create license");
    assert_eq!(resp.status().as_u16(), 201, "{}", resp.text().unwrap_or_default());
    let lic = resp.json::<Value>().expect("license json");
    let key = lic["license_key"].as_str().expect("key").to_string();
    assert_eq!(lic["users"], json!(["cust@example.com"]));

    let foreign_key = server.create_license(&admin, false);

    // Assigning to a non-existent user fails.
    let resp = client
        .post(format!("{}/licenses/{}/users", server.api_url, foreign_key))
        .bearer_auth(&admin)
        .json(&json!({"username": "nobody"}))
        .send()
        .expect("assign");
    assert_eq!(resp.status().as_u16(), 404);

    // Customer sees exactly their license.
    let mine = client
        .get(format!("{}/my/licenses", server.api_url))
        .bearer_auth(&cust)
        .send()
        .expect("my licenses")
        .json::<Value>()
        .expect("my licenses json");
    let arr = mine.as_array().expect("array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["license_key"].as_str(), Some(key.as_str()));

    // Foreign license is invisible: export and machine-removal 404.
    let resp = client
        .post(format!("{}/my/licenses/{}/export", server.api_url, foreign_key))
        .bearer_auth(&cust)
        .json(&json!({"machine_code": TEST_MACHINE_CODE, "friendly_name": "Nope"}))
        .send()
        .expect("foreign export");
    assert_eq!(resp.status().as_u16(), 404);

    // Offline export of the assigned license activates the machine and
    // returns a signed license file.
    let resp = client
        .post(format!("{}/my/licenses/{}/export", server.api_url, key))
        .bearer_auth(&cust)
        .json(&json!({"machine_code": TEST_MACHINE_CODE, "friendly_name": "Lab PC"}))
        .send()
        .expect("export");
    assert!(resp.status().is_success(), "export: {}", resp.text().unwrap_or_default());
    let signed = resp.json::<Value>().expect("signed license json");
    assert!(signed["signature"].is_string(), "missing signature: {}", signed);

    // Offline exports must not embed a lease - the machine cannot phone home
    // to renew it. Only the license expiry date limits the file's validity.
    let payload: Value =
        serde_json::from_str(signed["license_data"].as_str().expect("license_data"))
            .expect("payload json");
    assert!(
        payload.get("lease_expires").is_none(),
        "offline export must not carry a lease: {}",
        payload
    );

    let mine = client
        .get(format!("{}/my/licenses", server.api_url))
        .bearer_auth(&cust)
        .send()
        .expect("my licenses")
        .json::<Value>()
        .expect("json");
    assert_eq!(mine[0]["machines"].as_array().expect("machines").len(), 1);

    // Self-service machine removal frees the slot (and tombstones it).
    let resp = client
        .delete(format!(
            "{}/my/licenses/{}/machines/{}",
            server.api_url, key, TEST_MACHINE_CODE
        ))
        .bearer_auth(&cust)
        .send()
        .expect("remove machine");
    assert!(resp.status().is_success(), "remove: {}", resp.text().unwrap_or_default());
    let mine = client
        .get(format!("{}/my/licenses", server.api_url))
        .bearer_auth(&cust)
        .send()
        .expect("my licenses")
        .json::<Value>()
        .expect("json");
    assert_eq!(mine[0]["machines"].as_array().expect("machines").len(), 0);

    // Admin users list shows the assignment.
    let users = client
        .get(format!("{}/auth/users", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("list users")
        .json::<Value>()
        .expect("users json");
    let cust_row = users
        .as_array()
        .expect("array")
        .iter()
        .find(|u| u["username"] == "cust@example.com")
        .expect("customer row");
    assert_eq!(cust_row["licenses"].as_array().expect("licenses").len(), 1);

    // Unassign removes portal visibility.
    let resp = client
        .delete(format!("{}/licenses/{}/users/cust@example.com", server.api_url, key))
        .bearer_auth(&admin)
        .send()
        .expect("unassign");
    assert!(resp.status().is_success());
    let mine = client
        .get(format!("{}/my/licenses", server.api_url))
        .bearer_auth(&cust)
        .send()
        .expect("my licenses")
        .json::<Value>()
        .expect("json");
    assert_eq!(mine.as_array().expect("array").len(), 0);
}

/// Passwordless plumbing without SMTP: request-code always answers a generic
/// OK (never enumerates accounts) and magic-login rejects unknown tokens.
#[test]
fn test_request_code_and_magic_login_guards() {
    let server = TestServer::start();
    let client = server.http();

    let resp = client
        .post(format!("{}/auth/request-code", server.api_url))
        .json(&json!({"identifier": "whoever@example.com"}))
        .send()
        .expect("request-code");
    assert!(resp.status().is_success());
    let body = resp.json::<Value>().expect("json");
    assert_eq!(body["status"], json!("OK"));

    let resp = client
        .post(format!("{}/auth/magic-login", server.api_url))
        .json(&json!({"token": "deadbeef"}))
        .send()
        .expect("magic-login");
    assert_eq!(resp.status().as_u16(), 401);
}

/// Global release binaries require product entitlement: a license key only
/// unlocks its own product's downloads, a session with no assigned license
/// gets nothing, and assignment (or admin) opens the gate. Probed via the
/// download-ticket endpoint, which runs the same authorization without
/// touching disk: 403 = entitlement denied, 200 = authorized.
#[test]
fn test_release_download_product_entitlement() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    let mint = |auth_header: Option<&str>, jwt: Option<&str>, product: Option<&str>| {
        let mut req = client
            .post(format!("{}/updates/download-ticket", server.api_url))
            .json(&json!({"tag": "v1.0", "asset": "tool.zip", "product": product}));
        if let Some(key) = auth_header {
            req = req.header("X-License-Key", key);
        }
        if let Some(t) = jwt {
            req = req.bearer_auth(t);
        }
        req.send().expect("mint ticket").status().as_u16()
    };

    // The default product ships download_public=1 (public FusionHub
    // installers); switch it off so this test exercises the entitlement gate.
    client
        .put(format!("{}/products/fusionhub", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"name": "FusionHub", "download_public": false}))
        .send()
        .expect("gate default product")
        .error_for_status()
        .expect("gate default product ok");

    client
        .post(format!("{}/products", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"slug": "otherprod", "name": "Other Product"}))
        .send()
        .expect("create product")
        .error_for_status()
        .expect("create product ok");
    let license_key = server.create_license(&admin, false);

    // A default-product license key cannot fetch another product's binaries,
    // but passes authorization for its own product.
    assert_eq!(mint(Some(&license_key), None, Some("otherprod")), 403);
    assert_eq!(mint(Some(&license_key), None, None), 200);

    // A logged-in user with no license assignment is denied.
    client
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"username": "plainuser", "email": "plain@example.com", "role": "user", "password": "plainpass123"}))
        .send()
        .expect("create user")
        .error_for_status()
        .expect("create user ok");
    let user_jwt = client
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "plainuser", "password": "plainpass123"}))
        .send()
        .expect("login")
        .json::<Value>()
        .expect("json")["token"]
        .as_str()
        .expect("token")
        .to_string();
    assert_eq!(mint(None, Some(&user_jwt), None), 403);

    // Assigning the license entitles the user to that product - and only
    // that product.
    client
        .post(format!("{}/licenses/{}/users", server.api_url, license_key))
        .bearer_auth(&admin)
        .json(&json!({"username": "plainuser"}))
        .send()
        .expect("assign license")
        .error_for_status()
        .expect("assign license ok");
    assert_eq!(mint(None, Some(&user_jwt), None), 200);
    assert_eq!(mint(None, Some(&user_jwt), Some("otherprod")), 403);

    // Admins are entitled to every product.
    assert_eq!(mint(None, Some(&admin), Some("otherprod")), 200);

    // Listing a product's releases runs the same gate as downloading them.
    let list = |key: Option<&str>, jwt: Option<&str>| {
        let mut req = client.get(format!("{}/updates/releases?product=otherprod", server.api_url));
        if let Some(key) = key {
            req = req.header("X-License-Key", key);
        }
        if let Some(t) = jwt {
            req = req.bearer_auth(t);
        }
        req.send().expect("list releases").status().as_u16()
    };
    assert_eq!(list(None, None), 401);
    assert_eq!(list(Some(&license_key), None), 403);
    assert_eq!(list(None, Some(&user_jwt)), 403);
    assert_eq!(list(None, Some(&admin)), 200);

    // Membership in a workspace scoped to the product opens the gate. A
    // workspace lists its products by slug or display name.
    let ws_id = client
        .post(format!("{}/workspaces", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"name": "Staff", "product": "FusionHub, Other Product", "description": ""}))
        .send()
        .expect("create workspace")
        .json::<Value>()
        .expect("json")["id"]
        .as_str()
        .expect("workspace id")
        .to_string();
    client
        .post(format!("{}/workspaces/{}/members", server.api_url, ws_id))
        .bearer_auth(&admin)
        .json(&json!({"username": "plainuser"}))
        .send()
        .expect("add member")
        .error_for_status()
        .expect("add member ok");
    assert_eq!(list(None, Some(&user_jwt)), 200);
    assert_eq!(mint(None, Some(&user_jwt), Some("otherprod")), 200);
}

/// A publicly-downloadable product (FusionHub by default) serves its global
/// release binaries with no license or login: anonymous listing, anonymous
/// asset download, and the stable /download/{product}/{platform} redirect all
/// work. Non-public products stay gated, and toggling the flag off re-gates
/// the product.
#[test]
fn test_public_product_download() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    // Upload a stable global FusionHub release with a Windows + macOS asset.
    // Build the multipart body by hand to avoid pulling reqwest's `multipart`
    // feature (and its extra deps) into the test build.
    let msi = b"MSI-INSTALLER-BYTES".to_vec();
    let dmg = b"DMG-INSTALLER-BYTES".to_vec();
    let boundary = "susiTESTboundary9d8f";
    let mut mp: Vec<u8> = Vec::new();
    for (name, value) in [("tag", "v1.0"), ("name", "FusionHub 1.0"), ("prerelease", "false")] {
        mp.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n").as_bytes(),
        );
    }
    for (fname, data) in [("fusionhub-1.0-x86_64.msi", &msi), ("fusionhub-1.0-macos-arm64.dmg", &dmg)] {
        mp.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{fname}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes(),
        );
        mp.extend_from_slice(data);
        mp.extend_from_slice(b"\r\n");
    }
    mp.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    let resp = client
        .post(format!("{}/releases", server.api_url))
        .bearer_auth(&admin)
        .header("content-type", format!("multipart/form-data; boundary={boundary}"))
        .body(mp)
        .send()
        .expect("upload release");
    assert!(resp.status().is_success(), "upload failed: {}", resp.text().unwrap_or_default());

    // Anonymous listing works for the public product.
    let listed = client
        .get(format!("{}/updates/releases?product=fusionhub", server.api_url))
        .send()
        .expect("list releases");
    assert_eq!(listed.status().as_u16(), 200);
    let body = listed.json::<Value>().expect("json");
    let rels = body["releases"].as_array().expect("releases array");
    assert_eq!(rels.len(), 1);
    assert_eq!(rels[0]["assets"].as_array().expect("assets").len(), 2);

    // Anonymous asset download returns the exact bytes.
    let dl = client
        .get(format!("{}/updates/download/v1.0/fusionhub-1.0-x86_64.msi?product=fusionhub", server.api_url))
        .send()
        .expect("download msi");
    assert_eq!(dl.status().as_u16(), 200);
    assert_eq!(dl.bytes().expect("bytes").as_ref(), msi.as_slice());

    // The stable platform redirects resolve to the right asset.
    let no_redirect = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");
    for (platform, needle) in [
        ("windows", "fusionhub-1.0-x86_64.msi"),
        ("macos", "fusionhub-1.0-macos-arm64.dmg"),
    ] {
        let resp = no_redirect
            .get(format!("{}/download/fusionhub/{}", server.url, platform))
            .send()
            .expect("redirect");
        assert_eq!(resp.status().as_u16(), 302, "platform {}", platform);
        let loc = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(loc.contains(needle), "platform {} -> {}", platform, loc);
    }

    // Unknown platform is a 400.
    let bad = no_redirect
        .get(format!("{}/download/fusionhub/atari", server.url))
        .send()
        .expect("bad platform");
    assert_eq!(bad.status().as_u16(), 400);

    // A non-public product stays gated: anonymous download authorization fails.
    client
        .post(format!("{}/products", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"slug": "gated", "name": "Gated Product"}))
        .send()
        .expect("create product")
        .error_for_status()
        .expect("create product ok");
    let mint = client
        .post(format!("{}/updates/download-ticket", server.api_url))
        .json(&json!({"tag": "v1.0", "asset": "x.zip", "product": "gated"}))
        .send()
        .expect("mint");
    assert_eq!(mint.status().as_u16(), 401);
    // And its convenience redirect 404s rather than exposing anything.
    let gated_redirect = no_redirect
        .get(format!("{}/download/gated/windows", server.url))
        .send()
        .expect("gated redirect");
    assert_eq!(gated_redirect.status().as_u16(), 404);

    // Toggling the flag off re-gates FusionHub; toggling on restores access.
    let set_public = |public: bool| {
        client
            .put(format!("{}/products/fusionhub", server.api_url))
            .bearer_auth(&admin)
            .json(&json!({"name": "FusionHub", "download_public": public}))
            .send()
            .expect("toggle")
            .error_for_status()
            .expect("toggle ok");
    };
    set_public(false);
    let gated = client
        .get(format!("{}/updates/download/v1.0/fusionhub-1.0-x86_64.msi?product=fusionhub", server.api_url))
        .send()
        .expect("gated download");
    assert_eq!(gated.status().as_u16(), 401);
    set_public(true);
    let regained = client
        .get(format!("{}/updates/download/v1.0/fusionhub-1.0-x86_64.msi?product=fusionhub", server.api_url))
        .send()
        .expect("regained download");
    assert_eq!(regained.status().as_u16(), 200);
}

/// Every response carries the output security headers set by the global
/// layer - HTML shells and JSON API alike.
#[test]
fn test_security_headers_present() {
    let server = TestServer::start();
    for path in ["/", "/health"] {
        let resp = server
            .http()
            .get(format!("{}{}", server.url, path))
            .send()
            .expect("request");
        let h = resp.headers();
        assert_eq!(
            h.get("x-frame-options").and_then(|v| v.to_str().ok()),
            Some("DENY"),
            "{} missing X-Frame-Options", path
        );
        assert_eq!(
            h.get("x-content-type-options").and_then(|v| v.to_str().ok()),
            Some("nosniff"),
            "{} missing X-Content-Type-Options", path
        );
        assert_eq!(
            h.get("referrer-policy").and_then(|v| v.to_str().ok()),
            Some("strict-origin-when-cross-origin"),
            "{} missing Referrer-Policy", path
        );
        let csp = h
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_else(|| panic!("{} missing Content-Security-Policy", path));
        assert!(csp.contains("frame-ancestors 'none'"), "CSP incomplete: {}", csp);
    }
}

/// Changing the password revokes every outstanding session JWT: the token
/// used before the change is rejected afterwards, while the fresh token
/// returned by change-password keeps working.
#[test]
fn test_password_change_revokes_sessions() {
    let server = TestServer::start();
    let client = server.http();

    let resp = client
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "admin", "password": "changeme"}))
        .send()
        .expect("login");
    assert!(resp.status().is_success());
    let old_token = resp.json::<Value>().expect("json")["token"]
        .as_str()
        .expect("token")
        .to_string();

    let resp = client
        .post(format!("{}/auth/change-password", server.api_url))
        .bearer_auth(&old_token)
        .json(&json!({"current_password": "changeme", "new_password": "brandnewpass1"}))
        .send()
        .expect("change-password");
    assert!(resp.status().is_success());
    let new_token = resp.json::<Value>().expect("json")["token"]
        .as_str()
        .expect("fresh token")
        .to_string();

    let resp = client
        .get(format!("{}/auth/status", server.api_url))
        .bearer_auth(&old_token)
        .send()
        .expect("status with old token");
    assert_eq!(resp.status().as_u16(), 401, "pre-change token must be revoked");

    let resp = client
        .get(format!("{}/auth/status", server.api_url))
        .bearer_auth(&new_token)
        .send()
        .expect("status with new token");
    assert!(resp.status().is_success(), "fresh token must be accepted");
}

/// Sessions are listed per account and individually revocable: revoking a
/// session kills its token immediately while other sessions keep working,
/// and revoke-others keeps only the calling session alive.
#[test]
fn test_session_list_and_revoke() {
    let server = TestServer::start();
    let client = server.http();

    let login = || {
        client
            .post(format!("{}/auth/login", server.api_url))
            .json(&json!({"username": "admin", "password": "changeme"}))
            .send()
            .expect("login")
            .json::<Value>()
            .expect("json")["token"]
            .as_str()
            .expect("token")
            .to_string()
    };
    let token_a = login();
    let token_b = login();

    // From session A: both sessions visible, exactly one marked current.
    let sessions = client
        .get(format!("{}/auth/me/sessions", server.api_url))
        .bearer_auth(&token_a)
        .send()
        .expect("list sessions")
        .json::<Value>()
        .expect("json")["sessions"]
        .as_array()
        .cloned()
        .expect("sessions array");
    assert_eq!(sessions.len(), 2, "sessions: {:?}", sessions);
    assert_eq!(sessions.iter().filter(|s| s["current"] == json!(true)).count(), 1);

    // Revoke session B from session A: B's token dies, A's keeps working.
    let b_id = sessions
        .iter()
        .find(|s| s["current"] == json!(false))
        .expect("other session")["id"]
        .as_i64()
        .expect("id");
    let resp = client
        .delete(format!("{}/auth/me/sessions/{}", server.api_url, b_id))
        .bearer_auth(&token_a)
        .send()
        .expect("revoke");
    assert!(resp.status().is_success());

    let resp = client
        .get(format!("{}/auth/status", server.api_url))
        .bearer_auth(&token_b)
        .send()
        .expect("status b");
    assert_eq!(resp.status().as_u16(), 401, "revoked session must be rejected");
    let resp = client
        .get(format!("{}/auth/status", server.api_url))
        .bearer_auth(&token_a)
        .send()
        .expect("status a");
    assert!(resp.status().is_success());

    // revoke-others keeps only the calling session.
    let token_c = login();
    let resp = client
        .post(format!("{}/auth/me/sessions/revoke-others", server.api_url))
        .bearer_auth(&token_a)
        .send()
        .expect("revoke others");
    assert!(resp.status().is_success());
    let resp = client
        .get(format!("{}/auth/status", server.api_url))
        .bearer_auth(&token_c)
        .send()
        .expect("status c");
    assert_eq!(resp.status().as_u16(), 401);
    let resp = client
        .get(format!("{}/auth/status", server.api_url))
        .bearer_auth(&token_a)
        .send()
        .expect("status a again");
    assert!(resp.status().is_success());
}

/// Admin actions land in the audit trail with actor/action/target; the
/// endpoint itself is admin-only.
#[test]
fn test_audit_log_records_admin_actions() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    let license_key = server.create_license(&admin, false);
    client
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"username": "auditee", "email": "auditee@example.com", "role": "user", "password": "auditpass123"}))
        .send()
        .expect("create user")
        .error_for_status()
        .expect("create user ok");

    let entries = client
        .get(format!("{}/audit", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("audit")
        .json::<Value>()
        .expect("json")["entries"]
        .as_array()
        .cloned()
        .expect("entries array");

    let has = |action: &str, target: &str| {
        entries.iter().any(|e| {
            e["action"] == json!(action) && e["target"] == json!(target) && e["actor"] == json!("admin")
        })
    };
    assert!(has("license.create", &license_key), "missing license.create: {:?}", entries);
    assert!(has("user.create", "auditee"), "missing user.create: {:?}", entries);
    assert!(has("auth.2fa_enabled", "admin"), "missing 2fa_enabled: {:?}", entries);

    // Non-admins are denied.
    let user_jwt = client
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "auditee", "password": "auditpass123"}))
        .send()
        .expect("login")
        .json::<Value>()
        .expect("json")["token"]
        .as_str()
        .expect("token")
        .to_string();
    let resp = client
        .get(format!("{}/audit", server.api_url))
        .bearer_auth(&user_jwt)
        .send()
        .expect("audit as user");
    assert_eq!(resp.status().as_u16(), 403);
}

/// Production records: the `production` role uploads and reads, only admins
/// delete, a replayed record is a no-op and a bad record does not block a batch.
#[test]
fn test_production_records_upload_and_read() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    for (name, role) in [("station", "production"), ("customer", "user")] {
        client
            .post(format!("{}/auth/users", server.api_url))
            .bearer_auth(&admin)
            .json(&json!({"username": name, "email": format!("{name}@example.com"), "role": role, "password": "stationpass123"}))
            .send()
            .expect("create user")
            .error_for_status()
            .expect("create user ok");
    }
    let api_token = |name: &str| -> String {
        let jwt = client
            .post(format!("{}/auth/login", server.api_url))
            .json(&json!({"username": name, "password": "stationpass123"}))
            .send()
            .expect("login")
            .json::<Value>()
            .expect("json")["token"]
            .as_str()
            .expect("token")
            .to_string();
        // Minting a token needs the invitation password replaced first.
        let jwt = client
            .post(format!("{}/auth/change-password", server.api_url))
            .bearer_auth(&jwt)
            .json(&json!({"current_password": "stationpass123", "new_password": "stationpass456"}))
            .send()
            .expect("change-password")
            .json::<Value>()
            .expect("json")["token"]
            .as_str()
            .expect("fresh token")
            .to_string();
        client
            .post(format!("{}/auth/api-tokens", server.api_url))
            .bearer_auth(&jwt)
            .json(&json!({"name": "bench"}))
            .send()
            .expect("mint")
            .json::<Value>()
            .expect("json")["token"]
            .as_str()
            .expect("api token")
            .to_string()
    };
    let station = api_token("station");
    let customer = api_token("customer");

    let event = |record_id: &str, step: &str, result: &str, at: &str| {
        json!({
            "record_id": record_id, "uid": "001A002B3033510B", "serial": "3033510B001A002B", "model": "LPMS-IG1",
            "step": step, "result": result, "station": "bench-1", "operator": "op",
            "firmware_sha256": "ab".repeat(32), "occurred_at": at,
            "record": {"durationS": 4.2, "error": if result == "PASS" { Value::Null } else { json!("verify failed") }},
        })
    };
    let upload = |token: &str, events: Value| {
        client
            .post(format!("{}/production/events", server.api_url))
            .bearer_auth(token)
            .json(&json!({ "events": events }))
            .send()
            .expect("upload")
    };

    assert_eq!(upload(&customer, json!([event("r0", "program", "PASS", "2026-12-05T08:00:00+09:00")])).status().as_u16(), 403);
    assert_eq!(upload(&station, json!([])).status().as_u16(), 400);

    let resp = upload(
        &station,
        json!([
            event("r1", "program", "FAIL", "2026-12-05T08:00:00+09:00"),
            event("r2", "program", "PASS", "2026-12-05T08:05:00+09:00"),
            event("r3", "program", "DONE", "2026-12-05T08:06:00+09:00"),
            event("r1", "program", "FAIL", "2026-12-05T08:00:00+09:00"),
        ]),
    );
    assert_eq!(resp.status().as_u16(), 200);
    let results = resp.json::<Value>().expect("json")["results"].clone();
    let statuses: Vec<&str> = results.as_array().expect("results").iter().map(|r| r["status"].as_str().unwrap()).collect();
    assert_eq!(statuses, ["accepted", "accepted", "rejected", "duplicate"], "{results}");

    // A replay from the offline queue changes nothing.
    let replay = upload(&station, json!([event("r2", "program", "PASS", "2026-12-05T08:05:00+09:00")]));
    assert_eq!(replay.json::<Value>().expect("json")["results"][0]["status"], json!("duplicate"));

    let get = |token: &str, path: &str| {
        client.get(format!("{}{}", server.api_url, path)).bearer_auth(token).send().expect("get")
    };
    for path in ["/production/units", "/production/units/001A002B3033510B"] {
        assert_eq!(get(&station, path).status().as_u16(), 200, "the production role reads {path}");
        assert_eq!(get(&customer, path).status().as_u16(), 403, "a plain user cannot read {path}");
    }
    let delete = |token: &str| {
        client.delete(format!("{}/production/units/001A002B3033510B", server.api_url)).bearer_auth(token).send().expect("delete").status().as_u16()
    };
    assert_eq!(delete(&station), 403, "the production role cannot delete a unit");
    // The production role opens no admin door.
    assert_eq!(get(&station, "/audit").status().as_u16(), 403);

    let list = get(&admin, "/production/units?q=3033").json::<Value>().expect("json");
    assert_eq!(list["units"].as_array().expect("units").len(), 1);
    assert_eq!(list["units"][0]["last_result"], json!("PASS"));
    assert_eq!(list["units"][0]["serial"], json!("3033510B001A002B"));
    assert_eq!(get(&admin, "/production/units?q=nomatch").json::<Value>().expect("json")["units"], json!([]));

    let unit = get(&admin, "/production/units/001A002B3033510B").json::<Value>().expect("json");
    let events = unit["events"].as_array().expect("events");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["record_id"], json!("r1"));
    assert_eq!(events[0]["occurred_at"], json!("2026-12-04T23:00:00.000Z"));
    assert_eq!(events[0]["record"]["error"], json!("verify failed"));
    assert_eq!(events[1]["uploaded_by"], json!("station"));
    assert_eq!(get(&admin, "/production/units/unknown").status().as_u16(), 404);

    assert_eq!(delete(&admin), 204);
    assert_eq!(delete(&admin), 404);
    assert_eq!(get(&admin, "/production/units").json::<Value>().expect("json")["units"], json!([]));
}

/// Stripe-style webhook signature over `{t}.{payload}` with the given secret.
fn stripe_sig(secret: &str, payload: &str, ts: i64) -> String {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(ts.to_string().as_bytes());
    mac.update(b".");
    mac.update(payload.as_bytes());
    format!("t={},v1={}", ts, hex::encode(mac.finalize().into_bytes()))
}

/// checkout.session.completed only records an order as 'paid' when Stripe
/// says the payment settled; delayed methods land as 'pending_payment' and
/// flip to 'paid' on checkout.session.async_payment_succeeded.
#[test]
fn test_webhook_respects_payment_status() {
    const SECRET: &str = "whsec_testsecret";
    let server = TestServer::start_with_env(&[("STRIPE_WEBHOOK_SECRET", SECRET)]);
    let admin = server.admin_token();
    let client = server.http();

    let post_event = |event: &Value| {
        let payload = event.to_string();
        let sig = stripe_sig(SECRET, &payload, chrono_now());
        client
            .post(format!("{}/shop/webhook", server.api_url))
            .header("Stripe-Signature", sig)
            .header("Content-Type", "application/json")
            .body(payload)
            .send()
            .expect("post webhook")
    };
    let order_status = |session_id: &str| -> Option<String> {
        let orders = client
            .get(format!("{}/shop/admin/orders", server.api_url))
            .bearer_auth(&admin)
            .send()
            .expect("list orders")
            .json::<Value>()
            .expect("orders json")["orders"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        orders
            .iter()
            .find(|o| o["stripe_session_id"] == json!(session_id))
            .and_then(|o| o["status"].as_str().map(String::from))
    };
    let session_event = |event_type: &str, session_id: &str, payment_status: &str| {
        json!({
            "type": event_type,
            "data": { "object": {
                "id": session_id,
                "payment_status": payment_status,
                "amount_total": 4200,
                "currency": "usd",
                "customer_details": { "email": "buyer@example.com", "name": "Buyer" },
            }}
        })
    };

    // Card-style settled session records as paid immediately.
    let resp = post_event(&session_event("checkout.session.completed", "cs_card", "paid"));
    assert!(resp.status().is_success());
    assert_eq!(order_status("cs_card").as_deref(), Some("paid"));

    // Delayed method: completed but unpaid -> pending_payment, not paid.
    let resp = post_event(&session_event("checkout.session.completed", "cs_sepa", "unpaid"));
    assert!(resp.status().is_success());
    assert_eq!(order_status("cs_sepa").as_deref(), Some("pending_payment"));

    // Settlement arrives -> order flips to paid.
    let resp = post_event(&session_event(
        "checkout.session.async_payment_succeeded",
        "cs_sepa",
        "paid",
    ));
    assert!(resp.status().is_success());
    assert_eq!(order_status("cs_sepa").as_deref(), Some("paid"));

    // A failed delayed payment is marked, not shipped.
    let resp = post_event(&session_event("checkout.session.completed", "cs_fail", "unpaid"));
    assert!(resp.status().is_success());
    let resp = post_event(&session_event(
        "checkout.session.async_payment_failed",
        "cs_fail",
        "unpaid",
    ));
    assert!(resp.status().is_success());
    assert_eq!(order_status("cs_fail").as_deref(), Some("payment_failed"));
}

/// The shop's shipping destinations are admin-managed: adding a country in the
/// dashboard is what makes it selectable on the storefront and usable as a
/// shipping-rate region. Nothing is hardcoded to US/CA any more.
#[test]
fn test_shipping_countries_are_admin_managed() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    let public_codes = || -> Vec<String> {
        client
            .get(format!("{}/shop/shipping_countries", server.api_url))
            .send()
            .expect("list countries")
            .json::<Value>()
            .expect("countries json")["countries"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|c| c["code"].as_str().map(String::from))
            .collect()
    };
    let put_countries = |v: &str| {
        client
            .put(format!("{}/shop/admin/settings", server.api_url))
            .bearer_auth(&admin)
            .json(&json!({ "shipping_countries": v }))
            .send()
            .expect("put settings")
    };
    let post_rate = |regions: Value| {
        client
            .post(format!("{}/shop/admin/shipping_rates", server.api_url))
            .bearer_auth(&admin)
            .json(&json!({
                "label": "Intl", "amount_cents": 2500, "currency": "usd", "regions": regions,
            }))
            .send()
            .expect("post rate")
    };

    // Out of the box the shop serves US + CA, and Israel is refused.
    assert_eq!(public_codes(), vec!["CA".to_string(), "US".to_string()]);
    assert_eq!(post_rate(json!(["IL"])).status(), 400);

    // The admin picker offers every destination Stripe accepts, and nothing
    // Stripe would reject.
    let catalogue = client
        .get(format!("{}/shop/admin/countries", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("list catalogue")
        .json::<Value>()
        .expect("catalogue json")["countries"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let codes: Vec<&str> = catalogue.iter().filter_map(|c| c["code"].as_str()).collect();
    assert!(codes.contains(&"IL"));
    assert!(!codes.contains(&"KP"));

    // Enabling Israel makes it public and unblocks an IL-scoped rate.
    assert!(put_countries("US,CA,IL").status().is_success());
    assert_eq!(
        public_codes(),
        vec!["CA".to_string(), "IL".to_string(), "US".to_string()],
    );
    assert!(post_rate(json!(["IL"])).status().is_success());

    // Unsupported or empty selections are rejected, so the shop can never end
    // up with a destination Stripe refuses or no destination at all.
    assert_eq!(put_countries("US,KP").status(), 400);
    assert_eq!(put_countries("").status(), 400);
    assert_eq!(
        public_codes(),
        vec!["CA".to_string(), "IL".to_string(), "US".to_string()],
    );
}

/// Each site runs its own shop: catalog, shipping rates, orders and settings
/// are scoped per site, storefront endpoints resolve by Host, sites without a
/// shop 404, and the webhook books an order under the site whose Stripe
/// account signed the event.
#[test]
fn test_shop_site_scoping() {
    let server = TestServer::start_with_env(&[
        ("STRIPE_WEBHOOK_SECRET", "whsec_xk"),
        ("STRIPE_WEBHOOK_SECRET_SHOPTWO", "whsec_two"),
    ]);
    let admin = server.admin_token();
    let client = server.http();

    // A second site with its own shop.
    let resp = client
        .post(format!("{}/sites", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({
            "id": "shoptwo",
            "name": "Shop Two",
            "hosts": ["shoptwo.example.com"],
            "public_base": "https://shoptwo.example.com",
            "has_shop": true,
        }))
        .send()
        .expect("create site");
    assert_eq!(resp.status().as_u16(), 200, "create: {}", resp.text().unwrap_or_default());

    // One product per shop; the same SKU may exist in both.
    for (site, title, price) in [("xikaku", "Widget (X)", 1000), ("shoptwo", "Widget (Two)", 2000)] {
        let resp = client
            .put(format!("{}/shop/admin/products/widget?site={}", server.api_url, site))
            .bearer_auth(&admin)
            .json(&json!({ "title": title, "price_cents": price }))
            .send()
            .expect("upsert product");
        assert_eq!(resp.status().as_u16(), 200, "{}: {}", site, resp.text().unwrap_or_default());
    }
    let titles = |host: &str| -> Vec<String> {
        client
            .get(format!("{}/shop/products", server.api_url))
            .header("Host", host)
            .send()
            .expect("list products")
            .json::<Value>()
            .unwrap()["products"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|p| p["title"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(titles("xikaku.com"), vec!["Widget (X)".to_string()]);
    assert_eq!(titles("shoptwo.example.com"), vec!["Widget (Two)".to_string()]);

    // A site without a shop has no storefront.
    let resp = client
        .get(format!("{}/shop/products?site=lpr", server.api_url))
        .send()
        .expect("shopless site");
    assert_eq!(resp.status().as_u16(), 404);

    // Settings scope per site: enabling JP for the new shop leaves the
    // default site's out-of-the-box US+CA untouched.
    let resp = client
        .put(format!("{}/shop/admin/settings?site=shoptwo", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({ "shipping_countries": "US,JP" }))
        .send()
        .expect("put settings");
    assert!(resp.status().is_success());
    let codes = |host: &str| -> Vec<String> {
        client
            .get(format!("{}/shop/shipping_countries", server.api_url))
            .header("Host", host)
            .send()
            .expect("countries")
            .json::<Value>()
            .unwrap()["countries"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|c| c["code"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(codes("shoptwo.example.com"), vec!["JP".to_string(), "US".to_string()]);
    assert_eq!(codes("xikaku.com"), vec!["CA".to_string(), "US".to_string()]);

    // So do shipping rates: a JP-scoped rate is valid for the new shop only.
    let post_rate = |site: &str| {
        client
            .post(format!("{}/shop/admin/shipping_rates?site={}", server.api_url, site))
            .bearer_auth(&admin)
            .json(&json!({ "label": "Air", "amount_cents": 2500, "regions": ["JP"] }))
            .send()
            .expect("post rate")
    };
    assert!(post_rate("shoptwo").status().is_success());
    assert_eq!(post_rate("xikaku").status().as_u16(), 400);

    // The webhook books the order under the site whose Stripe account
    // signed the event.
    let event = json!({
        "type": "checkout.session.completed",
        "data": { "object": {
            "id": "cs_two_1",
            "payment_status": "paid",
            "amount_total": 2000,
            "currency": "usd",
            "customer_details": { "email": "b@example.com", "name": "B" },
        }}
    });
    let payload = event.to_string();
    let sig = stripe_sig("whsec_two", &payload, chrono_now());
    let resp = client
        .post(format!("{}/shop/webhook", server.api_url))
        .header("Stripe-Signature", sig)
        .header("Content-Type", "application/json")
        .body(payload)
        .send()
        .expect("post webhook");
    assert!(resp.status().is_success());
    let orders = |site: &str| {
        client
            .get(format!("{}/shop/admin/orders?site={}", server.api_url, site))
            .bearer_auth(&admin)
            .send()
            .expect("list orders")
            .json::<Value>()
            .unwrap()["orders"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    };
    assert_eq!(orders("shoptwo").len(), 1, "signed with the shoptwo secret");
    assert!(orders("xikaku").is_empty(), "xikaku must not see the other shop's order");

    // Stripe credentials entered per shop in the dashboard: shoptwo has no
    // env secret key, so checkout starts out unconfigured (503). Storing a
    // key via settings enables it (the dummy key then fails only at the
    // Stripe API call, 502), the API returns only a mask, and submitting the
    // mask back leaves the stored key untouched.
    let checkout2 = || {
        client
            .post(format!("{}/shop/checkout", server.api_url))
            .header("Host", "shoptwo.example.com")
            .json(&json!({ "items": [{"sku": "widget", "qty": 1}], "destination_country": "US" }))
            .send()
            .expect("checkout")
    };
    assert_eq!(checkout2().status().as_u16(), 503, "no key configured yet");
    let resp = client
        .put(format!("{}/shop/admin/settings?site=shoptwo", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({ "stripe_secret_key": "sk_test_dbkey" }))
        .send()
        .expect("store key");
    assert!(resp.status().is_success());
    assert_eq!(checkout2().status().as_u16(), 502, "stored key reaches Stripe");
    let settings = client
        .get(format!("{}/shop/admin/settings?site=shoptwo", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("get settings")
        .json::<Value>()
        .unwrap();
    let masked = settings["stripe_secret_key"].as_str().unwrap().to_string();
    assert!(!masked.contains("sk_test"), "full key must never be returned: {}", masked);
    assert!(masked.ends_with("bkey"), "mask keeps the last four: {}", masked);
    let resp = client
        .put(format!("{}/shop/admin/settings?site=shoptwo", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({ "stripe_secret_key": masked }))
        .send()
        .expect("resubmit mask");
    assert!(resp.status().is_success());
    assert_eq!(checkout2().status().as_u16(), 502, "mask round-trip must not clobber the key");

    // A dashboard-entered webhook secret verifies events too (and wins over
    // the env fallback).
    let resp = client
        .put(format!("{}/shop/admin/settings?site=shoptwo", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({ "stripe_webhook_secret": "whsec_db2" }))
        .send()
        .expect("store webhook secret");
    assert!(resp.status().is_success());
    let event = json!({
        "type": "checkout.session.completed",
        "data": { "object": {
            "id": "cs_two_2",
            "payment_status": "paid",
            "amount_total": 1000,
            "currency": "usd",
            "customer_details": { "email": "c@example.com", "name": "C" },
        }}
    });
    let payload = event.to_string();
    let sig = stripe_sig("whsec_db2", &payload, chrono_now());
    let resp = client
        .post(format!("{}/shop/webhook", server.api_url))
        .header("Stripe-Signature", sig)
        .header("Content-Type", "application/json")
        .body(payload)
        .send()
        .expect("webhook with db secret");
    assert!(resp.status().is_success());
    assert_eq!(orders("shoptwo").len(), 2, "db-secret-signed event books the order");
}

/// The bilingual shop: Japanese fields round-trip through the admin API, the
/// public listing carries them, /shop and /site/{lang}/shop serve the
/// storefront shell in the right language, and a JPY checkout is refused for
/// products without a yen price (before any Stripe call).
#[test]
fn test_shop_bilingual() {
    // A dummy Stripe key for the test site lets checkout reach price
    // resolution (the currency rules run before any Stripe round-trip).
    let server = TestServer::start_with_env(&[
        ("STRIPE_SECRET_KEY_JSHOP", "sk_test_dummy"),
        ("STRIPE_WEBHOOK_SECRET_JSHOP", "whsec_jshop"),
    ]);
    let admin = server.admin_token();
    let client = server.http();

    let resp = client
        .post(format!("{}/sites", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({
            "id": "jshop",
            "name": "J Shop",
            "hosts": ["jshop.example.com"],
            "public_base": "https://jshop.example.com",
            "has_shop": true,
            "langs": ["ja"],
        }))
        .send()
        .expect("create site");
    assert_eq!(resp.status().as_u16(), 200, "create: {}", resp.text().unwrap_or_default());

    let resp = client
        .put(format!("{}/shop/admin/products/lpms-b2?site=jshop", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({
            "title": "LPMS-B2 - Wireless 9-Axis IMU",
            "price_cents": 29900,
            "title_ja": "LPMS-B2 - ワイヤレス9軸IMU",
            "description_md_ja": "Bluetooth接続の9軸IMUセンサー。",
            "price_jpy": 58000,
        }))
        .send()
        .expect("upsert product");
    assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap_or_default());
    // A second product without a yen price.
    let resp = client
        .put(format!("{}/shop/admin/products/usd-only?site=jshop", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({ "title": "USD Only", "price_cents": 1000 }))
        .send()
        .expect("upsert usd-only");
    assert!(resp.status().is_success());

    let listing = client
        .get(format!("{}/shop/products", server.api_url))
        .header("Host", "jshop.example.com")
        .send()
        .expect("list")
        .json::<Value>()
        .unwrap();
    let b2 = listing["products"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["sku"] == json!("lpms-b2"))
        .expect("b2 in listing");
    assert_eq!(b2["title_ja"], json!("LPMS-B2 - ワイヤレス9軸IMU"));
    assert_eq!(b2["price_jpy"], json!(58000));

    // The storefront shell is served through /site (the marketing nginx
    // rewrites clean URLs there) in both languages.
    let shell = client
        .get(format!("{}/site/shop", server.url))
        .header("Host", "jshop.example.com")
        .send()
        .expect("shop shell")
        .text()
        .unwrap();
    assert!(shell.contains("<title>Shop - J Shop</title>"), "en shell");
    let shell = client
        .get(format!("{}/site/ja/shop", server.url))
        .header("Host", "jshop.example.com")
        .send()
        .expect("ja shop shell")
        .text()
        .unwrap();
    assert!(shell.contains("<title>ショップ - J Shop</title>"), "ja shell title");
    assert!(shell.contains(r#"<html lang="ja""#), "ja shell html lang");
    let shell = client
        .get(format!("{}/site/ja/shop/lpms-b2", server.url))
        .header("Host", "jshop.example.com")
        .send()
        .expect("ja detail shell");
    assert!(shell.status().is_success());

    // A JPY checkout of a product without a yen price is refused up front;
    // one with a yen price passes price resolution and only fails at the
    // Stripe round-trip (dummy key -> 502), proving the currency rules ran.
    let checkout = |body: Value| {
        client
            .post(format!("{}/shop/checkout", server.api_url))
            .header("Host", "jshop.example.com")
            .json(&body)
            .send()
            .expect("checkout")
    };
    let resp = checkout(json!({ "items": [{"sku": "usd-only", "qty": 1}], "currency": "jpy" }));
    assert_eq!(resp.status().as_u16(), 400);
    assert!(resp.text().unwrap_or_default().contains("Not available in JPY"));
    let resp = checkout(json!({ "items": [{"sku": "lpms-b2", "qty": 1}], "currency": "jpy" }));
    assert_eq!(resp.status().as_u16(), 502, "dummy Stripe key fails only at the API call");

    // A product with options is only sold with one of them chosen; a
    // product without options takes none.
    let resp = client
        .put(format!("{}/shop/admin/products/strap?site=jshop", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({ "title": "Strap", "price_cents": 5900, "options": [" 35cm ", "47cm", "", "108cm"] }))
        .send()
        .expect("upsert strap");
    assert!(resp.status().is_success());
    let strap = client
        .get(format!("{}/shop/products/strap", server.api_url))
        .header("Host", "jshop.example.com")
        .send()
        .expect("get strap")
        .json::<Value>()
        .unwrap();
    assert_eq!(strap["options"], json!(["35cm", "47cm", "108cm"]));
    for bad in [json!({"sku": "strap", "qty": 1}), json!({"sku": "strap", "qty": 1, "option": "50cm"}), json!({"sku": "lpms-b2", "qty": 1, "option": "47cm"})] {
        let resp = checkout(json!({ "items": [bad] }));
        assert_eq!(resp.status().as_u16(), 400);
        assert!(resp.text().unwrap_or_default().contains("Select an option"));
    }
    let resp = checkout(json!({ "items": [{"sku": "strap", "qty": 2, "option": "47cm"}], "destination_country": "KR" }));
    assert_ne!(resp.status().as_u16(), 400, "valid option passes validation");

    // A webhook stamped lang=ja books the order in Japanese.
    let event = json!({
        "type": "checkout.session.completed",
        "data": { "object": {
            "id": "cs_ja_1",
            "payment_status": "paid",
            "amount_total": 65450,
            "currency": "jpy",
            "metadata": { "site": "jshop", "lang": "ja" },
            "customer_details": { "email": "b@example.com", "name": "B", "phone": "+82101234567" },
            "collected_information": { "shipping_details": { "name": "B", "address": { "line1": "1 Road", "country": "KR" } } },
            "custom_fields": [
                { "key": "company", "type": "text", "text": { "value": "B Corp" } },
                { "key": "customsid", "type": "text", "text": { "value": "P123456789012" } },
            ],
        }}
    });
    let payload = event.to_string();
    let sig = stripe_sig("whsec_jshop", &payload, chrono_now());
    let resp = client
        .post(format!("{}/shop/webhook", server.api_url))
        .header("Stripe-Signature", sig)
        .header("Content-Type", "application/json")
        .body(payload)
        .send()
        .expect("webhook");
    assert!(resp.status().is_success());
    let orders = client
        .get(format!("{}/shop/admin/orders?site=jshop", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("orders")
        .json::<Value>()
        .unwrap();
    assert_eq!(orders["orders"][0]["lang"], json!("ja"));
    let ship = &orders["orders"][0]["ship_to"];
    assert_eq!(ship["company"], json!("B Corp"));
    assert_eq!(ship["phone"], json!("+82101234567"));
    assert_eq!(ship["customs_id"], json!("P123456789012"));
    assert_eq!(ship["address"]["country"], json!("KR"));

    // Inquiry-only mode withholds yen prices everywhere public and refuses
    // JPY checkout, while the admin catalog and USD checkout are untouched.
    let ja_get = |path: &str| {
        client
            .get(format!("{}{}", server.url, path))
            .header("Host", "jshop.example.com")
            .send()
            .expect("ja get")
            .text()
            .unwrap()
    };
    assert!(ja_get("/site/ja/shop/lpms-b2").contains(r#""priceCurrency":"JPY""#));
    assert!(ja_get("/site/ja/shop/feed.xml").contains("58000 JPY"));
    let resp = client
        .put(format!("{}/shop/admin/settings?site=jshop", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({ "ja_inquiry_only": "1" }))
        .send()
        .expect("enable inquiry mode");
    assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap_or_default());
    let listing = client
        .get(format!("{}/shop/products", server.api_url))
        .header("Host", "jshop.example.com")
        .send()
        .expect("list")
        .text()
        .unwrap();
    assert!(!listing.contains("58000"), "public listing leaks yen: {}", listing);
    let one = client
        .get(format!("{}/shop/products/lpms-b2", server.api_url))
        .header("Host", "jshop.example.com")
        .send()
        .expect("get")
        .json::<Value>()
        .unwrap();
    assert_eq!(one["price_jpy"], json!(0));
    assert_eq!(one["price_cents"], json!(29900));
    let shell = ja_get("/site/ja/shop/lpms-b2");
    assert!(shell.contains(r#""ja_inquiry":true"#), "flag reaches the client");
    assert!(!shell.contains(r#""priceCurrency":"JPY""#) && !shell.contains("58000"), "ja shell leaks yen");
    assert!(ja_get("/site/shop/lpms-b2").contains(r#""price":"299.00""#), "en JSON-LD stays");
    assert!(!ja_get("/site/ja/shop/feed.xml").contains("<item>"), "ja feed must be empty");
    let resp = checkout(json!({ "items": [{"sku": "lpms-b2", "qty": 1}], "currency": "jpy" }));
    assert_eq!(resp.status().as_u16(), 400);
    assert!(resp.text().unwrap_or_default().contains("JPY checkout is not available"));
    let resp = checkout(json!({ "items": [{"sku": "lpms-b2", "qty": 1}] }));
    assert_eq!(resp.status().as_u16(), 502, "USD checkout still reaches Stripe");
    let admin_list = client
        .get(format!("{}/shop/admin/products?site=jshop", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("admin list")
        .text()
        .unwrap();
    assert!(admin_list.contains("58000"), "admin keeps the stored yen price");

    // The email template editor: the ja preview serves the Japanese default,
    // an override (body + subject) is applied on the next preview, and reset
    // restores the defaults.
    let preview = |body: Value| {
        client
            .post(format!("{}/admin/email_templates/preview?site=jshop", server.api_url))
            .bearer_auth(&admin)
            .json(&body)
            .send()
            .expect("preview")
            .json::<Value>()
            .unwrap()
    };
    let save = |body: Value| {
        let resp = client
            .put(format!("{}/admin/email_templates?site=jshop", server.api_url))
            .bearer_auth(&admin)
            .json(&body)
            .send()
            .expect("save template");
        assert!(resp.status().is_success());
    };
    let p = preview(json!({ "id": "order_confirmation", "lang": "ja" }));
    assert!(p["markdown"].as_str().unwrap().contains("ご注文ありがとうございます"));
    assert!(p["html"].as_str().unwrap().contains("LPMS-B2"), "sample items rendered");
    assert!(p["html"].as_str().unwrap().contains("¥"), "ja sample uses yen");
    assert!(p["subject"].as_str().unwrap().contains("#42"), "sample order in subject");
    assert!(p["langs"].as_array().unwrap().iter().any(|l| l == "ja"));

    save(json!({
        "id": "order_confirmation", "lang": "ja",
        "subject": "カスタム件名 {order}",
        "body_md": "# カスタム\n\n{items}\n",
    }));
    let p = preview(json!({ "id": "order_confirmation", "lang": "ja" }));
    assert!(p["markdown"].as_str().unwrap().starts_with("# カスタム"));
    assert!(p["html"].as_str().unwrap().contains("カスタム"));
    assert_eq!(p["subject"], json!("カスタム件名 #42"));

    save(json!({ "id": "order_confirmation", "lang": "ja", "subject": "", "body_md": "" }));
    let p = preview(json!({ "id": "order_confirmation", "lang": "ja" }));
    assert!(p["markdown"].as_str().unwrap().contains("ご注文ありがとうございます"));
    assert!(p["subject"].as_str().unwrap().contains("ご注文ありがとうございます"));
}

/// The unified template editor: listing, previewing and overriding a global
/// (non-shop) template, and rejection of unknown ids.
#[test]
fn test_email_template_editor_global_templates() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    let list = client
        .get(format!("{}/admin/email_templates", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("list")
        .json::<Value>()
        .unwrap();
    let templates = list["templates"].as_array().unwrap();
    for id in ["signin_code", "password_reset", "invitation", "ticket_notification", "newsletter_confirm", "order_confirmation", "order_shipped"] {
        assert!(templates.iter().any(|t| t["id"] == json!(id)), "missing {}", id);
    }

    let preview = |body: Value| {
        client
            .post(format!("{}/admin/email_templates/preview", server.api_url))
            .bearer_auth(&admin)
            .json(&body)
            .send()
            .expect("preview")
            .json::<Value>()
            .unwrap()
    };
    let p = preview(json!({ "id": "signin_code" }));
    assert!(p["subject"].as_str().unwrap().contains("sign-in code"));
    assert!(p["html"].as_str().unwrap().contains("483920"), "sample code rendered");
    assert!(p["markdown"].as_str().unwrap().contains("{code}"));
    assert_eq!(p["subject_editable"], json!(true));

    // The ticket layout is editable, its event-specific subject is not.
    let p = preview(json!({ "id": "ticket_notification" }));
    assert_eq!(p["subject_editable"], json!(false));
    assert!(p["html"].as_str().unwrap().contains("New ticket #12"));

    // Override body + subject, verify, then reset.
    let save = |body: Value| {
        let resp = client
            .put(format!("{}/admin/email_templates", server.api_url))
            .bearer_auth(&admin)
            .json(&body)
            .send()
            .expect("save template");
        assert!(resp.status().is_success());
    };
    save(json!({
        "id": "signin_code",
        "subject": "Code {code} for {user}",
        "body_md": "# Custom code mail\n\n{{code:{code}}}\n",
    }));
    let p = preview(json!({ "id": "signin_code" }));
    assert_eq!(p["subject"], json!("Code 483920 for Taro"));
    assert!(p["markdown"].as_str().unwrap().starts_with("# Custom code mail"));
    save(json!({ "id": "signin_code", "subject": "", "body_md": "" }));
    let p = preview(json!({ "id": "signin_code" }));
    assert!(p["subject"].as_str().unwrap().contains("sign-in code"));

    // Unknown template ids and languages are rejected.
    let resp = client
        .post(format!("{}/admin/email_templates/preview", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({ "id": "nope" }))
        .send()
        .expect("preview");
    assert_eq!(resp.status().as_u16(), 400);
    let resp = client
        .post(format!("{}/admin/email_templates/preview", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({ "id": "signin_code", "lang": "ja" }))
        .send()
        .expect("preview");
    assert_eq!(resp.status().as_u16(), 400);

    // The editor is admin-only.
    let resp = client
        .get(format!("{}/admin/email_templates", server.api_url))
        .send()
        .expect("list unauthenticated");
    assert_eq!(resp.status().as_u16(), 401);
}

/// The Merchant Center feed: en and ja variants carry the right currency,
/// products without a yen price stay out of the ja feed, pre-order items are
/// omitted entirely, and the /shop/{sku} shell carries the product JSON-LD
/// Google verifies against the feed.
#[test]
fn test_shop_merchant_feed() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    let resp = client
        .post(format!("{}/sites", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({
            "id": "feedshop",
            "name": "Feed Shop",
            "hosts": ["feedshop.example.com"],
            "public_base": "https://feedshop.example.com",
            "has_shop": true,
            "langs": ["ja"],
        }))
        .send()
        .expect("create site");
    assert_eq!(resp.status().as_u16(), 200, "create: {}", resp.text().unwrap_or_default());

    let upsert = |sku: &str, body: Value| {
        let resp = client
            .put(format!("{}/shop/admin/products/{}?site=feedshop", server.api_url, sku))
            .bearer_auth(&admin)
            .json(&body)
            .send()
            .expect("upsert product");
        assert!(resp.status().is_success(), "{}: {}", sku, resp.text().unwrap_or_default());
    };
    upsert("lpms-b2", json!({
        "title": "LPMS-B2 - Wireless 9-Axis IMU",
        "description_md": "Bluetooth 9-axis IMU sensor.",
        "price_cents": 29900,
        "title_ja": "LPMS-B2 - ワイヤレス9軸IMU",
        "description_md_ja": "Bluetooth接続の9軸IMUセンサー。",
        "price_jpy": 58000,
    }));
    upsert("usd-only", json!({ "title": "USD Only", "price_cents": 1000 }));
    upsert("xicap-avp", json!({
        "title": "Xicap - Spatial Tracker (Pre-order - ships Nov 2026)",
        "price_cents": 19900,
        "price_jpy": 39000,
    }));

    let feed = client
        .get(format!("{}/shop/feed.xml", server.url))
        .header("Host", "feedshop.example.com")
        .send()
        .expect("en feed");
    assert_eq!(feed.status().as_u16(), 200);
    let ct = feed.headers()[reqwest::header::CONTENT_TYPE].to_str().unwrap().to_string();
    assert!(ct.starts_with("application/xml"), "content type: {}", ct);
    let body = feed.text().unwrap();
    assert!(body.contains("<g:id>lpms-b2</g:id>"), "en feed: {}", body);
    assert!(body.contains("<g:title>LPMS-B2 - Wireless 9-Axis IMU</g:title>"));
    assert!(body.contains("<g:price>299.00 USD</g:price>"));
    assert!(body.contains("<g:link>https://feedshop.example.com/shop/lpms-b2</g:link>"));
    assert!(body.contains("<g:id>usd-only</g:id>"));
    assert!(!body.contains("xicap-avp"), "pre-order item must stay out of the feed");

    // The ja feed through the marketing rewrite: JPY prices, ja titles, and
    // no items that lack a yen price.
    let body = client
        .get(format!("{}/site/ja/shop/feed.xml", server.url))
        .header("Host", "feedshop.example.com")
        .send()
        .expect("ja feed")
        .text()
        .unwrap();
    assert!(body.contains("<g:title>LPMS-B2 - ワイヤレス9軸IMU</g:title>"), "ja feed: {}", body);
    assert!(body.contains("<g:price>58000 JPY</g:price>"));
    assert!(body.contains("<g:link>https://feedshop.example.com/ja/shop/lpms-b2</g:link>"));
    assert!(!body.contains("usd-only"), "no yen price -> not in the ja feed");

    // The product detail shell carries a single Product JSON-LD block.
    let body = client
        .get(format!("{}/site/shop/lpms-b2", server.url))
        .header("Host", "feedshop.example.com")
        .send()
        .expect("en detail shell")
        .text()
        .unwrap();
    assert!(body.contains(r#""@type":"Product""#), "en shell: {}", body);
    assert!(body.contains(r#""sku":"lpms-b2""#));
    assert!(body.contains(r#""price":"299.00""#));
    let body = client
        .get(format!("{}/site/ja/shop/lpms-b2", server.url))
        .header("Host", "feedshop.example.com")
        .send()
        .expect("ja detail shell")
        .text()
        .unwrap();
    assert!(body.contains(r#""price":"58000""#), "ja shell: {}", body);
    assert!(body.contains(r#""priceCurrency":"JPY""#));
    // The storefront listing and success/cancel shells stay LD-free.
    let body = client
        .get(format!("{}/site/shop", server.url))
        .header("Host", "feedshop.example.com")
        .send()
        .expect("listing shell")
        .text()
        .unwrap();
    assert!(!body.contains(r#""@type":"Product""#));
}

fn chrono_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Failed password logins are counted per account, not just per IP: after 8
/// misses the account locks and even the correct password is rejected with
/// 429 until the window drains.
#[test]
fn test_login_account_lockout() {
    let server = TestServer::start();
    let client = server.http();

    for _ in 0..8 {
        let resp = client
            .post(format!("{}/auth/login", server.api_url))
            .json(&json!({"username": "admin", "password": "wrong-password"}))
            .send()
            .expect("login");
        assert_eq!(resp.status().as_u16(), 401);
    }

    let resp = client
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "admin", "password": "changeme"}))
        .send()
        .expect("login");
    assert_eq!(resp.status().as_u16(), 429);
    let body = resp.json::<Value>().expect("json");
    assert!(
        body["error"].as_str().unwrap_or("").contains("failed login"),
        "expected account-lockout message, got: {}",
        body
    );
}

/// Wrong sign-in code guesses are counted per account: after 5 misses the
/// exchange endpoint returns 429 for that account instead of another generic
/// 401, independent of the per-IP limit.
#[test]
fn test_signin_code_guess_lockout() {
    let server = TestServer::start();
    let client = server.http();

    for _ in 0..5 {
        let resp = client
            .post(format!("{}/auth/signin-code", server.api_url))
            .json(&json!({"username": "admin", "code": "000000"}))
            .send()
            .expect("signin-code");
        assert_eq!(resp.status().as_u16(), 401);
    }

    let resp = client
        .post(format!("{}/auth/signin-code", server.api_url))
        .json(&json!({"username": "admin", "code": "000000"}))
        .send()
        .expect("signin-code");
    assert_eq!(resp.status().as_u16(), 429);

    // A different account is unaffected by admin's lockout.
    let resp = client
        .post(format!("{}/auth/signin-code", server.api_url))
        .json(&json!({"username": "someone-else", "code": "000000"}))
        .send()
        .expect("signin-code");
    assert_eq!(resp.status().as_u16(), 401);
}

/// Renaming a user migrates every username-keyed row: license assignments,
/// API tokens (and the auth cache), and flags self-renames so the UI can
/// force a re-login.
#[test]
fn test_rename_user_migrates_everything() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    client
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({
            "username": "old_name",
            "email": "old@example.com",
            "role": "user",
            "password": "oldpass123",
        }))
        .send()
        .expect("create user")
        .error_for_status()
        .expect("create user ok");

    // Assign a license and mint an API token as that user.
    let key = server.create_license(&admin, false);
    client
        .post(format!("{}/licenses/{}/users", server.api_url, key))
        .bearer_auth(&admin)
        .json(&json!({"username": "old_name"}))
        .send()
        .expect("assign")
        .error_for_status()
        .expect("assign ok");

    let user_jwt = client
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "old_name", "password": "oldpass123"}))
        .send()
        .expect("login")
        .json::<Value>()
        .expect("json")["token"]
        .as_str()
        .expect("token")
        .to_string();
    // Minting a PAT is gated on the forced password change being done.
    let resp = client
        .post(format!("{}/auth/api-tokens", server.api_url))
        .bearer_auth(&user_jwt)
        .json(&json!({"name": "ci"}))
        .send()
        .expect("mint token before password change");
    assert_eq!(
        resp.status().as_u16(),
        403,
        "must-change-password account cannot mint API tokens"
    );
    let user_jwt = client
        .post(format!("{}/auth/change-password", server.api_url))
        .bearer_auth(&user_jwt)
        .json(&json!({"current_password": "oldpass123", "new_password": "oldpass123x"}))
        .send()
        .expect("change password")
        .json::<Value>()
        .expect("json")["token"]
        .as_str()
        .expect("fresh token")
        .to_string();
    let api_token = client
        .post(format!("{}/auth/api-tokens", server.api_url))
        .bearer_auth(&user_jwt)
        .json(&json!({"name": "ci"}))
        .send()
        .expect("mint token")
        .json::<Value>()
        .expect("json")["token"]
        .as_str()
        .expect("token")
        .to_string();

    // Rename via admin.
    let resp = client
        .post(format!("{}/auth/users/old_name/rename", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"new_username": "new_name"}))
        .send()
        .expect("rename");
    let body = resp.json::<Value>().expect("json");
    assert_eq!(body["status"], json!("OK"));
    assert_eq!(body["self_renamed"], json!(false));

    // The old-name JWT no longer resolves to an existing account - the
    // token-version check rejects it outright.
    let mine = client
        .get(format!("{}/my/licenses", server.api_url))
        .bearer_auth(&user_jwt)
        .send()
        .expect("my licenses");
    assert_eq!(mine.status().as_u16(), 401, "old-name JWT must be rejected");

    // The API token still works and resolves to the new name.
    let mine = client
        .get(format!("{}/my/licenses", server.api_url))
        .bearer_auth(&api_token)
        .send()
        .expect("my licenses via api token")
        .json::<Value>()
        .expect("json");
    assert_eq!(mine.as_array().expect("array").len(), 1);

    // Fresh login under the new name sees the license.
    let new_jwt = client
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "new_name", "password": "oldpass123x"}))
        .send()
        .expect("relogin")
        .json::<Value>()
        .expect("json")["token"]
        .as_str()
        .expect("token")
        .to_string();
    let mine = client
        .get(format!("{}/my/licenses", server.api_url))
        .bearer_auth(&new_jwt)
        .send()
        .expect("my licenses new name")
        .json::<Value>()
        .expect("json");
    assert_eq!(mine.as_array().expect("array").len(), 1);
}

/// Rename onto a name that still has orphaned membership rows (e.g. from a
/// deleted account) must merge instead of failing: one surviving row, and
/// the whole rename stays atomic.
#[test]
fn test_rename_user_merges_conflicting_memberships() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    for name in ["merge_x", "merge_y"] {
        client
            .post(format!("{}/auth/users", server.api_url))
            .bearer_auth(&admin)
            .json(&json!({
                "username": name,
                "email": format!("{}@example.com", name),
                "role": "user",
                "password": "mergepass123",
            }))
            .send()
            .expect("create user")
            .error_for_status()
            .expect("create user ok");
    }

    let ws = client
        .post(format!("{}/workspaces", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"name": "Merge WS", "product": "fusionhub", "description": ""}))
        .send()
        .expect("create ws")
        .json::<Value>()
        .expect("ws json");
    let ws_id = ws["id"].as_str().expect("ws id").to_string();

    for name in ["merge_x", "merge_y"] {
        client
            .post(format!("{}/workspaces/{}/members", server.api_url, ws_id))
            .bearer_auth(&admin)
            .json(&json!({"username": name}))
            .send()
            .expect("add member")
            .error_for_status()
            .expect("add member ok");
    }

    // Push a config revision as merge_y so the rename has authorship to migrate.
    let merge_y_jwt = client
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "merge_y", "password": "mergepass123"}))
        .send()
        .expect("login merge_y")
        .json::<Value>()
        .expect("json")["token"]
        .as_str()
        .expect("token")
        .to_string();
    // Clear the must-change-password bootstrap gate so the push isn't 403'd.
    // Adopt the fresh token (the change revokes the login token).
    let merge_y_jwt = client
        .post(format!("{}/auth/change-password", server.api_url))
        .bearer_auth(&merge_y_jwt)
        .json(&json!({"current_password": "mergepass123", "new_password": "mergepass456"}))
        .send()
        .expect("change pw")
        .error_for_status()
        .expect("change pw ok")
        .json::<Value>()
        .expect("json")["token"]
        .as_str()
        .expect("token")
        .to_string();
    client
        .post(format!("{}/workspaces/{}/configs", server.api_url, ws_id))
        .bearer_auth(&merge_y_jwt)
        .json(&json!({"config_json": "{}", "name": "test rev", "description": ""}))
        .send()
        .expect("push config")
        .error_for_status()
        .expect("push config ok");

    // Deleting merge_x leaves its membership row orphaned (no FK on username).
    client
        .delete(format!("{}/auth/users/merge_x", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("delete user")
        .error_for_status()
        .expect("delete ok");

    // Rename merge_y -> merge_x: must merge with the orphan row, not 500.
    let resp = client
        .post(format!("{}/auth/users/merge_y/rename", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"new_username": "merge_x"}))
        .send()
        .expect("rename");
    assert!(resp.status().is_success(), "rename: {}", resp.text().unwrap_or_default());

    let ws = client
        .get(format!("{}/workspaces/{}", server.api_url, ws_id))
        .bearer_auth(&admin)
        .send()
        .expect("get ws")
        .json::<Value>()
        .expect("ws json");
    let members: Vec<&str> = ws["members"]
        .as_array()
        .expect("members")
        .iter()
        .map(|m| m["username"].as_str().unwrap())
        .collect();
    let merge_rows: Vec<_> = members.iter().filter(|u| **u == "merge_x").collect();
    assert_eq!(merge_rows.len(), 1, "exactly one surviving membership: {:?}", members);

    // Config-revision authorship follows the rename.
    let configs = client
        .get(format!("{}/workspaces/{}/configs", server.api_url, ws_id))
        .bearer_auth(&admin)
        .send()
        .expect("list configs")
        .json::<Value>()
        .expect("configs json");
    let revs = configs["configs"]
        .as_array()
        .or_else(|| configs.as_array())
        .expect("configs array")
        .clone();
    assert!(!revs.is_empty(), "expected a config revision: {}", configs);
    assert_eq!(revs[0]["author"], json!("merge_x"), "author must follow rename: {}", configs);
}

/// A site admin who is not a member of a workspace must still have full access
/// (read detail, manage members, push configs) - the same as an owner/editor
/// member. Non-admin non-members stay denied.
#[test]
fn test_admin_non_member_has_full_workspace_access() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    // Admin creates a workspace (auto-added as a member), then removes its own
    // membership so it is a pure non-member site admin.
    let ws_id = client
        .post(format!("{}/workspaces", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"name": "Admin Access WS", "product": "fusionhub", "description": ""}))
        .send()
        .expect("create ws")
        .json::<Value>()
        .expect("ws json")["id"]
        .as_str()
        .expect("ws id")
        .to_string();

    client
        .delete(format!("{}/workspaces/{}/members/admin", server.api_url, ws_id))
        .bearer_auth(&admin)
        .send()
        .expect("remove self membership")
        .error_for_status()
        .expect("remove ok");

    // Non-member admin can still read the workspace detail.
    let resp = client
        .get(format!("{}/workspaces/{}", server.api_url, ws_id))
        .bearer_auth(&admin)
        .send()
        .expect("get ws");
    assert!(resp.status().is_success(), "admin get ws: {}", resp.text().unwrap_or_default());
    let ws = resp.json::<Value>().expect("ws json");
    assert_eq!(ws["name"], json!("Admin Access WS"), "admin sees workspace detail: {}", ws);

    // ... and manage members.
    client
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"username": "regular_u", "email": "regular_u@example.com", "role": "user", "password": "regularpass123"}))
        .send()
        .expect("create user")
        .error_for_status()
        .expect("create user ok");
    let resp = client
        .post(format!("{}/workspaces/{}/members", server.api_url, ws_id))
        .bearer_auth(&admin)
        .json(&json!({"username": "regular_u"}))
        .send()
        .expect("add member");
    assert!(resp.status().is_success(), "admin add member: {}", resp.text().unwrap_or_default());

    // ... and push a config (write access comes with membership).
    let resp = client
        .post(format!("{}/workspaces/{}/configs", server.api_url, ws_id))
        .bearer_auth(&admin)
        .json(&json!({"config_json": "{}", "name": "admin rev", "description": ""}))
        .send()
        .expect("push config");
    assert_eq!(resp.status().as_u16(), 201, "admin push config: {}", resp.text().unwrap_or_default());

    // A non-admin who is not a member is still denied.
    client
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"username": "outsider", "email": "outsider@example.com", "role": "user", "password": "outsiderpass123"}))
        .send()
        .expect("create outsider")
        .error_for_status()
        .expect("create outsider ok");
    let outsider_jwt = client
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "outsider", "password": "outsiderpass123"}))
        .send()
        .expect("login outsider")
        .json::<Value>()
        .expect("json")["token"]
        .as_str()
        .expect("token")
        .to_string();
    let outsider_jwt = client
        .post(format!("{}/auth/change-password", server.api_url))
        .bearer_auth(&outsider_jwt)
        .json(&json!({"current_password": "outsiderpass123", "new_password": "outsiderpass456"}))
        .send()
        .expect("change pw")
        .error_for_status()
        .expect("change pw ok")
        .json::<Value>()
        .expect("json")["token"]
        .as_str()
        .expect("token")
        .to_string();
    let resp = client
        .get(format!("{}/workspaces/{}", server.api_url, ws_id))
        .bearer_auth(&outsider_jwt)
        .send()
        .expect("outsider get ws");
    assert_eq!(resp.status().as_u16(), 403, "non-admin non-member must be denied");
}

/// Admins can promote a user to admin and demote them back, but cannot change
/// their own role (self-lockout guard). Invalid roles and unknown users are
/// rejected.
#[test]
fn test_set_user_role() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    client
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"username": "promote_me", "email": "promote_me@example.com", "role": "user", "password": "promotepass123"}))
        .send()
        .expect("create user")
        .error_for_status()
        .expect("create user ok");

    let role_of = |username: &str| -> String {
        client
            .get(format!("{}/auth/users", server.api_url))
            .bearer_auth(&admin)
            .send()
            .expect("list users")
            .json::<Value>()
            .expect("json")
            .as_array()
            .expect("array")
            .iter()
            .find(|u| u["username"] == json!(username))
            .expect("user present")["role"]
            .as_str()
            .expect("role")
            .to_string()
    };

    assert_eq!(role_of("promote_me"), "user");

    // Promote, then demote.
    let resp = client
        .put(format!("{}/auth/users/promote_me/role", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"role": "admin"}))
        .send()
        .expect("promote");
    assert!(resp.status().is_success(), "promote: {}", resp.text().unwrap_or_default());
    assert_eq!(role_of("promote_me"), "admin");

    let resp = client
        .put(format!("{}/auth/users/promote_me/role", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"role": "user"}))
        .send()
        .expect("demote");
    assert!(resp.status().is_success(), "demote: {}", resp.text().unwrap_or_default());
    assert_eq!(role_of("promote_me"), "user");

    // Cannot change own role.
    let resp = client
        .put(format!("{}/auth/users/admin/role", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"role": "user"}))
        .send()
        .expect("self role");
    assert_eq!(resp.status().as_u16(), 400, "self role-change must be rejected");
    // The bootstrap account is seeded as an owner - ownership can only be
    // granted by an owner, so a fresh install must start with one.
    assert_eq!(role_of("admin"), "owner", "seeded account must keep its role");

    // Invalid role rejected.
    let resp = client
        .put(format!("{}/auth/users/promote_me/role", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"role": "superuser"}))
        .send()
        .expect("bad role");
    assert_eq!(resp.status().as_u16(), 400, "invalid role must be rejected");

    // Unknown user -> 404.
    let resp = client
        .put(format!("{}/auth/users/ghost/role", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"role": "admin"}))
        .send()
        .expect("ghost role");
    assert_eq!(resp.status().as_u16(), 404, "unknown user must 404");
}

/// A `site_admin` edits the sites granted to them and nothing else: other
/// sites, and every company-facing admin surface, stay closed.
#[test]
fn test_site_password_locks_the_whole_site() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let http = server.http();
    let api = &server.api_url;
    const HOST: &str = "venicerobotics.co";

    http.post(format!("{}/sites", api)).bearer_auth(&admin)
        .json(&json!({ "id": "venice", "name": "Venice Robotics", "hosts": [HOST], "public_base": "https://venicerobotics.co" }))
        .send().expect("create site").error_for_status().expect("create site ok");
    http.put(format!("{}/website/pages/home?site=venice", api)).bearer_auth(&admin)
        .json(&json!({ "title": "Home", "body_md": "# Venice Robotics secret plans" }))
        .send().expect("page").error_for_status().expect("page ok");
    http.post(format!("{}/auth/users", api)).bearer_auth(&admin)
        .json(&json!({
            "username": "student", "email": "student@example.com", "role": "site_admin",
            "first_name": "Sam", "last_name": "Student", "password": "studentpw123", "sites": ["venice"],
        }))
        .send().expect("create student").error_for_status().expect("student ok");
    let student = server.elevated_token("student", "studentpw123");

    let set_password = |token: &str, site: &str, pw: &str| {
        http.put(format!("{}/site/admin/settings?site={}", api, site)).bearer_auth(token)
            .json(&json!({ "access_password": pw })).send().expect("set password").status().as_u16()
    };
    // Anonymous fetch: (status, body, Set-Cookie).
    let fetch = |url: String, host: Option<&str>, cookie: Option<&str>| {
        let mut req = http.get(url);
        if let Some(h) = host { req = req.header("Host", h); }
        if let Some(c) = cookie { req = req.header("Cookie", c); }
        let resp = req.send().expect("fetch");
        let set_cookie = resp.headers().get("set-cookie").map(|v| v.to_str().unwrap().to_string());
        (resp.status().as_u16(), resp.text().unwrap_or_default(), set_cookie)
    };
    let unlock = |pw: &str| {
        let resp = http.post(format!("{}/site-access", api)).header("Host", HOST)
            .json(&json!({ "password": pw })).send().expect("unlock");
        let cookie = resp.headers().get("set-cookie").map(|v| v.to_str().unwrap().to_string());
        (resp.status().as_u16(), cookie)
    };

    // Open by default; only a full admin may lock it, and never the default site.
    assert_eq!(fetch(format!("{}/site/home", server.url), Some(HOST), None).0, 200);
    assert_eq!(unlock("anything").0, 401, "an open site has nothing to unlock");
    assert_eq!(set_password(&student, "venice", "robots"), 403);
    assert_eq!(set_password(&admin, "xikaku", "robots"), 400);
    assert_eq!(set_password(&admin, "venice", "robots"), 200);

    // Every public surface of the site is locked, by host and by ?site=.
    let (code, body, _) = fetch(format!("{}/site/home", server.url), Some(HOST), None);
    assert_eq!(code, 401);
    assert!(body.contains("type=\"password\"") && !body.contains("secret plans"), "{}", body);
    for (url, host) in [
        (format!("{}/site", server.url), Some(HOST)),
        (format!("{}/site/home?site=venice", server.url), None),
        (format!("{}/site/home?site=xikaku", server.url), Some(HOST)),
        (format!("{}/site/home?site=xikaku&site=venice", server.url), None),
        (format!("{}/site/home?site=venice&page=x", server.url), None),
        (format!("{}/website/pages?site=venice", api), None),
        (format!("{}/website/pages/home", api), Some(HOST)),
        (format!("{}/website/assets/logo.png?site=venice", api), None),
        (format!("{}/site/blog/rss.xml", server.url), Some(HOST)),
        (format!("{}/sitemap.xml", server.url), Some(HOST)),
        (format!("{}/llms.txt", server.url), Some(HOST)),
        (format!("{}/robots.txt", server.url), Some(HOST)),
        (format!("{}/static/logo.png", server.url), Some(HOST)),
        (format!("{}/shop", server.url), Some(HOST)),
        (format!("{}/shop/products?site=venice", api), None),
    ] {
        let (code, body, _) = fetch(url.clone(), host, None);
        assert_eq!(code, 401, "{} must be locked", url);
        assert!(!body.contains("secret plans"), "{} leaked content", url);
    }
    // Other sites and the health probe are untouched.
    assert_eq!(fetch(format!("{}/site", server.url), None, None).0, 200);
    assert_eq!(fetch(format!("{}/health", server.url), Some(HOST), None).0, 200);

    // The right password yields a cookie that opens the site.
    assert_eq!(unlock("wrong"), (401, None));
    let (code, cookie) = unlock("robots");
    assert_eq!(code, 200);
    let cookie = cookie.expect("unlock sets a cookie");
    assert!(cookie.contains("HttpOnly") && cookie.contains("Secure"), "{}", cookie);
    let cookie = cookie.split(';').next().unwrap().to_string();
    let (code, body, _) = fetch(format!("{}/site/home", server.url), Some(HOST), Some(&cookie));
    assert_eq!(code, 200);
    assert!(body.contains("secret plans"));
    assert_eq!(fetch(format!("{}/site/home", server.url), Some(HOST), Some("susi_site_venice=deadbeef")).0, 401);

    // The site's admins pass on their session and are handed the cookie.
    for token in [&admin, &student] {
        let resp = http.get(format!("{}/website/pages?site=venice", api)).bearer_auth(token).send().expect("admin read");
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.headers().get("set-cookie").map(|v| v.to_str().unwrap().split(';').next().unwrap()), Some(cookie.as_str()));
    }
    let resp = http.post(format!("{}/auth/login", api)).header("Host", HOST)
        .json(&json!({ "username": "student", "password": "nope" })).send().expect("login");
    assert!(resp.text().unwrap().contains("Invalid credentials"), "sign-in endpoints stay reachable on a locked host");

    // A new password invalidates old cookies; clearing it reopens the site.
    assert_eq!(set_password(&admin, "venice", "gears"), 200);
    assert_eq!(fetch(format!("{}/site/home", server.url), Some(HOST), Some(&cookie)).0, 401);
    assert_eq!(set_password(&admin, "venice", ""), 200);
    assert_eq!(fetch(format!("{}/site/home", server.url), Some(HOST), None).0, 200);
}

#[test]
fn test_site_admin_is_scoped_to_granted_sites() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let http = server.http();
    let api = &server.api_url;

    let resp = http.post(format!("{}/sites", api)).bearer_auth(&admin)
        .json(&json!({
            "id": "venice",
            "name": "Venice Robotics",
            "hosts": ["venicerobotics.co"],
            "public_base": "https://venicerobotics.co",
        }))
        .send().expect("create site");
    assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap_or_default());

    // A hidden company page the student must never be able to read.
    http.put(format!("{}/website/pages/internal?site=xikaku", api)).bearer_auth(&admin)
        .json(&json!({ "title": "Internal", "body_md": "company draft", "hidden": true }))
        .send().expect("company page").error_for_status().expect("company page ok");

    // The grant is mandatory and must name real sites.
    let create = |sites: Value| {
        http.post(format!("{}/auth/users", api)).bearer_auth(&admin)
            .json(&json!({
                "username": "student", "email": "student@example.com", "role": "site_admin",
                "first_name": "Sam", "last_name": "Student",
                "password": "studentpw123", "sites": sites,
            }))
            .send().expect("create student").status().as_u16()
    };
    assert_eq!(create(json!([])), 400, "a site admin without sites must be rejected");
    assert_eq!(create(json!(["nope"])), 400, "unknown sites must be rejected");
    assert_eq!(create(json!(["venice", "venice"])), 200);

    let user_row = |name: &str| -> Value {
        http.get(format!("{}/auth/users", api)).bearer_auth(&admin)
            .send().expect("list users").json::<Value>().unwrap()
            .as_array().unwrap().iter().find(|u| u["username"] == name).cloned().expect("user row")
    };
    assert_eq!(user_row("student")["role"], json!("site_admin"));
    assert_eq!(user_row("student")["admin_sites"], json!(["venice"]));

    let put_page = |token: &str, site: &str, slug: &str, body: Value| {
        http.put(format!("{}/website/pages/{}?site={}", api, slug, site)).bearer_auth(token)
            .json(&body).send().expect("put page").status().as_u16()
    };
    let home = json!({ "title": "Home", "body_md": "# Venice Robotics" });

    // Like every admin, a site admin needs a changed password and 2FA first.
    let raw = server.login_token("student", "studentpw123");
    assert_eq!(put_page(&raw, "venice", "home", home.clone()), 403);
    let status = http.get(format!("{}/auth/status", api)).bearer_auth(&raw)
        .send().expect("status").json::<Value>().unwrap();
    assert_eq!(status["must_enable_totp"], json!(true));

    let student = server.elevated_token("student", "studentpw123");
    let status = http.get(format!("{}/auth/status", api)).bearer_auth(&student)
        .send().expect("status").json::<Value>().unwrap();
    assert_eq!(status["role"], json!("site_admin"));
    assert_eq!(status["admin_sites"], json!(["venice"]));

    // Their own site: pages, drafts, settings, redirects and assets all work.
    assert_eq!(put_page(&student, "venice", "home", home.clone()), 200);
    assert_eq!(put_page(&student, "venice", "draft", json!({ "title": "Draft", "body_md": "wip", "hidden": true })), 200);
    let pages = http.get(format!("{}/website/pages?site=venice", api)).bearer_auth(&student)
        .send().expect("own pages").json::<Value>().unwrap();
    let slugs: Vec<_> = pages["pages"].as_array().unwrap().iter().map(|p| p["slug"].as_str().unwrap()).collect();
    assert!(slugs.contains(&"draft"), "a site admin sees their own drafts: {:?}", slugs);
    let listed: Vec<_> = pages["sites"].as_array().unwrap().iter().map(|s| s["id"].as_str().unwrap()).collect();
    assert_eq!(listed, vec!["venice"], "the site switcher only offers granted sites");
    let rendered = http.get(format!("{}/site/home", server.url)).header("Host", "venicerobotics.co")
        .send().expect("render").text().unwrap();
    assert!(rendered.contains("Venice Robotics"));

    let own = |method: reqwest::Method, path: &str, body: Value| {
        http.request(method, format!("{}{}", api, path)).bearer_auth(&student)
            .json(&body).send().expect("student request").status().as_u16()
    };
    use reqwest::Method as M;
    assert_eq!(own(M::GET, "/site/admin/settings?site=venice", json!({})), 200);
    assert_eq!(own(M::PUT, "/site/admin/settings?site=venice", json!({ "theme_mode": "dark" })), 200);
    assert_eq!(own(M::PUT, "/website/redirects?site=venice", json!({ "from_path": "/old", "to_path": "/home" })), 200);
    assert_eq!(own(M::GET, "/website/admin/assets?site=venice", json!({})), 200);
    assert_eq!(own(M::GET, "/website/pages/home/revisions?site=venice", json!({})), 200);
    let sites = http.get(format!("{}/sites", api)).bearer_auth(&student)
        .send().expect("sites").json::<Value>().unwrap();
    let ids: Vec<_> = sites["sites"].as_array().unwrap().iter().map(|s| s["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["venice"]);

    // Every other site is closed, whether named or reached as the default.
    assert_eq!(put_page(&student, "xikaku", "home", home.clone()), 403);
    assert_eq!(put_page(&student, "lpr", "home", home.clone()), 403);
    let resp = http.put(format!("{}/website/pages/home", api)).bearer_auth(&student)
        .json(&home).send().expect("default site");
    assert_eq!(resp.status().as_u16(), 403, "the default site must not be writable");
    for (method, path, body) in [
        (M::GET, "/site/admin/settings?site=xikaku", json!({})),
        (M::PUT, "/site/admin/settings?site=xikaku", json!({ "theme_mode": "dark" })),
        (M::PUT, "/website/redirects?site=xikaku", json!({ "from_path": "/a", "to_path": "/b" })),
        (M::GET, "/website/redirects?site=xikaku", json!({})),
        (M::GET, "/website/admin/assets?site=xikaku", json!({})),
        (M::DELETE, "/website/pages/internal?site=xikaku", json!({})),
        (M::POST, "/website/pages/internal/visibility?site=xikaku", json!({ "hidden": false })),
        (M::POST, "/website/pages/internal/rename?site=xikaku", json!({ "new_slug": "public" })),
        (M::GET, "/website/pages/internal/revisions?site=xikaku", json!({})),
        (M::DELETE, "/website/assets/logo.png?site=xikaku", json!({})),
    ] {
        assert_eq!(own(method.clone(), path, body), 403, "{} {} must be denied", method, path);
    }
    let resp = http.get(format!("{}/website/pages/internal?site=xikaku", api)).bearer_auth(&student)
        .send().expect("foreign hidden page");
    assert_eq!(resp.status().as_u16(), 404, "hidden pages of other sites stay hidden");
    let foreign = http.get(format!("{}/website/pages?site=xikaku", api)).bearer_auth(&student)
        .send().expect("foreign pages").json::<Value>().unwrap();
    assert!(
        foreign["pages"].as_array().unwrap().iter().all(|p| p["slug"] != "internal"),
        "hidden pages of other sites must not be listed"
    );

    // The rest of the backend: users, licenses, shop, newsletter, backups,
    // audit, releases, tickets, email templates and the site registry.
    let evil_site = json!({
        "id": "evil", "name": "Evil", "hosts": ["evil.example.com"], "public_base": "https://evil.example.com",
    });
    for (method, path, body) in [
        (M::GET, "/auth/users", json!({})),
        (M::POST, "/auth/users", json!({ "username": "x", "email": "x@example.com", "role": "admin", "password": "xpassword123" })),
        (M::PUT, "/auth/users/student/role", json!({ "role": "admin" })),
        (M::GET, "/auth/api-tokens/all", json!({})),
        (M::GET, "/licenses", json!({})),
        (M::POST, "/licenses", json!({ "customer": "Evil", "days": 30, "features": [] })),
        (M::GET, "/releases", json!({})),
        (M::GET, "/shop/admin/orders", json!({})),
        (M::GET, "/shop/admin/products", json!({})),
        (M::GET, "/shop/admin/settings?site=venice", json!({})),
        (M::GET, "/newsletter/issues", json!({})),
        (M::GET, "/newsletter/audience", json!({})),
        (M::GET, "/admin/backup/status", json!({})),
        (M::GET, "/admin/email_templates", json!({})),
        (M::GET, "/admin/tickets", json!({})),
        (M::GET, "/audit", json!({})),
        (M::POST, "/sites", evil_site.clone()),
        (M::PUT, "/sites/venice", evil_site.clone()),
        (M::POST, "/website/redirects/import?site=venice", json!({ "redirects": [] })),
    ] {
        assert_eq!(own(method.clone(), path, body), 403, "{} {} must be denied", method, path);
    }
    let resp = http.post(format!("{}/website/import?site=venice", api)).bearer_auth(&student)
        .header("content-type", "multipart/form-data; boundary=XB")
        .body("--XB\r\nContent-Disposition: form-data; name=\"manifest\"\r\n\r\n{}\r\n--XB--\r\n")
        .send().expect("bulk import");
    assert_eq!(resp.status().as_u16(), 403, "the bulk importer stays full-admin");
    let workspaces = http.get(format!("{}/workspaces", api)).bearer_auth(&student)
        .send().expect("workspaces").json::<Value>().unwrap();
    assert_eq!(workspaces["workspaces"], json!([]), "no workspace is visible");

    // A byline publishes the account's real name, so it cannot be borrowed.
    let post = |author: Value| {
        put_page(&student, "venice", "news", json!({
            "title": "News", "body_md": "hello", "page_kind": "post", "author_username": author,
        }))
    };
    assert_eq!(post(json!("admin")), 403, "a site admin cannot sign as someone else");
    assert_eq!(post(json!("")), 200);
    let news = http.get(format!("{}/website/pages/news?site=venice", api)).bearer_auth(&student)
        .send().expect("news").json::<Value>().unwrap();
    assert_eq!(news["author_username"], json!("student"));
    assert_eq!(post(json!("student")), 200);

    // Moving the grant moves the access; dropping the role removes it.
    let set_role = |body: Value| {
        http.put(format!("{}/auth/users/student/role", api)).bearer_auth(&admin)
            .json(&body).send().expect("set role").status().as_u16()
    };
    assert_eq!(set_role(json!({ "role": "site_admin" })), 400, "the grant cannot be emptied");
    assert_eq!(set_role(json!({ "role": "site_admin", "sites": ["lpr"] })), 200);
    assert_eq!(put_page(&student, "venice", "home", home.clone()), 403);
    assert_eq!(put_page(&student, "lpr", "student-page", home.clone()), 200);
    assert_eq!(set_role(json!({ "role": "user", "sites": ["lpr"] })), 200);
    assert_eq!(user_row("student")["admin_sites"], json!([]), "a plain user keeps no grant");
    assert_eq!(put_page(&student, "lpr", "student-page", home.clone()), 403);
    assert_eq!(own(M::GET, "/sites", json!({})), 403);
}

// ---------------------------------------------------------------------------
// Dropbox backup tests (mock Dropbox server)
// ---------------------------------------------------------------------------

mod mock_dropbox {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::{Form, Json, Router};
    use serde_json::{json, Value};

    #[derive(Default)]
    pub struct MockState {
        pub files: Mutex<HashMap<String, Vec<u8>>>,
        pub sessions: Mutex<HashMap<String, Vec<u8>>>,
        pub next_session: Mutex<u64>,
    }

    fn api_arg(headers: &HeaderMap) -> Value {
        headers
            .get("Dropbox-API-Arg")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or(Value::Null)
    }

    async fn oauth_token(Form(form): Form<HashMap<String, String>>) -> (StatusCode, Json<Value>) {
        match form.get("grant_type").map(String::as_str) {
            Some("authorization_code") if form.get("code").map(String::as_str) == Some("test-code") => (
                StatusCode::OK,
                Json(json!({"access_token": "at-1", "refresh_token": "rt-1", "token_type": "bearer"})),
            ),
            Some("refresh_token") if form.get("refresh_token").map(String::as_str) == Some("rt-1") => {
                (StatusCode::OK, Json(json!({"access_token": "at-1", "token_type": "bearer"})))
            }
            _ => (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant"}))),
        }
    }

    async fn session_start(
        State(st): State<Arc<MockState>>,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> Json<Value> {
        let _ = api_arg(&headers);
        let mut n = st.next_session.lock().unwrap();
        *n += 1;
        let id = format!("sess-{}", n);
        st.sessions.lock().unwrap().insert(id.clone(), body.to_vec());
        Json(json!({"session_id": id}))
    }

    async fn session_append(
        State(st): State<Arc<MockState>>,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> (StatusCode, Json<Value>) {
        let arg = api_arg(&headers);
        let id = arg["cursor"]["session_id"].as_str().unwrap_or("").to_string();
        let offset = arg["cursor"]["offset"].as_u64().unwrap_or(0);
        let mut sessions = st.sessions.lock().unwrap();
        let Some(buf) = sessions.get_mut(&id) else {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": "unknown session"})));
        };
        if buf.len() as u64 != offset {
            return (StatusCode::CONFLICT, Json(json!({"error": "bad offset"})));
        }
        buf.extend_from_slice(&body);
        (StatusCode::OK, Json(json!({})))
    }

    async fn session_finish(
        State(st): State<Arc<MockState>>,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> (StatusCode, Json<Value>) {
        let arg = api_arg(&headers);
        let id = arg["cursor"]["session_id"].as_str().unwrap_or("").to_string();
        let offset = arg["cursor"]["offset"].as_u64().unwrap_or(0);
        let path = arg["commit"]["path"].as_str().unwrap_or("").to_string();
        let mut sessions = st.sessions.lock().unwrap();
        let Some(mut buf) = sessions.remove(&id) else {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": "unknown session"})));
        };
        if buf.len() as u64 != offset {
            return (StatusCode::CONFLICT, Json(json!({"error": "bad offset"})));
        }
        buf.extend_from_slice(&body);
        let name = path.trim_start_matches('/').to_string();
        let size = buf.len();
        st.files.lock().unwrap().insert(name.clone(), buf);
        (StatusCode::OK, Json(json!({"name": name, "size": size})))
    }

    async fn list_folder(State(st): State<Arc<MockState>>) -> Json<Value> {
        let files = st.files.lock().unwrap();
        let entries: Vec<Value> = files
            .iter()
            .map(|(name, data)| json!({".tag": "file", "name": name, "size": data.len()}))
            .collect();
        Json(json!({"entries": entries, "has_more": false, "cursor": ""}))
    }

    async fn delete_v2(
        State(st): State<Arc<MockState>>,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        let name = body["path"].as_str().unwrap_or("").trim_start_matches('/').to_string();
        if st.files.lock().unwrap().remove(&name).is_some() {
            (StatusCode::OK, Json(json!({"metadata": {".tag": "file", "name": name}})))
        } else {
            (StatusCode::CONFLICT, Json(json!({"error": "not_found"})))
        }
    }

    async fn get_account() -> Json<Value> {
        Json(json!({"email": "backup-tester@example.com", "name": {"display_name": "Backup Tester"}}))
    }

    async fn space_usage() -> Json<Value> {
        Json(json!({"used": 1234, "allocation": {".tag": "individual", "allocated": 2_000_000_000u64}}))
    }

    async fn revoke() -> Json<Value> {
        Json(json!({}))
    }

    /// Start the mock on an ephemeral port inside a dedicated thread+runtime
    /// (the tests themselves are sync). Returns (base_url, state).
    pub fn start() -> (String, Arc<MockState>) {
        let state = Arc::new(MockState::default());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock dropbox");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let app_state = Arc::clone(&state);
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("mock dropbox runtime");
            rt.block_on(async move {
                let app = Router::new()
                    .route("/oauth2/token", post(oauth_token))
                    .route("/2/files/upload_session/start", post(session_start))
                    .route("/2/files/upload_session/append_v2", post(session_append))
                    .route("/2/files/upload_session/finish", post(session_finish))
                    .route("/2/files/list_folder", post(list_folder))
                    .route("/2/files/delete_v2", post(delete_v2))
                    .route("/2/users/get_current_account", post(get_account))
                    .route("/2/users/get_space_usage", post(space_usage))
                    .route("/2/auth/token/revoke", post(revoke))
                    .with_state(app_state);
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                axum::serve(listener, app).await.unwrap();
            });
        });
        (format!("http://{}", addr), state)
    }
}

const TEST_BACKUP_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn start_backup_server(mock_url: &str) -> TestServer {
    TestServer::start_with_env(&[
        ("SUSI_DROPBOX_APP_KEY", "test-app-key"),
        ("SUSI_DROPBOX_APP_SECRET", "test-app-secret"),
        ("SUSI_BACKUP_KEY", TEST_BACKUP_KEY),
        ("SUSI_BACKUP_PREFIX", "test"),
        ("SUSI_DROPBOX_API_BASE", mock_url),
        ("SUSI_DROPBOX_CONTENT_BASE", mock_url),
    ])
}

/// Poll the status endpoint until no run is in progress and the newest
/// history row is terminal; returns the full status JSON.
fn wait_backup_done(server: &TestServer, token: &str) -> Value {
    let client = server.http();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let st: Value = client
            .get(format!("{}/admin/backup/status", server.api_url))
            .bearer_auth(token)
            .send()
            .expect("status")
            .json()
            .expect("status json");
        let running = st["running"].as_bool().unwrap_or(false);
        let newest_terminal = st["history"]
            .as_array()
            .and_then(|h| h.first())
            .map(|r| r["status"] != "running")
            .unwrap_or(false);
        if !running && newest_terminal {
            return st;
        }
        if Instant::now() > deadline {
            panic!("backup did not finish in time: {}", st);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn test_backup_end_to_end() {
    let (mock_url, mock) = mock_dropbox::start();
    let server = start_backup_server(&mock_url);
    let token = server.admin_token();
    let client = server.http();

    // Not connected yet.
    let st: Value = client
        .get(format!("{}/admin/backup/status", server.api_url))
        .bearer_auth(&token)
        .send()
        .expect("status")
        .json()
        .expect("status json");
    assert_eq!(st["configured"], true);
    assert_eq!(st["connected"], false);
    assert_eq!(st["prefix"], "test");
    assert_eq!(st["settings"]["keep_daily"], 7);

    // Running a backup while disconnected must be rejected.
    let resp = client
        .post(format!("{}/admin/backup/run", server.api_url))
        .bearer_auth(&token)
        .send()
        .expect("run");
    assert_eq!(resp.status().as_u16(), 409);

    // Connect URL points at the real Dropbox consent page.
    let v: Value = client
        .get(format!("{}/admin/backup/connect-url", server.api_url))
        .bearer_auth(&token)
        .send()
        .expect("connect-url")
        .json()
        .expect("connect-url json");
    let url = v["url"].as_str().unwrap();
    assert!(url.starts_with("https://www.dropbox.com/oauth2/authorize"), "{}", url);
    assert!(url.contains("client_id=test-app-key"));
    assert!(url.contains("token_access_type=offline"));

    // A bad code is rejected; the good one connects.
    let resp = client
        .post(format!("{}/admin/backup/connect", server.api_url))
        .bearer_auth(&token)
        .json(&json!({"code": "wrong"}))
        .send()
        .expect("connect");
    assert_eq!(resp.status().as_u16(), 502);
    let resp = client
        .post(format!("{}/admin/backup/connect", server.api_url))
        .bearer_auth(&token)
        .json(&json!({"code": "test-code"}))
        .send()
        .expect("connect");
    assert!(resp.status().is_success());
    let v: Value = resp.json().unwrap();
    assert_eq!(v["account"], "backup-tester@example.com");

    let st: Value = client
        .get(format!("{}/admin/backup/status", server.api_url))
        .bearer_auth(&token)
        .send()
        .expect("status")
        .json()
        .expect("status json");
    assert_eq!(st["connected"], true);
    assert_eq!(st["account"], "backup-tester@example.com");
    assert_eq!(st["space_allocated"], 2_000_000_000u64);

    // Trigger a manual backup and wait for it to finish.
    let resp = client
        .post(format!("{}/admin/backup/run", server.api_url))
        .bearer_auth(&token)
        .send()
        .expect("run");
    assert!(resp.status().is_success(), "{}", resp.text().unwrap_or_default());
    let st = wait_backup_done(&server, &token);
    let run = &st["history"][0];
    assert_eq!(run["status"], "ok", "backup failed: {}", run["error"]);
    assert_eq!(run["source"], "manual");
    let archive_name = run["archive_name"].as_str().unwrap().to_string();
    assert!(archive_name.starts_with("test-backup-"), "{}", archive_name);
    assert!(archive_name.ends_with(".tar.gz.enc"));
    let size = run["size_bytes"].as_u64().unwrap();
    assert!(size > 0);

    // The mock now holds exactly that archive, byte count matching.
    let uploaded = {
        let files = mock.files.lock().unwrap();
        assert_eq!(files.len(), 1, "expected exactly one archive: {:?}", files.keys());
        files.get(&archive_name).expect("uploaded archive").clone()
    };
    assert_eq!(uploaded.len() as u64, size);

    // Decrypt with the CLI subcommand and inspect the tarball.
    let dir = tempfile::tempdir().unwrap();
    let enc_path = dir.path().join(&archive_name);
    std::fs::write(&enc_path, &uploaded).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_susi-server"))
        .arg("decrypt-backup")
        .arg(&enc_path)
        .arg("--key")
        .arg(TEST_BACKUP_KEY)
        .output()
        .expect("decrypt-backup");
    assert!(
        out.status.success(),
        "decrypt-backup failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tar_gz = enc_path.with_extension(""); // strips .enc
    let gz = flate2::read::GzDecoder::new(std::fs::File::open(&tar_gz).unwrap());
    let mut archive = tar::Archive::new(gz);
    let mut entries: Vec<String> = Vec::new();
    let mut db_head = Vec::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().replace('\\', "/");
        if path == "licenses.db" {
            use std::io::Read;
            let mut buf = [0u8; 16];
            entry.read_exact(&mut buf).unwrap();
            db_head = buf.to_vec();
        }
        entries.push(path);
    }
    assert!(entries.iter().any(|e| e == "licenses.db"), "missing licenses.db in {:?}", entries);
    // Key material must NOT ride along with the personal-data DB: one leaked
    // backup key would otherwise collapse every layer of key separation.
    for forbidden in ["private.pem", "db_secret.bin", "jwt_secret.bin"] {
        assert!(
            !entries.iter().any(|e| e == forbidden),
            "{} must not be in the archive: {:?}",
            forbidden,
            entries
        );
    }
    assert_eq!(&db_head, b"SQLite format 3\0", "snapshot is not a SQLite db");

    // Wrong key must fail loudly.
    let out = Command::new(env!("CARGO_BIN_EXE_susi-server"))
        .arg("decrypt-backup")
        .arg(&enc_path)
        .arg("--output")
        .arg(dir.path().join("bad.tar.gz"))
        .arg("--key")
        .arg("ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1eff")
        .output()
        .expect("decrypt-backup wrong key");
    assert!(!out.status.success(), "wrong key must fail");

    // Disconnect revokes and clears the connection.
    let resp = client
        .post(format!("{}/admin/backup/disconnect", server.api_url))
        .bearer_auth(&token)
        .send()
        .expect("disconnect");
    assert!(resp.status().is_success());
    let st: Value = client
        .get(format!("{}/admin/backup/status", server.api_url))
        .bearer_auth(&token)
        .send()
        .expect("status")
        .json()
        .expect("status json");
    assert_eq!(st["connected"], false);
}

#[test]
fn test_backup_rotation_deletes_stale_archives() {
    let (mock_url, mock) = mock_dropbox::start();
    let server = start_backup_server(&mock_url);
    let token = server.admin_token();
    let client = server.http();

    // Aggressive retention: only 1 daily, nothing else. The 48 h safety net
    // still protects fresh archives, so use ancient timestamps for the stale
    // ones and a foreign prefix + junk file to prove rotation leaves them be.
    let resp = client
        .put(format!("{}/admin/backup/settings", server.api_url))
        .bearer_auth(&token)
        .json(&json!({
            "enabled": false, "hour_utc": 3, "include_releases": false,
            "keep_daily": 1, "keep_weekly": 0, "keep_monthly": 0
        }))
        .send()
        .expect("settings");
    assert!(resp.status().is_success(), "{}", resp.text().unwrap_or_default());

    {
        let mut files = mock.files.lock().unwrap();
        files.insert("test-backup-20200103-030000.tar.gz.enc".into(), vec![1]);
        files.insert("test-backup-20200104-030000.tar.gz.enc".into(), vec![2]);
        files.insert("prod-backup-20200101-030000.tar.gz.enc".into(), vec![3]);
        files.insert("notes.txt".into(), vec![4]);
    }

    let resp = client
        .post(format!("{}/admin/backup/connect", server.api_url))
        .bearer_auth(&token)
        .json(&json!({"code": "test-code"}))
        .send()
        .expect("connect");
    assert!(resp.status().is_success());
    let resp = client
        .post(format!("{}/admin/backup/run", server.api_url))
        .bearer_auth(&token)
        .send()
        .expect("run");
    assert!(resp.status().is_success());
    let st = wait_backup_done(&server, &token);
    assert_eq!(st["history"][0]["status"], "ok", "backup failed: {}", st["history"][0]["error"]);

    let files = mock.files.lock().unwrap();
    let names: Vec<&String> = files.keys().collect();
    // Both stale own-prefix archives rotated out; foreign prefix + junk kept.
    assert!(!files.contains_key("test-backup-20200103-030000.tar.gz.enc"), "{:?}", names);
    assert!(!files.contains_key("test-backup-20200104-030000.tar.gz.enc"), "{:?}", names);
    assert!(files.contains_key("prod-backup-20200101-030000.tar.gz.enc"), "{:?}", names);
    assert!(files.contains_key("notes.txt"), "{:?}", names);
    // Exactly one fresh archive of our own remains.
    let own: Vec<&String> = files.keys().filter(|n| n.starts_with("test-backup-")).collect();
    assert_eq!(own.len(), 1, "{:?}", names);
}

#[test]
fn test_backup_admin_endpoints_require_admin() {
    let (mock_url, _mock) = mock_dropbox::start();
    let server = start_backup_server(&mock_url);
    let client = server.http();
    // Unauthenticated requests bounce.
    for (method, path) in [
        ("GET", "admin/backup/status"),
        ("PUT", "admin/backup/settings"),
        ("GET", "admin/backup/connect-url"),
        ("POST", "admin/backup/connect"),
        ("POST", "admin/backup/disconnect"),
        ("POST", "admin/backup/run"),
    ] {
        let url = format!("{}/{}", server.api_url, path);
        // Bodies must deserialize, otherwise axum answers 422 before the
        // handler's auth check ever runs.
        let req = match (method, path) {
            ("GET", _) => client.get(&url),
            ("PUT", _) => client.put(&url).json(&json!({
                "enabled": false, "hour_utc": 3, "include_releases": false,
                "keep_daily": 7, "keep_weekly": 4, "keep_monthly": 12
            })),
            (_, "admin/backup/connect") => client.post(&url).json(&json!({"code": "x"})),
            _ => client.post(&url),
        };
        let resp = req.send().expect(path);
        assert_eq!(resp.status().as_u16(), 401, "{} {} must require auth", method, path);
    }
}


/// Workspace members can author their workspace's documentation (flat
/// workspace-scoped page tree) and share files through the workspace file
/// share. Non-members stay denied, and global docs remain admin-only.
#[test]
fn test_workspace_member_docs_and_files() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    // A non-admin user with the password-change bootstrap gate cleared.
    let user_token = |name: &str| -> String {
        client
            .post(format!("{}/auth/users", server.api_url))
            .bearer_auth(&admin)
            .json(&json!({
                "username": name,
                "email": format!("{}@example.com", name),
                "role": "user",
                "password": "docpass123",
            }))
            .send()
            .expect("create user")
            .error_for_status()
            .expect("create user ok");
        let token = client
            .post(format!("{}/auth/login", server.api_url))
            .json(&json!({"username": name, "password": "docpass123"}))
            .send()
            .expect("login")
            .json::<Value>()
            .expect("login json")["token"]
            .as_str()
            .expect("token")
            .to_string();
        client
            .post(format!("{}/auth/change-password", server.api_url))
            .bearer_auth(&token)
            .json(&json!({"current_password": "docpass123", "new_password": "docpass456"}))
            .send()
            .expect("change pw")
            .json::<Value>()
            .expect("change pw json")["token"]
            .as_str()
            .expect("fresh token")
            .to_string()
    };
    let member = user_token("doc_member");
    let outsider = user_token("doc_outsider");

    let ws = client
        .post(format!("{}/workspaces", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"name": "Docs WS", "product": "fusionhub", "description": ""}))
        .send()
        .expect("create ws")
        .json::<Value>()
        .expect("ws json");
    let ws_id = ws["id"].as_str().expect("ws id").to_string();
    client
        .post(format!("{}/workspaces/{}/members", server.api_url, ws_id))
        .bearer_auth(&admin)
        .json(&json!({"username": "doc_member"}))
        .send()
        .expect("add member")
        .error_for_status()
        .expect("add member ok");

    // Member writes and reads back a workspace doc page.
    let resp = client
        .put(format!("{}/workspaces/{}/docs/pages/intro", server.api_url, ws_id))
        .bearer_auth(&member)
        .json(&json!({"title": "Intro", "body_md": "# Hello Xikaku"}))
        .send()
        .expect("member write page");
    assert!(resp.status().is_success(), "member writes page: {}", resp.text().unwrap_or_default());
    let page = client
        .get(format!("{}/workspaces/{}/docs/pages/intro", server.api_url, ws_id))
        .bearer_auth(&member)
        .send()
        .expect("member read page")
        .json::<Value>()
        .expect("page json");
    assert_eq!(page["body_md"], json!("# Hello Xikaku"), "member reads page back: {}", page);

    // Admins keep full access to workspace docs.
    let resp = client
        .put(format!("{}/workspaces/{}/docs/pages/admin-note", server.api_url, ws_id))
        .bearer_auth(&admin)
        .json(&json!({"title": "Admin Note", "body_md": "note"}))
        .send()
        .expect("admin write page");
    assert!(resp.status().is_success(), "admin writes workspace page: {}", resp.text().unwrap_or_default());

    // Page listing shows both pages; rename cascades and delete works.
    let listing = client
        .get(format!("{}/workspaces/{}/docs/pages", server.api_url, ws_id))
        .bearer_auth(&member)
        .send()
        .expect("list pages")
        .json::<Value>()
        .expect("pages json");
    assert_eq!(listing["pages"].as_array().unwrap().len(), 2, "both pages listed: {}", listing);
    let resp = client
        .post(format!("{}/workspaces/{}/docs/pages/intro/rename", server.api_url, ws_id))
        .bearer_auth(&member)
        .json(&json!({"new_slug": "welcome"}))
        .send()
        .expect("rename page");
    assert!(resp.status().is_success(), "rename: {}", resp.text().unwrap_or_default());
    let resp = client
        .delete(format!("{}/workspaces/{}/docs/pages/admin-note", server.api_url, ws_id))
        .bearer_auth(&member)
        .send()
        .expect("delete page");
    assert!(resp.status().is_success(), "delete: {}", resp.text().unwrap_or_default());

    // Non-members are denied; anonymous is 401.
    let resp = client
        .put(format!("{}/workspaces/{}/docs/pages/welcome", server.api_url, ws_id))
        .bearer_auth(&outsider)
        .json(&json!({"title": "Hacked", "body_md": "x"}))
        .send()
        .expect("outsider write page");
    assert_eq!(resp.status().as_u16(), 403, "outsider cannot write workspace page");
    let resp = client
        .get(format!("{}/workspaces/{}/docs/pages/welcome", server.api_url, ws_id))
        .bearer_auth(&outsider)
        .send()
        .expect("outsider read page");
    assert_eq!(resp.status().as_u16(), 403, "outsider cannot read workspace page");
    let resp = client
        .get(format!("{}/workspaces/{}/docs/pages/welcome", server.api_url, ws_id))
        .send()
        .expect("anon read page");
    assert_eq!(resp.status().as_u16(), 401, "anonymous cannot read workspace page");

    // Global docs stay admin-only for writes.
    let resp = client
        .put(format!("{}/docs/v-global/pages/intro", server.api_url))
        .bearer_auth(&member)
        .json(&json!({"title": "Nope", "body_md": "x"}))
        .send()
        .expect("member write global page");
    assert_eq!(resp.status().as_u16(), 403, "member cannot write global docs");

    // ---- Workspace files ----

    // Member uploads two files in one multipart request.
    let payload = b"BINARY-BUILD-BYTES".to_vec();
    let boundary = "susiWSFILESboundary42";
    let mut mp: Vec<u8> = Vec::new();
    for fname in ["Cube-Test.zip", "notes.txt"] {
        mp.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{fname}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes(),
        );
        mp.extend_from_slice(&payload);
        mp.extend_from_slice(b"\r\n");
    }
    mp.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    let resp = client
        .post(format!("{}/workspaces/{}/files", server.api_url, ws_id))
        .bearer_auth(&member)
        .header("content-type", format!("multipart/form-data; boundary={boundary}"))
        .body(mp)
        .send()
        .expect("upload files");
    assert!(resp.status().is_success(), "member uploads files: {}", resp.text().unwrap_or_default());

    // Listing shows both files with size and author.
    let listing = client
        .get(format!("{}/workspaces/{}/files", server.api_url, ws_id))
        .bearer_auth(&member)
        .send()
        .expect("list files")
        .json::<Value>()
        .expect("files json");
    let files = listing["files"].as_array().expect("files array");
    assert_eq!(files.len(), 2, "two files listed: {}", listing);
    let zip = files.iter().find(|f| f["name"] == json!("Cube-Test.zip")).expect("zip listed");
    assert_eq!(zip["size"], json!(payload.len()), "size recorded: {}", zip);
    assert_eq!(zip["author"], json!("doc_member"), "author recorded: {}", zip);

    // Download returns the exact bytes - both with a bearer header and with
    // the short-lived ticket browsers use for <a href> downloads. A session
    // JWT in the query string is no longer accepted (it would leak to logs).
    let dl = client
        .get(format!("{}/workspaces/{}/files/Cube-Test.zip", server.api_url, ws_id))
        .bearer_auth(&member)
        .send()
        .expect("download file");
    assert_eq!(dl.status().as_u16(), 200);
    assert_eq!(dl.bytes().expect("bytes").as_ref(), payload.as_slice());
    let ticket = client
        .post(format!("{}/workspaces/{}/files/Cube-Test.zip/ticket", server.api_url, ws_id))
        .bearer_auth(&member)
        .send()
        .expect("mint ticket")
        .json::<Value>()
        .expect("ticket json")["ticket"]
        .as_str()
        .expect("ticket string")
        .to_string();
    let dl = client
        .get(format!("{}/workspaces/{}/files/Cube-Test.zip?ticket={}", server.api_url, ws_id, ticket))
        .send()
        .expect("download file via ticket");
    assert_eq!(dl.status().as_u16(), 200, "ticket download works");
    // The ticket is bound to its file - it must not open any other one.
    let resp = client
        .get(format!("{}/workspaces/{}/files/notes.txt?ticket={}", server.api_url, ws_id, ticket))
        .send()
        .expect("ticket for wrong file");
    assert!(
        resp.status().is_client_error(),
        "ticket must not authorize another file"
    );
    let dl = client
        .get(format!("{}/workspaces/{}/files/Cube-Test.zip?auth={}", server.api_url, ws_id, member))
        .send()
        .expect("download file via query auth");
    assert_eq!(dl.status().as_u16(), 401, "JWT in the query string is rejected");

    // Non-members and anonymous callers are denied.
    let resp = client
        .get(format!("{}/workspaces/{}/files/Cube-Test.zip", server.api_url, ws_id))
        .bearer_auth(&outsider)
        .send()
        .expect("outsider download");
    assert_eq!(resp.status().as_u16(), 403, "outsider cannot download workspace file");
    let resp = client
        .get(format!("{}/workspaces/{}/files", server.api_url, ws_id))
        .send()
        .expect("anon list");
    assert_eq!(resp.status().as_u16(), 401, "anonymous cannot list workspace files");

    // The retired workspace releases endpoint still answers (deployed
    // FusionHub UIs poll it) but is always empty now.
    let body = client
        .get(format!("{}/workspaces/{}/releases", server.api_url, ws_id))
        .bearer_auth(&member)
        .send()
        .expect("legacy releases")
        .json::<Value>()
        .expect("legacy json");
    assert_eq!(body["releases"], json!([]), "legacy workspace releases endpoint answers []");

    // Delete removes the file from the listing and from disk.
    let resp = client
        .delete(format!("{}/workspaces/{}/files/notes.txt", server.api_url, ws_id))
        .bearer_auth(&member)
        .send()
        .expect("delete file");
    assert!(resp.status().is_success(), "delete file: {}", resp.text().unwrap_or_default());
    let listing = client
        .get(format!("{}/workspaces/{}/files", server.api_url, ws_id))
        .bearer_auth(&member)
        .send()
        .expect("list files after delete")
        .json::<Value>()
        .expect("files json");
    assert_eq!(listing["files"].as_array().unwrap().len(), 1, "one file left: {}", listing);
    let resp = client
        .get(format!("{}/workspaces/{}/files/notes.txt", server.api_url, ws_id))
        .bearer_auth(&member)
        .send()
        .expect("download deleted");
    assert_eq!(resp.status().as_u16(), 404, "deleted file 404s");
}

/// Workspace tickets: members file and comment, every member sees every
/// comment, non-members are locked out entirely, deletes are restricted to
/// the author or an admin, and the cross-workspace list is admin-only.
#[test]
fn test_workspace_tickets() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    let user_token = |name: &str| -> String {
        client
            .post(format!("{}/auth/users", server.api_url))
            .bearer_auth(&admin)
            .json(&json!({
                "username": name,
                "email": format!("{}@example.com", name),
                "role": "user",
                "password": "ticketpass123",
            }))
            .send()
            .expect("create user")
            .error_for_status()
            .expect("create user ok");
        let token = client
            .post(format!("{}/auth/login", server.api_url))
            .json(&json!({"username": name, "password": "ticketpass123"}))
            .send()
            .expect("login")
            .json::<Value>()
            .expect("login json")["token"]
            .as_str()
            .expect("token")
            .to_string();
        client
            .post(format!("{}/auth/change-password", server.api_url))
            .bearer_auth(&token)
            .json(&json!({"current_password": "ticketpass123", "new_password": "ticketpass456"}))
            .send()
            .expect("change pw")
            .json::<Value>()
            .expect("change pw json")["token"]
            .as_str()
            .expect("fresh token")
            .to_string()
    };
    let reporter = user_token("tkt_reporter");
    let colleague = user_token("tkt_colleague");
    let outsider = user_token("tkt_outsider");

    let mk_ws = |name: &str, members: &[&str]| -> String {
        let ws = client
            .post(format!("{}/workspaces", server.api_url))
            .bearer_auth(&admin)
            .json(&json!({"name": name, "product": "fusionhub", "description": ""}))
            .send()
            .expect("create ws")
            .json::<Value>()
            .expect("ws json");
        let id = ws["id"].as_str().expect("ws id").to_string();
        for m in members {
            client
                .post(format!("{}/workspaces/{}/members", server.api_url, id))
                .bearer_auth(&admin)
                .json(&json!({"username": m}))
                .send()
                .expect("add member")
                .error_for_status()
                .expect("add member ok");
        }
        id
    };
    let ws_id = mk_ws("Glasses", &["tkt_reporter", "tkt_colleague"]);
    let other_ws = mk_ws("RTK Box", &["tkt_outsider"]);

    // A member files a ticket.
    let resp = client
        .post(format!("{}/workspaces/{}/tickets", server.api_url, ws_id))
        .bearer_auth(&reporter)
        .json(&json!({
            "title": "Yaw-dependent lateral offset",
            "body": "When I look left-right the image over-compensates during motion."
        }))
        .send()
        .expect("create ticket");
    assert_eq!(resp.status().as_u16(), 201, "member files a ticket: {}", resp.text().unwrap_or_default());
    let tid = resp.json::<Value>().expect("ticket json")["id"].as_i64().expect("ticket id");

    // Empty titles are rejected.
    let resp = client
        .post(format!("{}/workspaces/{}/tickets", server.api_url, ws_id))
        .bearer_auth(&reporter)
        .json(&json!({"title": "   ", "body": "x"}))
        .send()
        .expect("blank title");
    assert_eq!(resp.status().as_u16(), 400, "blank title is rejected");

    // The ticket shows up for another member of the same workspace.
    let list = client
        .get(format!("{}/workspaces/{}/tickets", server.api_url, ws_id))
        .bearer_auth(&colleague)
        .send()
        .expect("list tickets")
        .json::<Value>()
        .expect("list json");
    let rows = list["tickets"].as_array().expect("tickets array");
    assert_eq!(rows.len(), 1, "colleague sees the ticket: {}", list);
    assert_eq!(rows[0]["status"], json!("open"));
    assert_eq!(rows[0]["author"], json!("tkt_reporter"));
    assert_eq!(rows[0]["workspace_name"], json!("Glasses"));

    // Comments from an admin and from a member are visible to every member -
    // there are no internal-only notes.
    for (token, body) in [(&admin, "We should run a real OST calibration."), (&colleague, "Seen it too.")] {
        let resp = client
            .post(format!("{}/workspaces/{}/tickets/{}/comments", server.api_url, ws_id, tid))
            .bearer_auth(token)
            .json(&json!({"body": body}))
            .send()
            .expect("comment");
        assert_eq!(resp.status().as_u16(), 201, "comment accepted: {}", resp.text().unwrap_or_default());
    }
    let detail = client
        .get(format!("{}/workspaces/{}/tickets/{}", server.api_url, ws_id, tid))
        .bearer_auth(&reporter)
        .send()
        .expect("get ticket")
        .json::<Value>()
        .expect("detail json");
    let comments = detail["comments"].as_array().expect("comments array");
    assert_eq!(comments.len(), 2, "reporter sees the admin comment too: {}", detail);
    assert_eq!(comments[0]["author"], json!("admin"));
    assert_eq!(detail["ticket"]["comment_count"], json!(2));

    // Empty comments are rejected.
    let resp = client
        .post(format!("{}/workspaces/{}/tickets/{}/comments", server.api_url, ws_id, tid))
        .bearer_auth(&reporter)
        .json(&json!({"body": "  "}))
        .send()
        .expect("blank comment");
    assert_eq!(resp.status().as_u16(), 400, "blank comment is rejected");

    // Any member may move the status; an unknown status is rejected.
    let resp = client
        .put(format!("{}/workspaces/{}/tickets/{}", server.api_url, ws_id, tid))
        .bearer_auth(&colleague)
        .json(&json!({"title": "Yaw-dependent lateral offset", "body": "b", "status": "in_progress"}))
        .send()
        .expect("status change");
    assert!(resp.status().is_success(), "member changes status: {}", resp.text().unwrap_or_default());
    let resp = client
        .put(format!("{}/workspaces/{}/tickets/{}", server.api_url, ws_id, tid))
        .bearer_auth(&colleague)
        .json(&json!({"title": "t", "body": "b", "status": "wontfix"}))
        .send()
        .expect("bad status");
    assert_eq!(resp.status().as_u16(), 400, "unknown status is rejected");

    // Non-members are shut out of every ticket endpoint, and cannot reach a
    // ticket by addressing it through their own workspace either.
    for (method, path) in [
        ("GET", format!("{}/workspaces/{}/tickets", server.api_url, ws_id)),
        ("GET", format!("{}/workspaces/{}/tickets/{}", server.api_url, ws_id, tid)),
    ] {
        let resp = match method {
            "GET" => client.get(&path).bearer_auth(&outsider).send(),
            _ => unreachable!(),
        }
        .expect("outsider request");
        assert_eq!(resp.status().as_u16(), 403, "outsider blocked from {}", path);
    }
    let resp = client
        .get(format!("{}/workspaces/{}/tickets/{}", server.api_url, other_ws, tid))
        .bearer_auth(&outsider)
        .send()
        .expect("cross-workspace id guess");
    assert_eq!(resp.status().as_u16(), 404, "a ticket id from another workspace 404s");

    // Deleting someone else's comment is refused for a plain member, allowed
    // for the author and for an admin.
    let admin_comment_id = comments[0]["id"].as_i64().expect("comment id");
    let resp = client
        .delete(format!("{}/workspaces/{}/tickets/{}/comments/{}", server.api_url, ws_id, tid, admin_comment_id))
        .bearer_auth(&reporter)
        .send()
        .expect("delete other's comment");
    assert_eq!(resp.status().as_u16(), 403, "member cannot delete another user's comment");
    let resp = client
        .delete(format!("{}/workspaces/{}/tickets/{}/comments/{}", server.api_url, ws_id, tid, admin_comment_id))
        .bearer_auth(&admin)
        .send()
        .expect("admin deletes comment");
    assert!(resp.status().is_success(), "admin deletes any comment: {}", resp.text().unwrap_or_default());

    // Same rule for the ticket itself.
    let resp = client
        .delete(format!("{}/workspaces/{}/tickets/{}", server.api_url, ws_id, tid))
        .bearer_auth(&colleague)
        .send()
        .expect("non-author delete");
    assert_eq!(resp.status().as_u16(), 403, "non-author member cannot delete the ticket");

    // The cross-workspace admin list spans workspaces and is admin-only.
    client
        .post(format!("{}/workspaces/{}/tickets", server.api_url, other_ws))
        .bearer_auth(&outsider)
        .json(&json!({"title": "RTK dropout", "body": ""}))
        .send()
        .expect("second ticket")
        .error_for_status()
        .expect("second ticket ok");
    let all = client
        .get(format!("{}/admin/tickets", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("admin list")
        .json::<Value>()
        .expect("admin list json");
    let names: Vec<&str> = all["tickets"]
        .as_array()
        .expect("tickets array")
        .iter()
        .map(|t| t["workspace_name"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(names.len(), 2, "admin sees both workspaces' tickets: {}", all);
    assert!(names.contains(&"Glasses") && names.contains(&"RTK Box"), "workspace names joined: {:?}", names);

    let filtered = client
        .get(format!("{}/admin/tickets?status=in_progress", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("filtered list")
        .json::<Value>()
        .expect("filtered json");
    assert_eq!(filtered["tickets"].as_array().unwrap().len(), 1, "status filter applies: {}", filtered);
    let resp = client
        .get(format!("{}/admin/tickets?status=bogus", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("bad filter");
    assert_eq!(resp.status().as_u16(), 400, "unknown status filter is rejected");

    let resp = client
        .get(format!("{}/admin/tickets", server.api_url))
        .bearer_auth(&reporter)
        .send()
        .expect("member admin list");
    assert_eq!(resp.status().as_u16(), 403, "the cross-workspace list is admin-only");

    // Deleting the workspace takes its tickets and comments with it.
    client
        .delete(format!("{}/workspaces/{}", server.api_url, ws_id))
        .bearer_auth(&admin)
        .send()
        .expect("delete ws")
        .error_for_status()
        .expect("delete ws ok");
    let all = client
        .get(format!("{}/admin/tickets", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("admin list after ws delete")
        .json::<Value>()
        .expect("admin list json");
    assert_eq!(all["tickets"].as_array().unwrap().len(), 1, "workspace delete cascaded its tickets: {}", all);
}

/// The startup migration folds legacy workspace-scoped releases (binaries +
/// per-release doc pages/assets) into workspace files and workspace docs,
/// then deletes the release rows.
#[test]
fn test_workspace_release_startup_migration() {
    let dir = tempfile::tempdir().expect("temp dir");
    let db_path = dir.path().join("licenses.db");
    let data_dir = dir.path().to_path_buf();

    // Pre-seed a database the way an old server version would have left it: a
    // workspace-scoped release with a binary asset, a doc page, and a doc
    // asset. The workspace_id scoping no longer has a public API, so it is
    // stamped with raw SQL.
    {
        let db = susi_core::db::LicenseDb::open(db_path.to_str().unwrap()).expect("open db");
        db.create_workspace("wsmig", "Migration WS", "fusionhub", "", "admin")
            .expect("create ws");
        let release_id = db
            .insert_release("fusionhub", "CubeTest-v1", "Cube Test", "", false, "software")
            .expect("insert release");
        db.add_release_asset(release_id, "Cube-Test-Varjo.zip", 18).expect("asset row");
        db.upsert_doc_page(release_id, "how-to-use", "How to Use", "# How to Use", None, 0)
            .expect("doc page");
        db.upsert_doc_asset(release_id, "shot.png", 9).expect("doc asset row");
        drop(db);
        let conn = rusqlite::Connection::open(&db_path).expect("raw open");
        conn.execute(
            "UPDATE releases SET workspace_id = 'wsmig' WHERE id = ?1",
            rusqlite::params![release_id],
        )
        .expect("stamp workspace_id");
    }
    // Matching files on disk (default-product flat layouts).
    let rel_dir = data_dir.join("releases").join("CubeTest-v1");
    std::fs::create_dir_all(&rel_dir).expect("mk release dir");
    std::fs::write(rel_dir.join("Cube-Test-Varjo.zip"), b"ZIP-BUILD-BYTES-18").expect("write zip");
    let doc_dir = data_dir.join("docs").join("CubeTest-v1").join("assets");
    std::fs::create_dir_all(&doc_dir).expect("mk docs dir");
    std::fs::write(doc_dir.join("shot.png"), b"PNG-BYTES").expect("write png");

    let server = TestServer::start_in_dir(dir, &[]);
    let admin = server.admin_token();
    let client = server.http();

    // Binary asset became a workspace file with the release's date preserved.
    let files = client
        .get(format!("{}/workspaces/wsmig/files", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("list files")
        .json::<Value>()
        .expect("files json");
    let files = files["files"].as_array().expect("files array");
    assert_eq!(files.len(), 1, "migrated file listed: {:?}", files);
    assert_eq!(files[0]["name"], json!("Cube-Test-Varjo.zip"));
    let dl = client
        .get(format!("{}/workspaces/wsmig/files/Cube-Test-Varjo.zip", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("download migrated file");
    assert_eq!(dl.status().as_u16(), 200);
    assert_eq!(dl.bytes().expect("bytes").as_ref(), b"ZIP-BUILD-BYTES-18");

    // Doc page + asset became workspace docs.
    let docs = client
        .get(format!("{}/workspaces/wsmig/docs/pages", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("list ws docs")
        .json::<Value>()
        .expect("docs json");
    assert_eq!(docs["pages"].as_array().unwrap().len(), 1, "page migrated: {}", docs);
    assert_eq!(docs["pages"][0]["slug"], json!("how-to-use"));
    assert_eq!(docs["assets"].as_array().unwrap().len(), 1, "asset migrated: {}", docs);
    let page = client
        .get(format!("{}/workspaces/wsmig/docs/pages/how-to-use", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("get ws page")
        .json::<Value>()
        .expect("page json");
    assert_eq!(page["body_md"], json!("# How to Use"));
    let asset = client
        .get(format!("{}/workspaces/wsmig/docs/assets/shot.png", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("get ws doc asset");
    assert_eq!(asset.status().as_u16(), 200);
    assert_eq!(asset.bytes().expect("bytes").as_ref(), b"PNG-BYTES");

    // The release row is gone from the admin listing and from the docs API.
    let rels = client
        .get(format!("{}/releases", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("admin releases")
        .json::<Value>()
        .expect("releases json");
    assert_eq!(rels["releases"].as_array().unwrap().len(), 0, "release row removed: {}", rels);
    let resp = client
        .get(format!("{}/docs/CubeTest-v1/pages", server.api_url))
        .send()
        .expect("old docs endpoint");
    assert_eq!(resp.status().as_u16(), 404, "release docs are gone");
}

/// Hiding a website page removes it from every public surface (page list,
/// direct fetch, sitemap, llms.txt) while keeping it visible to admins so it
/// can be edited and shown again - without deleting any content.
#[test]
fn test_website_page_hide_show() {
    let server = TestServer::start();
    let token = server.admin_token();
    let http = server.http();

    for (slug, title) in [("home", "Home"), ("secret", "Secret")] {
        let resp = http
            .put(format!("{}/website/pages/{}", server.api_url, slug))
            .bearer_auth(&token)
            .json(&json!({ "title": title, "body_md": format!("# {}", title) }))
            .send()
            .expect("create page");
        assert_eq!(resp.status().as_u16(), 200, "create {}: {}", slug, resp.text().unwrap_or_default());
    }

    // The server seeds the legal pages (privacy, imprint) on first boot;
    // exclude them so the assertions stay about the pages this test creates.
    let public_slugs = |body: &Value| -> Vec<String> {
        body["pages"].as_array().unwrap().iter()
            .map(|p| p["slug"].as_str().unwrap().to_string())
            .filter(|s| s != "privacy" && s != "imprint")
            .collect()
    };

    // Both pages are publicly listed and default to hidden=false.
    let body = http.get(format!("{}/website/pages", server.api_url))
        .send().expect("list").json::<Value>().unwrap();
    assert_eq!(public_slugs(&body), vec!["home", "secret"]);
    assert!(body["pages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["slug"] != "privacy" && p["slug"] != "imprint")
        .all(|p| p["hidden"] == json!(false)));

    // Hide "secret".
    let resp = http
        .post(format!("{}/website/pages/secret/visibility", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "hidden": true }))
        .send()
        .expect("hide page");
    assert_eq!(resp.status().as_u16(), 200, "hide: {}", resp.text().unwrap_or_default());

    // Anonymous: gone from the list, direct fetch 404s, absent from
    // sitemap.xml and llms.txt.
    let body = http.get(format!("{}/website/pages", server.api_url))
        .send().expect("list").json::<Value>().unwrap();
    assert_eq!(public_slugs(&body), vec!["home"]);
    let resp = http.get(format!("{}/website/pages/secret", server.api_url))
        .send().expect("get hidden page");
    assert_eq!(resp.status().as_u16(), 404, "hidden page must 404 for anonymous");
    let sitemap = http.get(format!("{}/sitemap.xml", server.url))
        .send().expect("sitemap").text().unwrap();
    assert!(!sitemap.contains("/secret"), "sitemap must omit hidden page: {}", sitemap);
    let llms = http.get(format!("{}/llms.txt", server.url))
        .send().expect("llms").text().unwrap();
    assert!(!llms.contains("Secret"), "llms.txt must omit hidden page: {}", llms);
    let ssr = http.get(format!("{}/site/secret", server.url))
        .send().expect("ssr hidden").text().unwrap();
    assert!(!ssr.contains("Secret"), "SSR must not leak hidden page content");

    // Admin: still listed (flagged hidden) and fetchable for editing.
    let body = http.get(format!("{}/website/pages", server.api_url))
        .bearer_auth(&token)
        .send().expect("admin list").json::<Value>().unwrap();
    assert_eq!(public_slugs(&body), vec!["home", "secret"]);
    let secret = body["pages"].as_array().unwrap().iter()
        .find(|p| p["slug"] == "secret").unwrap();
    assert_eq!(secret["hidden"], json!(true));
    let body = http.get(format!("{}/website/pages/secret", server.api_url))
        .bearer_auth(&token)
        .send().expect("admin get").json::<Value>().unwrap();
    assert_eq!(body["body_md"].as_str().unwrap(), "# Secret");
    assert_eq!(body["hidden"], json!(true));

    // Editing while hidden must not flip the page back to visible.
    let resp = http
        .put(format!("{}/website/pages/secret", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "Secret", "body_md": "# Secret v2" }))
        .send()
        .expect("edit hidden page");
    assert_eq!(resp.status().as_u16(), 200);
    let resp = http.get(format!("{}/website/pages/secret", server.api_url))
        .send().expect("get after edit");
    assert_eq!(resp.status().as_u16(), 404, "editing must not unhide the page");

    // Show it again - public access is restored.
    let resp = http
        .post(format!("{}/website/pages/secret/visibility", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "hidden": false }))
        .send()
        .expect("show page");
    assert_eq!(resp.status().as_u16(), 200);
    let body = http.get(format!("{}/website/pages/secret", server.api_url))
        .send().expect("get shown page").json::<Value>().unwrap();
    assert_eq!(body["body_md"].as_str().unwrap(), "# Secret v2");
    assert_eq!(body["hidden"], json!(false));

    // The SSR cache entry from the hidden render must have been busted.
    let ssr = http.get(format!("{}/site/secret", server.url))
        .send().expect("ssr shown").text().unwrap();
    assert!(ssr.contains("Secret v2"), "SSR must serve the page again after showing");
}

/// Per-page og:image: an explicit setting beats the first body image, updates
/// that omit the field preserve it, an empty value falls back to the body
/// image. HEAD is public wherever GET is (link-preview crawlers probe assets
/// with HEAD).
#[test]
fn test_page_og_image_override() {
    let server = TestServer::start();
    let token = server.admin_token();
    let http = server.http();

    let og_line = |html: &str| -> String {
        html.lines()
            .find(|l| l.contains("property=\"og:image\" content"))
            .unwrap_or_default()
            .to_string()
    };

    // Without a setting, the first body image is the og:image.
    let resp = http
        .put(format!("{}/website/pages/gallery", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "Gallery", "body_md": "![x](body.png)\n\ntext" }))
        .send()
        .expect("create page");
    assert_eq!(resp.status().as_u16(), 200, "create: {}", resp.text().unwrap_or_default());
    let ssr = http.get(format!("{}/site/gallery", server.url))
        .send().expect("ssr").text().unwrap();
    assert!(og_line(&ssr).contains("/api/v1/website/assets/body.png"), "body image fallback: {}", og_line(&ssr));

    // An explicit og_image (bare asset name) wins over the body image and
    // round-trips through the page API.
    let resp = http
        .put(format!("{}/website/pages/gallery", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "Gallery", "body_md": "![x](body.png)\n\ntext", "og_image": "card.png" }))
        .send()
        .expect("set og_image");
    assert_eq!(resp.status().as_u16(), 200);
    let body = http.get(format!("{}/website/pages/gallery", server.api_url))
        .send().expect("get").json::<Value>().unwrap();
    assert_eq!(body["og_image"].as_str().unwrap(), "card.png");
    let ssr = http.get(format!("{}/site/gallery", server.url))
        .send().expect("ssr override").text().unwrap();
    assert!(og_line(&ssr).contains("/api/v1/website/assets/card.png"), "override: {}", og_line(&ssr));
    assert!(!ssr.contains("og:image:width"), "no fixed dimensions for a custom image");
    assert!(ssr.contains("name=\"twitter:image\" content=\"https://xikaku.com/api/v1/website/assets/card.png\""));

    // An update that omits og_image preserves it.
    let resp = http
        .put(format!("{}/website/pages/gallery", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "Gallery", "body_md": "![x](body.png)\n\nmore text" }))
        .send()
        .expect("update without og_image");
    assert_eq!(resp.status().as_u16(), 200);
    let body = http.get(format!("{}/website/pages/gallery", server.api_url))
        .send().expect("get").json::<Value>().unwrap();
    assert_eq!(body["og_image"].as_str().unwrap(), "card.png", "omitted field must preserve the setting");

    // An empty og_image clears it - back to the body image.
    let resp = http
        .put(format!("{}/website/pages/gallery", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "Gallery", "body_md": "![x](body.png)\n\ntext", "og_image": "" }))
        .send()
        .expect("clear og_image");
    assert_eq!(resp.status().as_u16(), 200);
    let ssr = http.get(format!("{}/site/gallery", server.url))
        .send().expect("ssr cleared").text().unwrap();
    assert!(og_line(&ssr).contains("/api/v1/website/assets/body.png"), "cleared: {}", og_line(&ssr));

    // HEAD works on public GET routes, and stays denied elsewhere.
    let resp = http.head(format!("{}/website/pages/gallery", server.api_url))
        .send().expect("head public");
    assert_eq!(resp.status().as_u16(), 200, "HEAD on a public GET route must pass the auth gate");
    let resp = http.head(format!("{}/audit", server.api_url))
        .send().expect("head private");
    assert_eq!(resp.status().as_u16(), 401, "HEAD on a private route must still be denied");
}

/// Blog posts: kind/date round-trip, /blog index + /blog/{slug} SSR with
/// BlogPosting schema, RSS feed, sitemap/llms.txt listing, draft (hidden)
/// exclusion, and kind preservation on kind-less updates.
#[test]
fn test_blog_posts() {
    let server = TestServer::start();
    let token = server.admin_token();
    let http = server.http();

    // Two published posts, one hidden draft, one regular page as home.
    for (slug, title, body, published, meta) in [
        ("first-post", "First post", "# First post\n\nHello from the first post body.", "2026-07-01", "Klaus's first post & excerpt"),
        ("second-post", "Second post", "# Second post\n\nFresh news in the second post.", "2026-07-20", ""),
        ("draft-post", "Draft post", "# Draft post\n\nNot ready yet.", "2026-07-25", ""),
    ] {
        let resp = http
            .put(format!("{}/website/pages/{}", server.api_url, slug))
            .bearer_auth(&token)
            .json(&json!({
                "title": title, "body_md": body,
                "page_kind": "post", "published_at": published,
                "meta_description": meta,
            }))
            .send()
            .expect("create post");
        assert_eq!(resp.status().as_u16(), 200, "create {}: {}", slug, resp.text().unwrap_or_default());
    }
    let resp = http
        .put(format!("{}/website/pages/home", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "Home", "body_md": "# Home\n\nWelcome to Xikaku.", "ord": 5 }))
        .send()
        .expect("create home");
    assert_eq!(resp.status().as_u16(), 200);
    let resp = http
        .post(format!("{}/website/pages/draft-post/visibility", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "hidden": true }))
        .send()
        .expect("hide draft");
    assert_eq!(resp.status().as_u16(), 200);

    // Public page list: posts carry kind/date; the draft is absent.
    let body = http.get(format!("{}/website/pages", server.api_url))
        .send().expect("list").json::<Value>().unwrap();
    let pages = body["pages"].as_array().unwrap();
    assert!(!pages.iter().any(|p| p["slug"] == "draft-post"), "draft must be hidden");
    let first = pages.iter().find(|p| p["slug"] == "first-post").unwrap();
    assert_eq!(first["page_kind"], json!("post"));
    assert_eq!(first["published_at"], json!("2026-07-01"));

    // Post SSR: BlogPosting JSON-LD, /blog canonical, article OG type, date line.
    let ssr = http.get(format!("{}/site/blog/first-post", server.url))
        .send().expect("post ssr").text().unwrap();
    assert!(ssr.contains(r#""@type":"BlogPosting""#), "missing BlogPosting: {}", &ssr[..600]);
    assert!(ssr.contains(r#""image":"https://xikaku.com/static/og-image.png""#), "BlogPosting image missing");
    assert!(ssr.contains(r#"href="https://xikaku.com/blog/first-post""#), "wrong canonical");
    assert!(ssr.contains(r#"content="article""#), "og:type must be article");
    assert!(ssr.contains(r#"article:published_time" content="2026-07-01""#));
    assert!(ssr.contains("July 1, 2026"), "post date line missing");
    assert!(ssr.contains("Hello from the first post body."));
    // Meta tags are HTML-escaped; JSON-LD is JSON-escaped, not entity-encoded.
    assert!(ssr.contains(r#"<meta property="og:description" content="Klaus&#39;s first post &amp; excerpt">"#));
    let ld = ssr.split(r#"<script type="application/ld+json">"#)
        .map(|s| s.split("</script>").next().unwrap())
        .find(|s| s.contains(r#""@type":"BlogPosting""#))
        .expect("BlogPosting block");
    let ld: Value = serde_json::from_str(ld).expect("BlogPosting JSON-LD must parse");
    assert_eq!(ld["description"], json!("Klaus's first post & excerpt"));
    assert_eq!(ld["headline"], json!("First post"));

    // A regular page is not served from the /blog/ path.
    let ssr = http.get(format!("{}/site/blog/home", server.url))
        .send().expect("page at post path").text().unwrap();
    assert!(!ssr.contains("Welcome to Xikaku."), "/blog/ must not serve regular pages");

    // The draft post renders as not-found for anonymous visitors.
    let ssr = http.get(format!("{}/site/blog/draft-post", server.url))
        .send().expect("draft ssr").text().unwrap();
    assert!(!ssr.contains("Not ready yet."), "draft content must not leak");

    // Blog index: full post bodies inline, newest first, draft excluded,
    // dates linking to /blog/{slug} permalinks.
    let index = http.get(format!("{}/site/blog", server.url))
        .send().expect("blog index").text().unwrap();
    let pos_second = index.find(r#"href="/blog/second-post""#).expect("second-post link");
    let pos_first = index.find(r#"href="/blog/first-post""#).expect("first-post link");
    assert!(pos_second < pos_first, "index must be newest-first");
    // The headline is a permalink too - that is the link a reader copies to
    // send someone a post.
    assert!(
        index.contains(r#"<h1><a href="/blog/first-post">First post</a></h1>"#),
        "post headline must link to its own page: {}", index
    );
    assert!(!index.contains("draft-post"), "draft must not appear on the index");
    assert!(index.contains("July 20, 2026"));
    assert!(index.contains("Hello from the first post body."), "index must render full bodies");
    assert!(index.contains("Fresh news in the second post."));

    // Home page selection ignores posts (home has the highest ord).
    let root = http.get(format!("{}/site", server.url))
        .send().expect("root ssr").text().unwrap();
    assert!(root.contains("Welcome to Xikaku."), "home must be the regular page, not a post");

    // RSS feed: both posts newest-first with RFC 2822 dates, draft excluded.
    let resp = http.get(format!("{}/site/blog/rss.xml", server.url))
        .send().expect("rss");
    assert!(resp.headers()["content-type"].to_str().unwrap().contains("rss"));
    let rss = resp.text().unwrap();
    assert!(rss.contains("<link>https://xikaku.com/blog/first-post</link>"));
    assert!(rss.contains("20 Jul 2026"), "pubDate missing: {}", rss);
    assert!(!rss.contains("draft-post"));
    let pos_second = rss.find("second-post").unwrap();
    let pos_first = rss.find("first-post").unwrap();
    assert!(pos_second < pos_first, "RSS must be newest-first");

    // Sitemap (marketing host): posts listed under /blog/, draft excluded.
    let sitemap = http.get(format!("{}/sitemap.xml", server.url))
        .header("Host", "xikaku.com")
        .send().expect("sitemap").text().unwrap();
    assert!(sitemap.contains("https://xikaku.com/blog/first-post"), "sitemap: {}", sitemap);
    assert!(sitemap.contains("<loc>https://xikaku.com/blog</loc>"), "sitemap must list the blog index: {}", sitemap);
    assert!(!sitemap.contains("draft-post"));

    // llms.txt: posts live in a dedicated Blog section with their dates.
    let llms = http.get(format!("{}/llms.txt", server.url))
        .send().expect("llms").text().unwrap();
    assert!(llms.contains("## Blog"), "llms.txt must have a Blog section");
    assert!(llms.contains("https://xikaku.com/blog/first-post"));
    assert!(llms.contains("(2026-07-01)"));
    assert!(!llms.contains("draft-post"));

    // A kind-less update (e.g. from an older client) must not demote the post.
    let resp = http
        .put(format!("{}/website/pages/first-post", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "First post", "body_md": "# First post\n\nEdited body." }))
        .send()
        .expect("kindless update");
    assert_eq!(resp.status().as_u16(), 200);
    let body = http.get(format!("{}/website/pages/first-post", server.api_url))
        .send().expect("get").json::<Value>().unwrap();
    assert_eq!(body["page_kind"], json!("post"), "kind must survive kind-less updates");
    assert_eq!(body["published_at"], json!("2026-07-01"), "date must survive kind-less updates");

    // Garbage publish dates are rejected; empty dates default to today.
    let resp = http
        .put(format!("{}/website/pages/bad-date", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "X", "body_md": "x", "page_kind": "post", "published_at": "sometime" }))
        .send()
        .expect("bad date");
    assert_eq!(resp.status().as_u16(), 400);
    let resp = http
        .put(format!("{}/website/pages/dated-post", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "Dated", "body_md": "x", "page_kind": "post" }))
        .send()
        .expect("default date");
    assert_eq!(resp.status().as_u16(), 200);
    let body = http.get(format!("{}/website/pages/dated-post", server.api_url))
        .send().expect("get").json::<Value>().unwrap();
    let published = body["published_at"].as_str().unwrap();
    assert_eq!(published.len(), 10, "published_at must default to a YYYY-MM-DD date, got {:?}", published);
}

#[test]
fn test_draft_post_publish_dates() {
    let server = TestServer::start();
    let token = server.admin_token();
    let http = server.http();
    let url = format!("{}/website/pages/wip", server.api_url);
    let get_admin = || http.get(&url).bearer_auth(&token).send().expect("get").json::<Value>().unwrap();

    // A post created hidden is a draft: admin-only and without a publish date.
    let resp = http.put(&url).bearer_auth(&token)
        .json(&json!({ "title": "Wip", "body_md": "# Wip\n\nfirst", "page_kind": "post", "hidden": true }))
        .send().expect("create draft");
    assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap_or_default());
    let body = get_admin();
    assert_eq!(body["hidden"], json!(true));
    assert_eq!(body["page_kind"], json!("post"));
    assert_eq!(body["published_at"], json!(""), "draft must stay undated");
    assert_eq!(http.get(&url).send().expect("anon").status().as_u16(), 404);

    // Editing the draft (kind and hidden omitted) keeps it a hidden, undated post.
    let resp = http.put(&url).bearer_auth(&token)
        .json(&json!({ "title": "Wip", "body_md": "# Wip\n\nsecond" }))
        .send().expect("edit draft");
    assert_eq!(resp.status().as_u16(), 200);
    let body = get_admin();
    assert_eq!(body["hidden"], json!(true));
    assert_eq!(body["page_kind"], json!("post"));
    assert_eq!(body["published_at"], json!(""));

    // Publishing dates the post today; hiding and showing it again keeps that date.
    let show = |hidden: bool| {
        let resp = http.post(format!("{}/visibility", url)).bearer_auth(&token)
            .json(&json!({ "hidden": hidden })).send().expect("visibility");
        assert_eq!(resp.status().as_u16(), 200);
    };
    show(false);
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    assert_eq!(get_admin()["published_at"], json!(today));
    assert_eq!(http.get(&url).send().expect("anon").status().as_u16(), 200);
    let resp = http.put(&url).bearer_auth(&token)
        .json(&json!({ "title": "Wip", "body_md": "# Wip\n\nthird", "published_at": "2026-01-02" }))
        .send().expect("backdate");
    assert_eq!(resp.status().as_u16(), 200);
    show(true);
    show(false);
    assert_eq!(get_admin()["published_at"], json!("2026-01-02"), "re-showing must not re-date");
}

/// A page created hidden is a draft too: admin-only at its URL, absent from
/// the public list, nav and sitemap, and public once published.
#[test]
fn test_draft_page_publish() {
    let server = TestServer::start();
    let token = server.admin_token();
    let http = server.http();
    let url = format!("{}/website/pages/wip-page", server.api_url);
    let resp = http.put(&url).bearer_auth(&token)
        .json(&json!({ "title": "Wip page", "body_md": "# Wip page

draft", "hidden": true }))
        .send().expect("create draft page");
    assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap_or_default());
    let body = http.get(&url).bearer_auth(&token).send().expect("admin get").json::<Value>().unwrap();
    assert_eq!(body["hidden"], json!(true));
    assert_eq!(body["page_kind"], json!("page"));
    assert_eq!(http.get(&url).send().expect("anon").status().as_u16(), 404);
    let listed = http.get(format!("{}/website/pages", server.api_url)).send().expect("list")
        .json::<Value>().unwrap();
    assert!(!listed["pages"].as_array().unwrap().iter().any(|p| p["slug"] == "wip-page"),
        "draft page must not be listed publicly");
    let sitemap = http.get(format!("{}/sitemap.xml", server.url)).send().expect("sitemap").text().unwrap();
    assert!(!sitemap.contains("wip-page"), "sitemap must omit draft page: {}", sitemap);

    let resp = http.post(format!("{}/visibility", url)).bearer_auth(&token)
        .json(&json!({ "hidden": false })).send().expect("publish");
    assert_eq!(resp.status().as_u16(), 200);
    let body = http.get(&url).send().expect("anon after publish").json::<Value>().unwrap();
    assert_eq!(body["hidden"], json!(false));
    assert_eq!(body["published_at"], json!(""), "pages never carry a publish date");
    let listed = http.get(format!("{}/website/pages", server.api_url)).send().expect("list")
        .json::<Value>().unwrap();
    assert!(listed["pages"].as_array().unwrap().iter().any(|p| p["slug"] == "wip-page"));
}

/// Path-level redirect map + bulk page import: the importer creates pages,
/// assets and legacy-URL redirects per site in one multipart call, and the
/// mapped WordPress-style paths 301 to their new homes.
#[test]
fn test_redirect_map_and_bulk_import() {
    let server = TestServer::start();
    let token = server.admin_token();
    let http = server.http();
    let no_redirect = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");

    // Hand-rolled multipart (the test client has no multipart feature).
    let manifest = json!({
        "lpms-ig1": {
            "title": "LPMS-IG1",
            "meta_description": "High precision IMU",
            "redirect_from": ["/products/inertial-measurement-units-imu/lpms-ig1/"]
        },
        "hello-post": {
            "page_kind": "post",
            "published_at": "2026-01-15",
            "redirect_from": ["/2026/01/hello-post/"]
        },
        "old-widget": {
            "title": "Old Widget",
            "hidden": true
        },
        "old-overview": {
            "title": "Old Overview",
            "redirect_to": "/lpms-ig1"
        }
    })
    .to_string();
    let b = "XSUSIBOUNDARY";
    let mut body = String::new();
    body.push_str(&format!("--{b}\r\nContent-Disposition: form-data; name=\"manifest\"\r\n\r\n{manifest}\r\n"));
    body.push_str(&format!("--{b}\r\nContent-Disposition: form-data; name=\"page\"; filename=\"lpms-ig1.md\"\r\n\r\n# LPMS-IG1\n\nSensor page body.\r\n"));
    body.push_str(&format!("--{b}\r\nContent-Disposition: form-data; name=\"page\"; filename=\"old-widget.md\"\r\n\r\n# Old Widget\n\nRetired sensor.\r\n"));
    body.push_str(&format!("--{b}\r\nContent-Disposition: form-data; name=\"page\"; filename=\"old-overview.md\"\r\n\r\n# Old Overview\n\nSuperseded.\r\n"));
    body.push_str(&format!("--{b}\r\nContent-Disposition: form-data; name=\"page\"; filename=\"hello-post.md\"\r\n\r\n# Hello\n\nPost body.\r\n"));
    body.push_str(&format!("--{b}\r\nContent-Disposition: form-data; name=\"asset\"; filename=\"pixel.png\"\r\nContent-Type: image/png\r\n\r\nPNGDATA\r\n"));
    body.push_str(&format!("--{b}--\r\n"));
    let resp = http
        .post(format!("{}/website/import?site=lpr", server.api_url))
        .bearer_auth(&token)
        .header("Content-Type", format!("multipart/form-data; boundary={b}"))
        .body(body)
        .send()
        .expect("import");
    assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap_or_default());
    let out = resp.json::<Value>().unwrap();
    assert_eq!(out["pages_written"], json!(4));
    assert_eq!(out["assets_written"], json!(1));
    assert_eq!(out["redirects_written"], json!(3));

    // A manifest "hidden" flag imports the page as a draft: admins see it,
    // the public does not.
    let resp = http
        .get(format!("{}/website/pages/old-widget?site=lpr", server.api_url))
        .send().expect("public hidden get");
    assert_eq!(resp.status().as_u16(), 404, "hidden import must not be public");
    let page = http
        .get(format!("{}/website/pages/old-widget?site=lpr", server.api_url))
        .bearer_auth(&token)
        .send().expect("admin hidden get").json::<Value>().unwrap();
    assert_eq!(page["hidden"], json!(true));

    // A manifest "redirect_to" retires the page: a hidden draft whose
    // address 301s through the redirect map and leaves the sitemap.
    let page = http
        .get(format!("{}/website/pages/old-overview?site=lpr", server.api_url))
        .bearer_auth(&token)
        .send().expect("admin retired get").json::<Value>().unwrap();
    assert_eq!(page["hidden"], json!(true), "a retired import must be a draft");
    let resp = no_redirect
        .get(format!("{}/site/old-overview", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("retired page");
    assert_eq!(resp.status().as_u16(), 301);
    assert_eq!(resp.headers()["location"].to_str().unwrap(), "/lpms-ig1");
    let sitemap = no_redirect
        .get(format!("{}/sitemap.xml", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("sitemap").text().unwrap();
    assert!(!sitemap.contains("/old-overview"), "retired page must stay out of the sitemap");
    assert!(sitemap.contains("/blog/hello-post"), "{}", sitemap);

    // Imported content is site-scoped and carries manifest metadata.
    let page = http
        .get(format!("{}/website/pages/lpms-ig1?site=lpr", server.api_url))
        .send().expect("get imported").json::<Value>().unwrap();
    assert_eq!(page["title"], json!("LPMS-IG1"));
    assert_eq!(page["meta_description"], json!("High precision IMU"));
    let post = http
        .get(format!("{}/website/pages/hello-post?site=lpr", server.api_url))
        .send().expect("get imported post").json::<Value>().unwrap();
    assert_eq!(post["page_kind"], json!("post"));
    let resp = http
        .get(format!("{}/website/pages/lpms-ig1?site=xikaku", server.api_url))
        .send().expect("cross-site get");
    assert_eq!(resp.status().as_u16(), 404, "import must not leak across sites");

    // The imported asset serves from the lpr store only.
    let resp = no_redirect
        .get(format!("{}/website/assets/pixel.png", server.api_url))
        .header("Host", "www.lp-research.com")
        .send().expect("asset lpr");
    assert_eq!(resp.status().as_u16(), 200);
    let resp = no_redirect
        .get(format!("{}/website/assets/pixel.png", server.api_url))
        .header("Host", "xikaku.com")
        .send().expect("asset xikaku");
    assert_eq!(resp.status().as_u16(), 404);

    // Legacy deep URL 301s on the lpr host; trailing slash and query are
    // tolerated, and the clean-URL form is used on the marketing host.
    let resp = no_redirect
        .get(format!("{}/site/products/inertial-measurement-units-imu/lpms-ig1/?utm_source=x", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("deep redirect");
    assert_eq!(resp.status().as_u16(), 301);
    assert_eq!(resp.headers()["location"].to_str().unwrap(), "/lpms-ig1");
    // Single-segment legacy URLs keep their WordPress trailing slash - the
    // NormalizePath wrapper must trim it before routing or these 404.
    let resp = no_redirect
        .get(format!("{}/site/2026/01/hello-post/", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("trailing slash deep");
    assert_eq!(resp.status().as_u16(), 301);
    let resp = no_redirect
        .get(format!("{}/site/lpms-ig1/", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("trailing slash page");
    assert_eq!(resp.status().as_u16(), 200, "live page with trailing slash must render");
    // Posts land on their /blog/ permalink.
    let resp = no_redirect
        .get(format!("{}/site/2026/01/hello-post/", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("post redirect");
    assert_eq!(resp.status().as_u16(), 301);
    assert_eq!(resp.headers()["location"].to_str().unwrap(), "/blog/hello-post");
    // Off the marketing host the target keeps the /site prefix.
    let resp = no_redirect
        .get(format!("{}/site/2026/01/hello-post/?site=lpr", server.url))
        .send().expect("post redirect dashboard host");
    assert_eq!(resp.status().as_u16(), 301);
    assert_eq!(resp.headers()["location"].to_str().unwrap(), "/site/blog/hello-post");
    // The other site's map is untouched.
    let resp = no_redirect
        .get(format!("{}/site/2026/01/hello-post/", server.url))
        .header("Host", "xikaku.com")
        .send().expect("cross-site path");
    assert_eq!(resp.status().as_u16(), 404);

    // Single-segment legacy paths work through the redirect API + slug route.
    let resp = http
        .put(format!("{}/website/redirects?site=lpr", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "from_path": "/old-sensor/", "to_path": "lpms-ig1" }))
        .send().expect("upsert redirect");
    assert_eq!(resp.status().as_u16(), 200);
    let resp = no_redirect
        .get(format!("{}/site/old-sensor", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("single-seg redirect");
    assert_eq!(resp.status().as_u16(), 301);
    assert_eq!(resp.headers()["location"].to_str().unwrap(), "/lpms-ig1");

    // List + delete round-trip.
    let list = http
        .get(format!("{}/website/redirects?site=lpr", server.api_url))
        .bearer_auth(&token)
        .send().expect("list").json::<Value>().unwrap();
    let redirects = list["redirects"].as_array().unwrap();
    assert_eq!(redirects.len(), 4, "two redirect_from entries, the retired page, and the manual one");
    let id = redirects.iter().find(|r| r["from_path"] == "/old-sensor").unwrap()["id"].as_i64().unwrap();
    let resp = http
        .delete(format!("{}/website/redirects/{}?site=lpr", server.api_url, id))
        .bearer_auth(&token)
        .send().expect("delete");
    assert_eq!(resp.status().as_u16(), 200);
    let resp = no_redirect
        .get(format!("{}/site/old-sensor", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("deleted redirect");
    assert_ne!(resp.status().as_u16(), 301, "deleted redirect must stop firing");

    // Unauthenticated writes are rejected by the default-deny middleware.
    let resp = http
        .put(format!("{}/website/redirects?site=lpr", server.api_url))
        .json(&json!({ "from_path": "/x/", "to_path": "/y" }))
        .send().expect("anon upsert");
    assert_eq!(resp.status().as_u16(), 401);
}

/// Hero videos run past 100 MB; the upload streams to disk and reports the size.
#[test]
fn test_large_video_asset_upload() {
    let server = TestServer::start();
    let http = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(300))
        .build()
        .unwrap();
    let token = server.admin_token();

    let size = 150 * 1024 * 1024;
    let boundary = "XBIGBOUNDARY";
    let mut mp = Vec::with_capacity(size + 256);
    mp.extend_from_slice(format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big.mp4\"\r\nContent-Type: video/mp4\r\n\r\n"
    ).as_bytes());
    mp.extend((0..size).map(|i| (i % 251) as u8));
    mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let resp = http
        .post(format!("{}/website/assets?site=xikaku", server.api_url))
        .bearer_auth(&token)
        .header("content-type", format!("multipart/form-data; boundary={boundary}"))
        .body(mp)
        .send().expect("upload video");
    assert!(resp.status().is_success(), "upload: {}", resp.text().unwrap_or_default());
    let v: serde_json::Value = resp.json().unwrap();
    assert_eq!(v["size"].as_u64(), Some(size as u64));

    let resp = http
        .get(format!("{}/website/assets/big.mp4", server.api_url))
        .header("Host", "xikaku.com")
        .header("Range", "bytes=1000-1003")
        .send().expect("get video");
    assert_eq!(resp.status().as_u16(), 206);
    assert_eq!(resp.bytes().unwrap().as_ref(), &[(1000 % 251) as u8, (1001 % 251) as u8, (1002 % 251) as u8, (1003 % 251) as u8]);
}

/// Video assets serve with byte-range support - Safari refuses to stream
/// media from a server that answers a Range request with a plain 200.
#[test]
fn test_video_asset_range_requests() {
    let server = TestServer::start();
    let http = reqwest::blocking::Client::new();
    let token = server.admin_token();

    let body = b"0123456789abcdef";
    let boundary = "XVIDBOUNDARY";
    let mut mp = Vec::new();
    mp.extend_from_slice(format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"loop.mp4\"\r\nContent-Type: video/mp4\r\n\r\n"
    ).as_bytes());
    mp.extend_from_slice(body);
    mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let resp = http
        .post(format!("{}/website/assets?site=xikaku", server.api_url))
        .bearer_auth(&token)
        .header("content-type", format!("multipart/form-data; boundary={boundary}"))
        .body(mp)
        .send().expect("upload video");
    assert!(resp.status().is_success(), "upload: {}", resp.text().unwrap_or_default());

    let get = |range: Option<&str>| {
        let mut req = http
            .get(format!("{}/website/assets/loop.mp4", server.api_url))
            .header("Host", "xikaku.com");
        if let Some(r) = range {
            req = req.header("Range", r);
        }
        req.send().expect("get video")
    };

    // Plain GET: the whole file, advertising range support and a validator.
    let resp = get(None);
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.headers()["content-type"].to_str().unwrap(), "video/mp4");
    assert_eq!(resp.headers()["accept-ranges"].to_str().unwrap(), "bytes");
    let last_modified = resp.headers()["last-modified"].to_str().unwrap().to_string();
    assert_eq!(resp.bytes().unwrap().as_ref(), body);

    // Revalidation answers 304 instead of re-shipping the file.
    let resp = http
        .get(format!("{}/website/assets/loop.mp4", server.api_url))
        .header("Host", "xikaku.com")
        .header("If-Modified-Since", &last_modified)
        .send().expect("revalidate");
    assert_eq!(resp.status().as_u16(), 304);
    assert!(resp.bytes().unwrap().is_empty());

    // Safari's opening probe.
    let resp = get(Some("bytes=0-1"));
    assert_eq!(resp.status().as_u16(), 206);
    assert_eq!(resp.headers()["content-range"].to_str().unwrap(), "bytes 0-1/16");
    assert_eq!(resp.bytes().unwrap().as_ref(), b"01");

    // Open-ended tail read.
    let resp = get(Some("bytes=10-"));
    assert_eq!(resp.status().as_u16(), 206);
    assert_eq!(resp.headers()["content-range"].to_str().unwrap(), "bytes 10-15/16");
    assert_eq!(resp.bytes().unwrap().as_ref(), b"abcdef");

    // Past EOF: unsatisfiable.
    let resp = get(Some("bytes=16-"));
    assert_eq!(resp.status().as_u16(), 416);
    assert_eq!(resp.headers()["content-range"].to_str().unwrap(), "bytes */16");
}

/// Photo background theme: /static/bg.jpg serves the per-host artwork and the
/// shell opts into the frosted-panel layer on both marketing hosts.
#[test]
fn test_site_background_theme() {
    let server = TestServer::start();
    let http = reqwest::blocking::Client::new();

    // No background configured: no image is served, the shell stays flat.
    for host in ["xikaku.com", "www.lp-research.com"] {
        let resp = http.get(format!("{}/static/bg.jpg", server.url))
            .header("Host", host)
            .send().expect("bg image");
        assert_eq!(resp.status().as_u16(), 404, "{} must serve no bg by default", host);
        let shell = http.get(format!("{}/site", server.url))
            .header("Host", host)
            .send().expect("shell").text().unwrap();
        assert!(!shell.contains(r#"<body class="has-bg"#), "{} shell must stay flat without a bg", host);
    }

    // An uploaded asset chosen via the bg_image setting activates the theme,
    // per site.
    let token = server.admin_token();
    let boundary = "XBGBOUNDARY";
    let mut mp = Vec::new();
    mp.extend_from_slice(format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"custom-bg.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n"
    ).as_bytes());
    mp.extend_from_slice(b"fake-jpeg-bytes");
    mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let resp = http
        .post(format!("{}/website/assets?site=xikaku", server.api_url))
        .bearer_auth(&token)
        .header("content-type", format!("multipart/form-data; boundary={boundary}"))
        .body(mp)
        .send().expect("upload bg asset");
    assert!(resp.status().is_success(), "upload: {}", resp.text().unwrap_or_default());

    let resp = http
        .put(format!("{}/site/admin/settings?site=xikaku", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "bg_image": "custom-bg.jpg" }))
        .send().expect("set bg_image");
    assert_eq!(resp.status().as_u16(), 200);

    let resp = http.get(format!("{}/static/bg.jpg", server.url))
        .header("Host", "xikaku.com")
        .send().expect("custom bg");
    assert_eq!(resp.headers()["content-type"].to_str().unwrap(), "image/jpeg");
    assert_eq!(resp.bytes().unwrap().as_ref(), b"fake-jpeg-bytes");
    // The shell's bg URL is re-versioned so browsers fetch the change at once.
    let shell = http.get(format!("{}/site", server.url))
        .header("Host", "xikaku.com")
        .send().expect("shell").text().unwrap();
    assert!(shell.contains(r#"<body class="has-bg" style="--bg-veil:72%">"#), "custom bg must activate the theme with the default veil");
    assert!(shell.contains("/static/bg.jpg?v="), "shell must reference a versioned bg URL");
    // The other site is untouched.
    let resp = http.get(format!("{}/static/bg.jpg", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("lpr bg");
    assert_eq!(resp.status().as_u16(), 404, "lpr must stay without a bg");

    // Veil strength and parallax reach the shell; invalid values are rejected.
    let resp = http
        .put(format!("{}/site/admin/settings?site=xikaku", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "bg_veil": "40", "bg_parallax": "1" }))
        .send().expect("set veil+parallax");
    assert_eq!(resp.status().as_u16(), 200);
    let shell = http.get(format!("{}/site", server.url))
        .header("Host", "xikaku.com")
        .send().expect("shell").text().unwrap();
    assert!(shell.contains(r#"<body class="has-bg bg-parallax" style="--bg-veil:40%">"#), "custom veil + parallax must reach the shell");
    for bad in [json!({ "bg_veil": "150" }), json!({ "bg_veil": "abc" }), json!({ "bg_parallax": "yes" })] {
        let resp = http
            .put(format!("{}/site/admin/settings?site=xikaku", server.api_url))
            .bearer_auth(&token)
            .json(&bad)
            .send().expect("bad setting");
        assert_eq!(resp.status().as_u16(), 400, "{} must be rejected", bad);
    }

    // A name that is not an uploaded asset is rejected.
    let resp = http
        .put(format!("{}/site/admin/settings?site=xikaku", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "bg_image": "missing.png" }))
        .send().expect("set missing");
    assert_eq!(resp.status().as_u16(), 400);

    // Clearing the setting removes the background entirely.
    let resp = http
        .put(format!("{}/site/admin/settings?site=xikaku", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "bg_image": "" }))
        .send().expect("clear bg_image");
    assert_eq!(resp.status().as_u16(), 200);
    let resp = http.get(format!("{}/static/bg.jpg", server.url))
        .header("Host", "xikaku.com")
        .send().expect("cleared bg");
    assert_eq!(resp.status().as_u16(), 404, "cleared bg must serve nothing");
    let shell = http.get(format!("{}/site", server.url))
        .header("Host", "xikaku.com")
        .send().expect("shell").text().unwrap();
    assert!(!shell.contains(r#"<body class="has-bg"#), "cleared bg must return to the flat theme");
}

/// Per-site chrome flags: light_only pins the light palette, no_topbar drops
/// the top bar and renders the brand above the sidebar nav.
#[test]
fn test_site_chrome_flags() {
    let server = TestServer::start();
    let http = reqwest::blocking::Client::new();
    let token = server.admin_token();
    let lpr_shell = || {
        http.get(format!("{}/site", server.url))
            .header("Host", "www.lp-research.com")
            .send().expect("shell").text().unwrap()
    };

    // Defaults: dual theme, top bar, sidebar filled in by the client.
    let shell = lpr_shell();
    assert!(shell.contains(r#"<html lang="en">"#), "default shell must not pin a theme");
    assert!(shell.contains("<body>"), "default shell must carry no body class");
    assert!(shell.contains(r#"<aside class="sidebar" id="sidebar"></aside>"#));
    assert!(shell.contains(r#""theme":"""#) && shell.contains(r#""no_topbar":false"#) && shell.contains(r#""sidebar_logo":false"#));

    let resp = http
        .put(format!("{}/site/admin/settings?site=lpr", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "theme_mode": "light", "no_topbar": "1", "sidebar_logo": "1" }))
        .send().expect("set chrome flags");
    assert_eq!(resp.status().as_u16(), 200);

    let shell = lpr_shell();
    assert!(shell.contains(r#"<html lang="en" data-theme="light">"#), "theme_mode=light must pin the light theme before paint");
    assert!(shell.contains(r#"<body class="no-topbar sidebar-logo">"#), "no_topbar and sidebar_logo must reach the body class");
    assert!(shell.contains(r#"class="sidebar-brand""#), "the brand must render inside the sidebar");
    assert!(shell.contains(r#"<div class="layout no-toc" id="layout">"#), "the sidebar column must show immediately");
    assert!(shell.contains(r#""theme":"light""#) && shell.contains(r#""no_topbar":true"#) && shell.contains(r#""sidebar_logo":true"#));
    // lpr has compiled logo artwork; the sidebar brand must use it.
    let brand = shell.split(r#"class="sidebar-brand""#).nth(1).unwrap();
    assert!(brand[..200].contains("/static/logo.png?v="), "sidebar brand must carry the logo imgs");

    // The flags are independent: dark-only keeps the attribute-less default
    // palette, and dropping sidebar_logo keeps the topbar-less body class
    // while the sidebar goes back to nav-only.
    let resp = http
        .put(format!("{}/site/admin/settings?site=lpr", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "theme_mode": "dark", "sidebar_logo": "" }))
        .send().expect("set dark, clear sidebar logo");
    assert_eq!(resp.status().as_u16(), 200);
    let shell = lpr_shell();
    assert!(shell.contains(r#"<html lang="en">"#), "dark pin needs no html attribute");
    assert!(shell.contains(r#""theme":"dark""#), "the client must see the dark lock");
    assert!(shell.contains(r#"<body class="no-topbar">"#));
    assert!(shell.contains(r#"<aside class="sidebar" id="sidebar"></aside>"#), "no sidebar_logo = no SSR brand");

    // The flags stay per-site.
    let shell = http.get(format!("{}/site", server.url))
        .header("Host", "xikaku.com")
        .send().expect("shell").text().unwrap();
    assert!(shell.contains(r#"<html lang="en">"#) && shell.contains("<body>"), "the other site is untouched");

    // Round-trip through the settings API.
    let resp = http
        .get(format!("{}/site/admin/settings?site=lpr", server.api_url))
        .bearer_auth(&token)
        .send().expect("get settings");
    let s: serde_json::Value = resp.json().unwrap();
    assert_eq!(s["theme_mode"], "dark");
    assert_eq!(s["no_topbar"], "1");
    assert_eq!(s["sidebar_logo"], "");

    // A configured top bar logo height reaches the shell as CSS variables,
    // growing the bar with the logo; clearing it restores the defaults.
    let resp = http
        .put(format!("{}/site/admin/settings?site=lpr", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "logo_height": "77" }))
        .send().expect("set logo height");
    assert_eq!(resp.status().as_u16(), 200);
    let shell = lpr_shell();
    assert!(shell.contains("--brand-logo-h:77px"), "logo height must reach the shell");
    assert!(shell.contains("--topbar-h:93px"), "the top bar must grow with the logo");
    assert!(shell.contains("@media (max-width: 720px){:root:root{--brand-logo-h:40px;--topbar-h:56px}}"),
        "phones must cap the logo at 40px with the default bar height");
    let resp = http
        .put(format!("{}/site/admin/settings?site=lpr", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "logo_height": "" }))
        .send().expect("clear logo height");
    assert_eq!(resp.status().as_u16(), 200);
    assert!(!lpr_shell().contains("--brand-logo-h:77px"), "cleared height must fall back to the CSS default");

    // A font preset reaches the shell as the body font variable; clearing it
    // restores the compiled-in sans stack.
    let resp = http
        .put(format!("{}/site/admin/settings?site=lpr", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "font": "mono" }))
        .send().expect("set font");
    assert_eq!(resp.status().as_u16(), 200);
    assert!(lpr_shell().contains("--font-body:ui-monospace"), "font preset must reach the shell");
    let resp = http
        .put(format!("{}/site/admin/settings?site=lpr", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "font": "inter" }))
        .send().expect("set inter");
    assert_eq!(resp.status().as_u16(), 200);
    let shell = lpr_shell();
    assert!(shell.contains("--font-body:\"Inter\"") && shell.contains("src:url(/docs/inter-latin.woff2)"), "inter preset must self-host the font");
    let font = http.get(format!("{}/docs/inter-latin.woff2", server.url)).send().expect("font asset");
    assert_eq!(font.status().as_u16(), 200);
    assert_eq!(font.headers()["content-type"], "font/woff2");
    assert_eq!(&font.bytes().expect("font bytes")[..4], b"wOF2");
    let resp = http
        .put(format!("{}/site/admin/settings?site=lpr", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "font": "" }))
        .send().expect("clear font");
    assert_eq!(resp.status().as_u16(), 200);
    assert!(!lpr_shell().contains(":root:root{--font-body:"), "cleared font must fall back to the CSS default");

    // Invalid values are rejected.
    for bad in [json!({ "theme_mode": "auto" }), json!({ "no_topbar": "2" }), json!({ "sidebar_logo": "yes" }), json!({ "logo_height": "500" }), json!({ "font": "comic" })] {
        let resp = http
            .put(format!("{}/site/admin/settings?site=lpr", server.api_url))
            .bearer_auth(&token)
            .json(&bad)
            .send().expect("bad flag");
        assert_eq!(resp.status().as_u16(), 400, "{} must be rejected", bad);
    }

    // Clearing restores the default chrome.
    let resp = http
        .put(format!("{}/site/admin/settings?site=lpr", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "theme_mode": "", "no_topbar": "" }))
        .send().expect("clear chrome flags");
    assert_eq!(resp.status().as_u16(), 200);
    let shell = lpr_shell();
    assert!(shell.contains(r#"<html lang="en">"#) && shell.contains("<body>"));
    assert!(shell.contains(r#"<aside class="sidebar" id="sidebar"></aside>"#));
}

/// In-site i18n: translated pages live at /{lang}/{slug} with their own
/// slugs, linked to their default-language partner; the shell, canonicals,
/// hreflang pairs, sitemap, blog and llms.txt are language-aware.
#[test]
fn test_site_i18n() {
    let server = TestServer::start();
    let http = reqwest::blocking::Client::new();
    let token = server.admin_token();

    // English pages, then Japanese translations (one with a Japanese slug).
    for (slug, title, ord) in [("home", "Home", 0), ("about", "About Us", 10)] {
        let resp = http
            .put(format!("{}/website/pages/{}?site=lpr", server.api_url, slug))
            .bearer_auth(&token)
            .json(&json!({ "title": title, "body_md": format!("# {}", title), "ord": ord }))
            .send().expect("create en page");
        assert_eq!(resp.status().as_u16(), 200);
    }
    let resp = http
        .put(format!("{}/website/pages/home?site=lpr&lang=ja", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "ホーム", "body_md": "# ホーム", "ord": 0, "translation_of": "home" }))
        .send().expect("create ja home");
    assert_eq!(resp.status().as_u16(), 200, "ja may reuse the en slug");
    let resp = http
        .put(format!("{}/website/pages/{}?site=lpr&lang=ja", server.api_url, urlencoding("会社情報")))
        .bearer_auth(&token)
        .json(&json!({ "title": "会社情報", "body_md": "# 会社情報\n\n日本語のページです。", "ord": 10, "translation_of": "about" }))
        .send().expect("create ja about");
    assert_eq!(resp.status().as_u16(), 200);

    // Unknown languages and dangling translation links are rejected.
    let resp = http
        .put(format!("{}/website/pages/x?site=lpr&lang=xx", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "X", "body_md": "# X" }))
        .send().expect("bad lang");
    assert_eq!(resp.status().as_u16(), 400);
    let resp = http
        .put(format!("{}/website/pages/y?site=lpr&lang=ja", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "Y", "body_md": "# Y", "translation_of": "missing" }))
        .send().expect("dangling translation");
    assert_eq!(resp.status().as_u16(), 400);

    // The Japanese home renders with the ja shell and hreflang pair.
    let shell = http.get(format!("{}/site/ja", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("ja home").text().unwrap();
    assert!(shell.contains(r#"<html lang="ja">"#), "ja shell must carry the document language");
    assert!(shell.contains(r#""lang":"ja""#) && shell.contains(r#""langs":["ja"]"#));
    assert!(shell.contains(r#"<link rel="canonical" href="https://www.lp-research.com/ja/">"#));
    assert!(shell.contains(r#"hreflang="en" href="https://www.lp-research.com/">"#));
    assert!(shell.contains(r#"hreflang="x-default" href="https://www.lp-research.com/">"#));
    assert!(shell.contains("ホーム"), "the ja body must render");

    // A Japanese-slug page under /ja/, requested percent-encoded.
    let shell = http.get(format!("{}/site/ja/{}", server.url, urlencoding("会社情報")))
        .header("Host", "www.lp-research.com")
        .send().expect("ja about").text().unwrap();
    assert!(shell.contains("日本語のページです"));
    assert!(shell.contains(r#"<link rel="canonical" href="https://www.lp-research.com/ja/%E4%BC%9A%E7%A4%BE%E6%83%85%E5%A0%B1">"#));
    assert!(shell.contains(r#"hreflang="en" href="https://www.lp-research.com/about">"#));

    // The English partner links back.
    let shell = http.get(format!("{}/site/about", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("en about").text().unwrap();
    assert!(shell.contains(r#"<html lang="en">"#));
    assert!(shell.contains(r#"hreflang="ja" href="https://www.lp-research.com/ja/%E4%BC%9A%E7%A4%BE%E6%83%85%E5%A0%B1">"#));

    // Blog: a Japanese post appears on /ja/blog but not on /blog.
    let resp = http
        .put(format!("{}/website/pages/news-1?site=lpr&lang=ja", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "翻訳記事マーカー", "body_md": "# 翻訳記事マーカー", "page_kind": "post", "published_at": "2026-08-01" }))
        .send().expect("ja post");
    assert_eq!(resp.status().as_u16(), 200);
    let ja_blog = http.get(format!("{}/site/ja/blog", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("ja blog").text().unwrap();
    assert!(ja_blog.contains("翻訳記事マーカー"), "ja blog must list the ja post");
    let en_blog = http.get(format!("{}/site/blog", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("en blog").text().unwrap();
    assert!(!en_blog.contains("翻訳記事マーカー"), "the en blog must not list ja posts");

    // Sitemap carries both languages with hreflang alternates; llms.txt
    // stays default-language.
    let sitemap = http.get(format!("{}/sitemap.xml", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("sitemap").text().unwrap();
    assert!(sitemap.contains("https://www.lp-research.com/ja/%E4%BC%9A%E7%A4%BE%E6%83%85%E5%A0%B1"));
    assert!(sitemap.contains(r#"<xhtml:link rel="alternate" hreflang="ja""#));
    let llms = http.get(format!("{}/llms.txt", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("llms").text().unwrap();
    assert!(llms.contains("## Pages (ja)"), "llms.txt must carry a section per language");
    assert!(llms.contains("https://www.lp-research.com/ja/"), "ja entries use /ja/ URLs");
    let en_section = llms.split("## Pages (ja)").next().unwrap();
    assert!(!en_section.contains("会社情報"), "ja pages stay out of the default-language list");

    // A /ja/-keyed redirect overrides the shared key for ja requests only.
    let resp = http
        .post(format!("{}/website/redirects/import?site=lpr", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "redirects": [
            { "from_path": "/old-product", "to_path": "/about" },
            { "from_path": "/ja/old-product", "to_path": "/ja/home" },
            { "from_path": "/legacy-only", "to_path": "/about" },
        ] }))
        .send().expect("import redirects");
    assert_eq!(resp.status().as_u16(), 200);
    let no_follow = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build().unwrap();
    let location = |path: &str| {
        let resp = no_follow.get(format!("{}/site{}", server.url, path))
            .header("Host", "www.lp-research.com")
            .send().expect("redirect probe");
        assert_eq!(resp.status().as_u16(), 301, "{path}");
        resp.headers()["location"].to_str().unwrap().to_string()
    };
    assert_eq!(location("/old-product"), "/about");
    assert_eq!(location("/ja/old-product"), "/ja/home");
    assert_eq!(location("/ja/legacy-only"), "/about", "ja falls back to the shared key");

    // The other site declares no languages: /site/ja is a plain slug there.
    let shell = http.get(format!("{}/site/ja", server.url))
        .header("Host", "xikaku.com")
        .send().expect("xikaku /ja").text().unwrap();
    assert!(shell.contains(r#"<html lang="en">"#));
}

fn urlencoding(s: &str) -> String {
    s.bytes().map(|b| format!("%{:02X}", b)).collect()
}

/// An unknown slug is a real 404 (shell + noindex), not a soft-404 200; the
/// home fallback and existing pages stay 200.
#[test]
fn test_unknown_slug_is_404() {
    let server = TestServer::start();
    let http = reqwest::blocking::Client::new();
    let resp = http.get(format!("{}/site/definitely-not-a-page", server.url))
        .header("Host", "xikaku.com")
        .send().expect("unknown slug");
    assert_eq!(resp.status().as_u16(), 404);
    let body = resp.text().unwrap();
    assert!(body.contains(r#"<meta name="robots" content="noindex">"#));
    let resp = http.get(format!("{}/site", server.url))
        .header("Host", "xikaku.com")
        .send().expect("home");
    assert_eq!(resp.status().as_u16(), 200);
    let resp = http.get(format!("{}/site/imprint", server.url))
        .header("Host", "xikaku.com")
        .send().expect("imprint");
    assert_eq!(resp.status().as_u16(), 200);
}

/// Per-site favicon: an uploaded asset chosen via the favicon_image setting
/// serves on every icon route; clearing it restores the compiled artwork.
#[test]
fn test_site_favicon_upload() {
    let server = TestServer::start();
    let http = reqwest::blocking::Client::new();
    let token = server.admin_token();

    let compiled = http.get(format!("{}/favicon.ico", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("compiled favicon");
    assert_eq!(compiled.headers()["content-type"].to_str().unwrap(), "image/x-icon");
    let compiled_bytes = compiled.bytes().unwrap();

    let boundary = "XFAVBOUNDARY";
    let mut mp = Vec::new();
    mp.extend_from_slice(format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"my-favicon.png\"\r\nContent-Type: image/png\r\n\r\n"
    ).as_bytes());
    mp.extend_from_slice(b"fake-favicon-png");
    mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let resp = http
        .post(format!("{}/website/assets?site=lpr", server.api_url))
        .bearer_auth(&token)
        .header("content-type", format!("multipart/form-data; boundary={boundary}"))
        .body(mp)
        .send().expect("upload favicon asset");
    assert!(resp.status().is_success(), "upload: {}", resp.text().unwrap_or_default());
    let resp = http
        .put(format!("{}/site/admin/settings?site=lpr", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "favicon_image": "my-favicon.png" }))
        .send().expect("set favicon_image");
    assert_eq!(resp.status().as_u16(), 200);

    // Every icon route serves the upload, typed by its extension.
    for path in ["/favicon.ico", "/static/favicon-32.png", "/static/favicon-180.png", "/static/icon.png"] {
        let resp = http.get(format!("{}{}", server.url, path))
            .header("Host", "www.lp-research.com")
            .send().expect("custom favicon");
        assert_eq!(resp.headers()["content-type"].to_str().unwrap(), "image/png", "{}", path);
        assert_eq!(resp.bytes().unwrap().as_ref(), b"fake-favicon-png", "{}", path);
    }
    // The shell's icon links are re-versioned so browsers refetch at once.
    let shell = http.get(format!("{}/site", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("shell").text().unwrap();
    assert!(shell.contains("href=\"/favicon.ico?v="), "favicon.ico link must carry a version");
    assert!(!shell.contains("/static/favicon-32.png?v=2"), "static version must be replaced");
    // The other site keeps its compiled artwork.
    let resp = http.get(format!("{}/favicon.ico", server.url))
        .header("Host", "xikaku.com")
        .send().expect("xikaku favicon");
    assert_eq!(resp.headers()["content-type"].to_str().unwrap(), "image/x-icon");

    // Unknown asset names are rejected; clearing restores the compiled icon.
    let resp = http
        .put(format!("{}/site/admin/settings?site=lpr", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "favicon_image": "missing.png" }))
        .send().expect("set missing");
    assert_eq!(resp.status().as_u16(), 400);
    let resp = http
        .put(format!("{}/site/admin/settings?site=lpr", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "favicon_image": "" }))
        .send().expect("clear favicon");
    assert_eq!(resp.status().as_u16(), 200);
    let resp = http.get(format!("{}/favicon.ico", server.url))
        .header("Host", "www.lp-research.com")
        .send().expect("restored favicon");
    assert_eq!(resp.bytes().unwrap(), compiled_bytes);
}

/// Dynamic site registry: a site created through the owner API serves on its
/// host with scoped content and an uploaded logo; host collisions are
/// rejected; edits apply live.
#[test]
fn test_dynamic_site_registry() {
    let server = TestServer::start();
    let http = reqwest::blocking::Client::new();
    let token = server.admin_token();

    // The seeded registry lists the built-in sites in order.
    let list = http.get(format!("{}/sites", server.api_url))
        .bearer_auth(&token)
        .send().expect("list sites").json::<Value>().unwrap();
    let ids: Vec<_> = list["sites"].as_array().unwrap().iter()
        .map(|s| s["id"].as_str().unwrap().to_string()).collect();
    assert_eq!(ids, vec!["xikaku", "lpr"]);

    // Create a personal site.
    let resp = http.post(format!("{}/sites", server.api_url))
        .bearer_auth(&token)
        .json(&json!({
            "id": "klaus",
            "name": "Klaus Petersen",
            "hosts": ["klaus.xikaku.com"],
            "public_base": "https://klaus.xikaku.com",
        }))
        .send().expect("create site");
    assert_eq!(resp.status().as_u16(), 200, "create: {}", resp.text().unwrap_or_default());

    // It resolves by Host: shell carries its config, no background artwork
    // yet, and the brand falls back to text (no logo URL).
    let shell = http.get(format!("{}/site", server.url))
        .header("Host", "klaus.xikaku.com")
        .send().expect("shell").text().unwrap();
    assert!(shell.contains(r#""id":"klaus""#), "shell must carry the new site config");
    assert!(!shell.contains(r#"<body class="has-bg"#), "a young site has no bg artwork");
    assert!(shell.contains(r#""brand_logo":"""#), "no logo yet means text brand");
    let resp = http.get(format!("{}/static/logo.png", server.url))
        .header("Host", "klaus.xikaku.com")
        .send().expect("logo 404");
    assert_eq!(resp.status().as_u16(), 404);

    // Content is scoped to the new site and renders on its host.
    let resp = http.put(format!("{}/website/pages/profile?site=klaus", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "Profile", "body_md": "# Profile\n\nHello from my personal site." }))
        .send().expect("create page");
    assert_eq!(resp.status().as_u16(), 200, "page: {}", resp.text().unwrap_or_default());
    let page = http.get(format!("{}/site/profile", server.url))
        .header("Host", "klaus.xikaku.com")
        .send().expect("page").text().unwrap();
    assert!(page.contains("Hello from my personal site."));
    let resp = http.get(format!("{}/website/pages/profile?site=xikaku", server.api_url))
        .send().expect("cross-site page");
    assert_eq!(resp.status().as_u16(), 404, "content must not leak across sites");
    // The sole page acts as the home page, so the sitemap lists the root.
    let sitemap = http.get(format!("{}/sitemap.xml", server.url))
        .header("Host", "klaus.xikaku.com")
        .send().expect("sitemap").text().unwrap();
    assert!(sitemap.contains("<loc>https://klaus.xikaku.com/</loc>"), "{}", sitemap);

    // An uploaded logo serves at the shared path for this site only.
    let boundary = "XLOGOBOUNDARY";
    let mut mp = Vec::new();
    mp.extend_from_slice(format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"me.png\"\r\nContent-Type: image/png\r\n\r\n"
    ).as_bytes());
    mp.extend_from_slice(b"fake-png-bytes");
    mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let resp = http
        .post(format!("{}/website/assets?site=klaus", server.api_url))
        .bearer_auth(&token)
        .header("content-type", format!("multipart/form-data; boundary={boundary}"))
        .body(mp)
        .send().expect("upload logo");
    assert!(resp.status().is_success(), "upload: {}", resp.text().unwrap_or_default());
    let resp = http
        .put(format!("{}/site/admin/settings?site=klaus", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "logo_image": "me.png" }))
        .send().expect("set logo");
    assert_eq!(resp.status().as_u16(), 200);
    let resp = http.get(format!("{}/static/logo.png", server.url))
        .header("Host", "klaus.xikaku.com")
        .send().expect("custom logo");
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.bytes().unwrap().as_ref(), b"fake-png-bytes");
    let shell = http.get(format!("{}/site", server.url))
        .header("Host", "klaus.xikaku.com")
        .send().expect("shell").text().unwrap();
    assert!(shell.contains("/static/logo.png?v="), "shell must advertise the versioned logo");
    // The other sites keep their compiled logos.
    let resp = http.get(format!("{}/static/logo.png", server.url))
        .header("Host", "xikaku.com")
        .send().expect("xikaku logo");
    assert!(resp.bytes().unwrap().len() > 1000, "xikaku must keep its compiled logo");

    // A host already claimed by another site is rejected; so is a reserved one.
    for hosts in [json!(["xikaku.com"]), json!(["susi.lp-research.com"])] {
        let resp = http.post(format!("{}/sites", server.api_url))
            .bearer_auth(&token)
            .json(&json!({ "id": "dup", "name": "Dup", "hosts": hosts, "public_base": "https://dup.example" }))
            .send().expect("dup site");
        assert_eq!(resp.status().as_u16(), 400, "hosts {} must be rejected", hosts);
    }

    // Edits apply live; the blog nav flag can be switched off.
    let resp = http.put(format!("{}/sites/klaus", server.api_url))
        .bearer_auth(&token)
        .json(&json!({
            "name": "Klaus P.",
            "hosts": ["klaus.xikaku.com"],
            "public_base": "https://klaus.xikaku.com",
            "tagline": "Old school",
            "has_blog": false,
            "show_updated": false,
        }))
        .send().expect("update site");
    assert_eq!(resp.status().as_u16(), 200, "update: {}", resp.text().unwrap_or_default());
    let shell = http.get(format!("{}/site", server.url))
        .header("Host", "klaus.xikaku.com")
        .send().expect("shell").text().unwrap();
    assert!(shell.contains(r#""name":"Klaus P.""#), "edit must reach the served shell");
    assert!(shell.contains(r#""has_blog":false"#), "blog flag must reach the shell");
    assert!(shell.contains(r#""show_updated":false"#), "updated flag must reach the shell");
    let shell = http.get(format!("{}/site", server.url))
        .header("Host", "xikaku.com")
        .send().expect("shell").text().unwrap();
    assert!(shell.contains(r#""has_blog":true"#), "existing sites keep the blog on");
}

/// Blog bylines: a post credits a user account, the public site shows that
/// user's real name (never their username), and a name change reaches every
/// post the author wrote.
#[test]
fn test_blog_post_byline() {
    let server = TestServer::start();
    let token = server.admin_token();
    let http = server.http();

    // An author with a real name, and one who never filled theirs in.
    for (username, email) in [
        ("byline_klaus", "byline_klaus@example.com"),
        ("byline_anon", "byline_anon@example.com"),
    ] {
        let resp = http
            .post(format!("{}/auth/users", server.api_url))
            .bearer_auth(&token)
            .json(&json!({
                "username": username, "email": email,
                "role": "user", "password": "bylinepw123",
            }))
            .send()
            .expect("create author");
        assert!(resp.status().is_success(), "create {}: {}", username, resp.text().unwrap_or_default());
    }
    let resp = http
        .put(format!("{}/auth/users/byline_klaus/profile", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "first_name": " Klaus ", "last_name": "Petersen" }))
        .send()
        .expect("set name");
    assert_eq!(resp.status().as_u16(), 200, "set name: {}", resp.text().unwrap_or_default());
    let body = http.get(format!("{}/auth/users", server.api_url))
        .bearer_auth(&token).send().expect("list users").json::<Value>().unwrap();
    let klaus = body.as_array().unwrap().iter()
        .find(|u| u["username"] == "byline_klaus").expect("author listed");
    assert_eq!(klaus["first_name"], json!("Klaus"), "name must be stored trimmed");
    assert_eq!(klaus["email"], json!("byline_klaus@example.com"), "profile must keep the email");

    for (slug, title, published, author) in [
        ("byline-post", "Byline post", "2026-07-01", "byline_klaus"),
        ("nameless-post", "Nameless post", "2026-07-02", "byline_anon"),
    ] {
        let resp = http
            .put(format!("{}/website/pages/{}", server.api_url, slug))
            .bearer_auth(&token)
            .json(&json!({
                "title": title, "body_md": format!("# {}\n\nBody of {}.", title, slug),
                "page_kind": "post", "published_at": published,
                "author_username": author,
            }))
            .send()
            .expect("create post");
        assert_eq!(resp.status().as_u16(), 200, "create {}: {}", slug, resp.text().unwrap_or_default());
    }

    // Public reads expose the byline name but never the account behind it.
    let body = http.get(format!("{}/website/pages/byline-post", server.api_url))
        .send().expect("public get").json::<Value>().unwrap();
    assert_eq!(body["author_name"], json!("Klaus Petersen"));
    assert!(body.get("author_username").is_none(), "public read must not leak the username");
    let body = http.get(format!("{}/website/pages/byline-post", server.api_url))
        .bearer_auth(&token).send().expect("admin get").json::<Value>().unwrap();
    assert_eq!(body["author_username"], json!("byline_klaus"), "the editor needs the account");

    // An author with no name set renders no byline at all - never a username.
    let body = http.get(format!("{}/website/pages", server.api_url))
        .send().expect("list").json::<Value>().unwrap();
    let nameless = body["pages"].as_array().unwrap().iter()
        .find(|p| p["slug"] == "nameless-post").unwrap();
    assert_eq!(nameless["author_name"], json!(null));

    // SSR: byline on the date line, and a Person author in the JSON-LD.
    let ssr = http.get(format!("{}/site/blog/byline-post", server.url))
        .send().expect("post ssr").text().unwrap();
    assert!(ssr.contains("July 1, 2026 &middot; by Klaus Petersen"), "byline missing from post");
    assert!(ssr.contains(r#""author":{"@type":"Person","name":"Klaus Petersen"}"#), "Person JSON-LD missing");
    let ssr = http.get(format!("{}/site/blog/nameless-post", server.url))
        .send().expect("nameless ssr").text().unwrap();
    assert!(!ssr.contains("byline_anon"), "a username must never reach the public page");
    assert!(!ssr.contains("July 2, 2026 &middot; by"), "no byline without a name");
    assert!(ssr.contains(r#""author":{"@type":"Organization""#), "site takes credit when nobody is named");

    // The index carries the same byline.
    let index = http.get(format!("{}/site/blog", server.url))
        .send().expect("blog index").text().unwrap();
    assert!(index.contains("by Klaus Petersen"), "byline missing from the index");

    // Renaming the person updates every post they wrote.
    let resp = http
        .put(format!("{}/auth/users/byline_klaus/profile", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "first_name": "Klaus", "last_name": "P. Petersen" }))
        .send()
        .expect("rename person");
    assert_eq!(resp.status().as_u16(), 200);
    let ssr = http.get(format!("{}/site/blog/byline-post", server.url))
        .send().expect("post ssr after rename").text().unwrap();
    assert!(ssr.contains("by Klaus P. Petersen"), "byline must follow the name change");

    // The Edit User dialog saves as rename -> profile -> role -> newsletter,
    // each against the new username. The byline follows the account.
    let resp = http
        .post(format!("{}/auth/users/byline_klaus/rename", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "new_username": "klaus" }))
        .send()
        .expect("rename account");
    assert_eq!(resp.status().as_u16(), 200, "rename: {}", resp.text().unwrap_or_default());
    for (path, body) in [
        ("profile", json!({ "first_name": "Klaus", "last_name": "Petersen" })),
        ("role", json!({ "role": "admin" })),
        ("newsletter", json!({ "opt_in": true })),
    ] {
        let resp = http
            .put(format!("{}/auth/users/klaus/{}", server.api_url, path))
            .bearer_auth(&token)
            .json(&body)
            .send()
            .expect("dialog save step");
        assert_eq!(resp.status().as_u16(), 200, "{} on renamed account: {}", path, resp.text().unwrap_or_default());
    }
    let body = http.get(format!("{}/website/pages/byline-post", server.api_url))
        .bearer_auth(&token).send().expect("get").json::<Value>().unwrap();
    assert_eq!(body["author_username"], json!("klaus"), "rename must move the byline");
    assert_eq!(body["author_name"], json!("Klaus Petersen"));
    // A name-only profile save must not drop the address behind it.
    let users = http.get(format!("{}/auth/users", server.api_url))
        .bearer_auth(&token).send().expect("list").json::<Value>().unwrap();
    let klaus = users.as_array().unwrap().iter()
        .find(|u| u["username"] == "klaus").expect("renamed account listed");
    assert_eq!(klaus["email"], json!("byline_klaus@example.com"), "email must survive the sequence");
    assert_eq!(klaus["role"], json!("admin"));
    assert_eq!(klaus["newsletter_opt_in"], json!(true));

    // An update that omits the author keeps it; an unknown author is refused.
    let resp = http
        .put(format!("{}/website/pages/byline-post", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "Byline post", "body_md": "# Byline post\n\nEdited." }))
        .send()
        .expect("authorless update");
    assert_eq!(resp.status().as_u16(), 200);
    let body = http.get(format!("{}/website/pages/byline-post", server.api_url))
        .bearer_auth(&token).send().expect("get").json::<Value>().unwrap();
    assert_eq!(body["author_username"], json!("klaus"), "author must survive authorless updates");
    let resp = http
        .put(format!("{}/website/pages/byline-post", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "X", "body_md": "x", "author_username": "nobody" }))
        .send()
        .expect("unknown author");
    assert_eq!(resp.status().as_u16(), 400, "unknown author must be rejected");

    // A post created without an author is credited to whoever wrote it.
    let resp = http
        .put(format!("{}/website/pages/self-post", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "Self", "body_md": "x", "page_kind": "post" }))
        .send()
        .expect("authorless create");
    assert_eq!(resp.status().as_u16(), 200);
    let body = http.get(format!("{}/website/pages/self-post", server.api_url))
        .bearer_auth(&token).send().expect("get").json::<Value>().unwrap();
    assert_eq!(body["author_username"], json!("admin"));

    // Regular pages never carry a byline.
    let resp = http
        .put(format!("{}/website/pages/plain", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "Plain", "body_md": "x", "author_username": "klaus" }))
        .send()
        .expect("page with author");
    assert_eq!(resp.status().as_u16(), 200);
    let body = http.get(format!("{}/website/pages/plain", server.api_url))
        .bearer_auth(&token).send().expect("get").json::<Value>().unwrap();
    assert_eq!(body["author_username"], json!(""), "pages must stay unattributed");
}

/// Retiring a page is unpublishing it plus a redirect-map entry for its old
/// address: the map only applies to hidden and unknown slugs, so a live page
/// always wins, and ?edit lets an admin through to the editor.
#[test]
fn test_hidden_page_follows_redirect_map() {
    let server = TestServer::start();
    let token = server.admin_token();
    let http = server.http();
    // Redirects must not be followed - the status and Location are the point.
    let no_follow = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .build()
        .expect("client");
    let set_hidden = |slug: &str, hidden: bool| {
        let resp = http.post(format!("{}/website/pages/{}/visibility", server.api_url, slug)).bearer_auth(&token)
            .json(&json!({ "hidden": hidden })).send().expect("visibility");
        assert_eq!(resp.status().as_u16(), 200);
    };
    let add_redirect = |from: &str, to: &str| {
        let resp = http.put(format!("{}/website/redirects", server.api_url)).bearer_auth(&token)
            .json(&json!({ "from_path": from, "to_path": to })).send().expect("add redirect");
        assert!(resp.status().is_success(), "add redirect {}: {}", from, resp.text().unwrap_or_default());
    };

    for (slug, title, ord) in [("home", "Home", 0), ("lpms-curs3", "LPMS-CURS3", 1), ("old-sensor", "Old sensor", 2)] {
        let resp = http
            .put(format!("{}/website/pages/{}", server.api_url, slug))
            .bearer_auth(&token)
            .json(&json!({ "title": title, "body_md": format!("# {}

Body of {}.", title, slug), "ord": ord }))
            .send()
            .expect("create page");
        assert_eq!(resp.status().as_u16(), 200, "create {}", slug);
    }

    // A map entry for a live page's own address is ignored: the page renders.
    add_redirect("/old-sensor", "/lpms-curs3");
    let resp = no_follow.get(format!("{}/site/old-sensor", server.url)).send().expect("live ssr");
    assert_eq!(resp.status().as_u16(), 200, "a live page must win over the redirect map");
    assert!(resp.text().unwrap().contains("Body of old-sensor."));

    // Unpublishing the page turns the entry on: the slug permanently redirects.
    set_hidden("old-sensor", true);
    let resp = no_follow.get(format!("{}/site/old-sensor", server.url)).send().expect("retired ssr");
    assert_eq!(resp.status().as_u16(), 301, "a hidden page with a map entry must 301");
    assert_eq!(resp.headers()["location"], "/site/lpms-curs3", "off the marketing host the /site prefix stays");
    let resp = no_follow
        .get(format!("{}/site/old-sensor", server.url))
        .header("Host", "xikaku.com")
        .send()
        .expect("retired ssr on marketing host");
    assert_eq!(resp.headers()["location"], "/lpms-curs3");

    // It leaves every public surface: nav list, sitemap, llms.txt.
    let body = http.get(format!("{}/website/pages", server.api_url))
        .send().expect("public list").json::<Value>().unwrap();
    let pages = body["pages"].as_array().unwrap();
    assert!(!pages.iter().any(|p| p["slug"] == "old-sensor"), "hidden page must leave the public list");
    assert!(pages.iter().any(|p| p["slug"] == "lpms-curs3"), "the replacement stays");
    let sitemap = http.get(format!("{}/sitemap.xml", server.url))
        .header("Host", "xikaku.com").send().expect("sitemap").text().unwrap();
    assert!(!sitemap.contains("old-sensor"), "hidden page must leave the sitemap: {}", sitemap);
    let llms = http.get(format!("{}/llms.txt", server.url)).send().expect("llms").text().unwrap();
    assert!(!llms.contains("old-sensor"), "hidden page must leave llms.txt");

    // The dashboard's editor link (?edit) gets the hidden-page shell (a
    // noindex 404 whose script loads the draft with the admin token) instead
    // of the 301, and the admin API still serves the page, so it stays editable.
    let resp = no_follow.get(format!("{}/site/old-sensor?edit=1", server.url)).send().expect("edit ssr");
    assert_eq!(resp.status().as_u16(), 404, "?edit must bypass the redirect");
    assert!(resp.text().unwrap().contains("<script"), "?edit must serve the site shell");
    let body = http.get(format!("{}/website/pages/old-sensor", server.api_url))
        .bearer_auth(&token).send().expect("admin get").json::<Value>().unwrap();
    assert_eq!(body["hidden"], json!(true));
    assert_eq!(body["body_md"], json!("# Old sensor

Body of old-sensor."), "the body survives");

    // A hidden post follows the map too, and stays out of the index and feed.
    let resp = http
        .put(format!("{}/website/pages/gone-post", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "Gone post", "body_md": "# Gone post

Retired.", "page_kind": "post", "published_at": "2026-07-01", "hidden": true }))
        .send()
        .expect("create post");
    assert_eq!(resp.status().as_u16(), 200);
    add_redirect("/blog/gone-post", "/blog/other");
    let resp = no_follow.get(format!("{}/site/blog/gone-post", server.url)).send().expect("retired post");
    assert_eq!(resp.status().as_u16(), 301);
    assert_eq!(resp.headers()["location"], "/site/blog/other");
    let index = http.get(format!("{}/site/blog", server.url)).send().expect("index").text().unwrap();
    assert!(!index.contains("Retired."), "a hidden post must leave the blog index");
    let rss = http.get(format!("{}/site/blog/rss.xml", server.url)).send().expect("rss").text().unwrap();
    assert!(!rss.contains("gone-post"), "a hidden post must leave the feed");

    // Publishing again brings the page back in front of its map entry.
    set_hidden("old-sensor", false);
    let ssr = http.get(format!("{}/site/old-sensor", server.url)).send().expect("live again").text().unwrap();
    assert!(ssr.contains("Body of old-sensor."), "publishing must bring the page back");
}

/// Every contact-form field is mandatory - blank company or subject is
/// rejected before the message is ever queued for delivery.
#[test]
fn test_contact_form_requires_all_fields() {
    let server = TestServer::start_with_env(&[
        ("SUSI_CONTACT_TO_ADDR", "hello@example.com"),
        ("SUSI_SMTP_HOST", "127.0.0.1"),
        ("SUSI_SMTP_PORT", "1"),
        ("SUSI_SMTP_USER", "user"),
        ("SUSI_SMTP_PASSWORD", "pass"),
        ("SUSI_SMTP_FROM_ADDR", "noreply@example.com"),
    ]);
    let http = server.http();
    let submit = |body: Value| {
        http.post(format!("{}/contact", server.api_url))
            .json(&body)
            .send()
            .expect("submit contact")
    };
    let full = json!({
        "name": "Jane Doe",
        "company": "Acme Robotics",
        "email": "jane@acme.example",
        "subject": "Sensor evaluation",
        "message": "We would like to evaluate your IMU line.",
    });

    // Rate limit is 3/hour per IP, so this test gets exactly three shots.
    let mut no_company = full.clone();
    no_company["company"] = json!("   ");
    let resp = submit(no_company);
    assert_eq!(resp.status().as_u16(), 400, "blank company must be rejected");
    assert!(resp.text().unwrap_or_default().contains("company"));

    let mut no_subject = full.clone();
    no_subject["subject"] = json!("");
    assert_eq!(submit(no_subject).status().as_u16(), 400, "blank subject must be rejected");

    // Complete submission clears validation; delivery then fails against the
    // dead SMTP port, which is a 500 - anything but 400 proves the fields passed.
    let status = submit(full).status().as_u16();
    assert_ne!(status, 400, "complete submission must pass validation");
}

/// A site admin configures the contact form for their own site: recipient
/// and inquiry types are validated, and visitors only ever see the labels.
#[test]
fn test_site_admin_configures_contact_form() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let http = server.http();
    let api = &server.api_url;

    http.post(format!("{}/auth/users", api)).bearer_auth(&admin)
        .json(&json!({
            "username": "editor", "email": "editor@example.com", "role": "site_admin",
            "first_name": "Eddy", "last_name": "Editor", "password": "editorpw123", "sites": ["lpr"],
        }))
        .send().expect("create editor").error_for_status().expect("editor ok");
    let editor = server.elevated_token("editor", "editorpw123");

    let put = |token: &str, site: &str, body: Value| {
        http.put(format!("{}/site/admin/settings?site={}", api, site)).bearer_auth(token)
            .json(&body).send().expect("put settings").status().as_u16()
    };
    let topics = |site: &str| {
        http.get(format!("{}/contact/config?site={}", api, site)).send().expect("config")
            .json::<Value>().expect("config json")["topics"].clone()
    };

    assert_eq!(topics("lpr"), json!([]));
    assert_eq!(put(&editor, "xikaku", json!({ "contact_email": "sales@example.com" })), 403);
    assert_eq!(put(&editor, "lpr", json!({ "contact_email": "not-an-address" })), 400);
    assert_eq!(put(&editor, "lpr", json!({ "contact_topics": "Sales" })), 400);
    assert_eq!(put(&editor, "lpr", json!({ "contact_topics": "Sales = a@example.com\nSales = b@example.com" })), 400);
    assert_eq!(put(&editor, "lpr", json!({
        "contact_email": "info@example.com",
        "contact_topics": "Technical support = support@example.com\nSales = sales@example.com",
    })), 200);

    assert_eq!(topics("lpr"), json!(["Technical support", "Sales"]));
    assert_eq!(topics("xikaku"), json!([]), "inquiry types are per site");
    let config = http.get(format!("{}/contact/config?site=lpr", api)).send().expect("config").text().unwrap();
    assert!(!config.contains("example.com"), "recipients must not reach visitors: {}", config);

    let stored: Value = http.get(format!("{}/site/admin/settings?site=lpr", api)).bearer_auth(&editor)
        .send().expect("get settings").json().expect("settings json");
    assert_eq!(stored["contact_email"], json!("info@example.com"));

    assert_eq!(put(&editor, "lpr", json!({ "contact_topics": "" })), 200);
    assert_eq!(topics("lpr"), json!([]));
}

/// With inquiry types defined, a submission must name one of them.
#[test]
fn test_contact_form_requires_a_known_inquiry_type() {
    let server = TestServer::start_with_env(&[
        ("SUSI_SMTP_HOST", "127.0.0.1"),
        ("SUSI_SMTP_PORT", "1"),
        ("SUSI_SMTP_USER", "user"),
        ("SUSI_SMTP_PASSWORD", "pass"),
        ("SUSI_SMTP_FROM_ADDR", "noreply@example.com"),
    ]);
    let admin = server.admin_token();
    let http = server.http();
    http.put(format!("{}/site/admin/settings?site=lpr", server.api_url)).bearer_auth(&admin)
        .json(&json!({ "contact_topics": "Technical support = support@example.com\nSales = sales@example.com" }))
        .send().expect("put settings").error_for_status().expect("settings ok");

    let submit = |topic: Option<&str>| {
        let mut body = json!({
            "name": "Jane Doe",
            "company": "Acme Robotics",
            "email": "jane@acme.example",
            "subject": "Sensor evaluation",
            "message": "We would like to evaluate your IMU line.",
        });
        if let Some(t) = topic { body["topic"] = json!(t); }
        http.post(format!("{}/contact?site=lpr", server.api_url)).json(&body).send().expect("submit contact")
    };

    // Rate limit is 3/hour per IP, so this test gets exactly three shots.
    let resp = submit(None);
    assert_eq!(resp.status().as_u16(), 400, "a missing inquiry type must be rejected");
    assert!(resp.text().unwrap_or_default().contains("inquiry type"));
    assert_eq!(submit(Some("support@evil.example")).status().as_u16(), 400, "an unknown inquiry type must be rejected");
    // A known type clears validation; delivery then fails against the dead SMTP port.
    assert_ne!(submit(Some("Sales")).status().as_u16(), 400, "a known inquiry type must pass validation");
}

/// Newsletter consent: defaults to off, is settable by the user and by an
/// admin, is visible on both the self-serve and admin read surfaces, and the
/// bulk endpoint flips a cohort in one call. The two read surfaces are
/// hand-built json! blocks in separate files, so each is asserted separately -
/// a field can go missing from one while the other still works.
#[test]
fn test_newsletter_opt_in() {
    let server = TestServer::start();
    let admin = server.admin_token();

    for name in ["news_bob", "news_carol", "news_dave"] {
        let resp = server
            .http()
            .post(format!("{}/auth/users", server.api_url))
            .bearer_auth(&admin)
            .json(&json!({
                "username": name,
                "email": format!("{}@example.com", name),
                "role": "user",
                "password": "userpw12345",
            }))
            .send()
            .expect("create user");
        assert!(resp.status().is_success(), "create {}: {}", name, resp.text().unwrap_or_default());
    }

    let list_users = || -> Value {
        server
            .http()
            .get(format!("{}/auth/users", server.api_url))
            .bearer_auth(&admin)
            .send()
            .expect("list users")
            .json::<Value>()
            .expect("users json")
    };
    let opt_in_of = |users: &Value, name: &str| -> bool {
        users
            .as_array()
            .expect("users array")
            .iter()
            .find(|u| u["username"] == json!(name))
            .unwrap_or_else(|| panic!("{} missing from user list", name))["newsletter_opt_in"]
            .as_bool()
            .expect("newsletter_opt_in must be present on the admin user list")
    };

    // Consent is off for every freshly created user - the whole point of the
    // opt-in default.
    let users = list_users();
    for name in ["admin", "news_bob", "news_carol", "news_dave"] {
        assert!(!opt_in_of(&users, name), "{} must start opted out", name);
    }

    let resp = server
        .http()
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "news_bob", "password": "userpw12345"}))
        .send()
        .expect("login");
    assert!(resp.status().is_success(), "login: {}", resp.text().unwrap_or_default());
    let bob = resp.json::<Value>().expect("login json")["token"]
        .as_str()
        .expect("token")
        .to_string();

    let bob_status = || -> Value {
        server
            .http()
            .get(format!("{}/auth/status", server.api_url))
            .bearer_auth(&bob)
            .send()
            .expect("auth status")
            .json::<Value>()
            .expect("status json")
    };
    assert_eq!(
        bob_status()["newsletter_opt_in"],
        json!(false),
        "newsletter_opt_in must be present and false on /auth/status"
    );

    // Self-serve opt in, then read back through the user's own surface AND the
    // admin surface.
    let resp = server
        .http()
        .put(format!("{}/auth/me/newsletter", server.api_url))
        .bearer_auth(&bob)
        .json(&json!({"opt_in": true}))
        .send()
        .expect("self opt in");
    assert!(resp.status().is_success(), "self opt in: {}", resp.text().unwrap_or_default());
    assert_eq!(bob_status()["newsletter_opt_in"], json!(true));
    assert!(opt_in_of(&list_users(), "news_bob"), "admin list must show bob subscribed");

    // Self-serve opt back out.
    let resp = server
        .http()
        .put(format!("{}/auth/me/newsletter", server.api_url))
        .bearer_auth(&bob)
        .json(&json!({"opt_in": false}))
        .send()
        .expect("self opt out");
    assert!(resp.status().is_success());
    assert_eq!(bob_status()["newsletter_opt_in"], json!(false));
    assert!(!opt_in_of(&list_users(), "news_bob"));

    // Admin can subscribe another user, and the change is visible to that user.
    let resp = server
        .http()
        .put(format!("{}/auth/users/news_bob/newsletter", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"opt_in": true}))
        .send()
        .expect("admin opt in");
    assert!(resp.status().is_success(), "admin opt in: {}", resp.text().unwrap_or_default());
    assert_eq!(bob_status()["newsletter_opt_in"], json!(true));

    // Unknown user is a 404, not a silent no-op.
    let resp = server
        .http()
        .put(format!("{}/auth/users/news_nobody/newsletter", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"opt_in": true}))
        .send()
        .expect("admin opt in unknown");
    assert_eq!(resp.status().as_u16(), 404, "unknown user must 404");

    // A non-admin cannot flip someone else's consent.
    let resp = server
        .http()
        .put(format!("{}/auth/users/news_carol/newsletter", server.api_url))
        .bearer_auth(&bob)
        .json(&json!({"opt_in": true}))
        .send()
        .expect("non-admin opt in");
    assert_eq!(resp.status().as_u16(), 403, "non-admin must not set others' consent");
    assert!(!opt_in_of(&list_users(), "news_carol"), "carol must be untouched");

    // Bulk: two real users plus one unknown - changed counts only real rows.
    let resp = server
        .http()
        .post(format!("{}/auth/newsletter-bulk", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"usernames": ["news_carol", "news_dave", "news_nobody"], "opt_in": true}))
        .send()
        .expect("bulk opt in");
    assert!(resp.status().is_success(), "bulk: {}", resp.text().unwrap_or_default());
    let body = resp.json::<Value>().expect("bulk json");
    assert_eq!(body["changed"], json!(2), "only existing users count as changed");
    assert_eq!(body["requested"], json!(3));

    let users = list_users();
    assert!(opt_in_of(&users, "news_carol"));
    assert!(opt_in_of(&users, "news_dave"));

    // Bulk is admin-only and rejects an empty list.
    let resp = server
        .http()
        .post(format!("{}/auth/newsletter-bulk", server.api_url))
        .bearer_auth(&bob)
        .json(&json!({"usernames": ["news_carol"], "opt_in": false}))
        .send()
        .expect("bulk as non-admin");
    assert_eq!(resp.status().as_u16(), 403, "bulk must be admin-only");

    let resp = server
        .http()
        .post(format!("{}/auth/newsletter-bulk", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"usernames": [], "opt_in": true}))
        .send()
        .expect("bulk empty");
    assert_eq!(resp.status().as_u16(), 400, "empty username list must 400");

    // Consent survives a rename (it rides on the users row, not a side table).
    let resp = server
        .http()
        .post(format!("{}/auth/users/news_dave/rename", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"new_username": "news_dave_renamed"}))
        .send()
        .expect("rename");
    assert!(resp.status().is_success(), "rename: {}", resp.text().unwrap_or_default());
    assert!(
        opt_in_of(&list_users(), "news_dave_renamed"),
        "consent must survive a rename"
    );
}

/// `GET /newsletter/audience` resolves who the newsletter would reach. Consent
/// is the only filter, so this endpoint is the operator's guard against sending
/// to a list they never reviewed.
#[test]
fn test_newsletter_audience_endpoint() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    // Users, all consenting except one.
    for (name, opt_in) in [("aud_alice", true), ("aud_bob", true), ("aud_carol", false)] {
        let resp = client
            .post(format!("{}/auth/users", server.api_url))
            .bearer_auth(&admin)
            .json(&json!({
                "username": name,
                "email": format!("{}@example.com", name),
                "role": "user",
                "password": "userpw12345",
            }))
            .send()
            .expect("create user");
        assert!(resp.status().is_success(), "create {}: {}", name, resp.text().unwrap_or_default());
        if opt_in {
            let resp = client
                .put(format!("{}/auth/users/{}/newsletter", server.api_url, name))
                .bearer_auth(&admin)
                .json(&json!({"opt_in": true}))
                .send()
                .expect("opt in");
            assert!(resp.status().is_success());
        }
    }

    // A license on one of them changes nothing: entitlement is not consent.
    let resp = client
        .post(format!("{}/licenses", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({
            "customer": "Aud Corp",
            "product": "FusionHub",
            "days": 30,
            "features": ["imu_optical_fusion"],
            "assign_to": ["aud_carol"],
        }))
        .send()
        .expect("create license");
    assert_eq!(resp.status().as_u16(), 201, "{}", resp.text().unwrap_or_default());

    let resp = client
        .get(format!("{}/newsletter/audience", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("audience");
    assert!(resp.status().is_success(), "audience: {}", resp.text().unwrap_or_default());
    let a = resp.json::<Value>().expect("audience json");
    assert_eq!(a["recipients"], json!(2), "alice and bob; carol did not consent");
    assert_eq!(a["pending"], json!(0), "account consent lands confirmed, never pending");

    // Sample addresses are capped and lowercased.
    let sample = a["sample"].as_array().expect("sample array");
    assert_eq!(sample.len(), 2);
    assert!(sample.iter().all(|s| s.as_str().unwrap_or_default().contains('@')));

    // Admin-only: a plain user must not be able to enumerate the audience.
    let resp = client
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "aud_alice", "password": "userpw12345"}))
        .send()
        .expect("login");
    let alice = resp.json::<Value>().expect("login json")["token"]
        .as_str()
        .expect("token")
        .to_string();
    let resp = client
        .get(format!("{}/newsletter/audience", server.api_url))
        .bearer_auth(&alice)
        .send()
        .expect("audience as user");
    assert_eq!(resp.status().as_u16(), 403, "audience must be admin-only");

    // Unauthenticated is rejected too - there is no auth middleware, so this
    // asserts the handler actually calls validate_principal.
    let resp = client
        .get(format!("{}/newsletter/audience", server.api_url))
        .send()
        .expect("audience anon");
    assert_eq!(resp.status().as_u16(), 401, "audience must require auth");
}


/// `POST /newsletter/preview` renders through the real email pipeline, so the
/// admin UI never shows a preview that lies about what subscribers receive.
#[test]
fn test_newsletter_preview_endpoint() {
    let server = TestServer::start_with_env(&[("SUSI_MAGIC_LINK_BASE_URL", "https://susi.test")]);
    let admin = server.admin_token();
    let client = server.http();

    let resp = client
        .post(format!("{}/newsletter/preview", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({
            "body_md": "# Release 2.0\n\nSee the [docs](/docs) - 100--500 ms.\n\n![shot](shot.png)\n"
        }))
        .send()
        .expect("preview");
    assert!(resp.status().is_success(), "preview: {}", resp.text().unwrap_or_default());
    let body = resp.json::<Value>().expect("preview json");
    let html = body["html"].as_str().expect("html field");
    let text = body["text"].as_str().expect("text field");

    assert!(html.contains("<h1 style=\""), "inline styles required: {}", html);
    assert!(
        html.contains("href=\"https://susi.test/docs\""),
        "root-relative links resolve against the base URL: {}", html
    );
    assert!(
        html.contains("src=\"https://susi.test/api/v1/website/assets/shot.png\""),
        "bare filenames resolve against the public asset store: {}", html
    );
    assert!(!html.contains('\u{2013}'), "no en dash may reach a customer: {}", html);
    assert!(html.contains("100--500 ms"), "plain hyphens survive: {}", html);
    assert!(text.starts_with("Release 2.0"), "text alternative: {:?}", text);

    // Admin-only, and authenticated.
    let resp = client
        .post(format!("{}/newsletter/preview", server.api_url))
        .json(&json!({"body_md": "hi"}))
        .send()
        .expect("preview anon");
    assert_eq!(resp.status().as_u16(), 401, "preview must require auth");

    // With no base URL configured every link and image would be dead, so the
    // server refuses rather than rendering something unsendable.
    let bare = TestServer::start();
    let bare_admin = bare.admin_token();
    let resp = bare
        .http()
        .post(format!("{}/newsletter/preview", bare.api_url))
        .bearer_auth(&bare_admin)
        .json(&json!({"body_md": "hi"}))
        .send()
        .expect("preview without base url");
    assert_eq!(
        resp.status().as_u16(), 503,
        "preview must refuse when SUSI_MAGIC_LINK_BASE_URL is unset"
    );
}

/// Full campaign lifecycle over HTTP: draft CRUD with its edit guards, the
/// audience snapshot on send, and the guards that stop a campaign going out
/// against a list the operator never reviewed.
#[test]
fn test_newsletter_campaign_lifecycle() {
    // A syntactically valid but dead relay: EmailService builds the transport
    // without connecting, so queueing works end to end while delivery fails.
    let server = TestServer::start_with_env(&[
        ("SUSI_MAGIC_LINK_BASE_URL", "https://susi.test"),
        ("SUSI_NEWSLETTER_SMTP_HOST", "127.0.0.1"),
        ("SUSI_NEWSLETTER_SMTP_PORT", "1"),
        ("SUSI_NEWSLETTER_SMTP_USER", "news"),
        ("SUSI_NEWSLETTER_SMTP_PASSWORD", "pw"),
        ("SUSI_NEWSLETTER_SMTP_FROM_ADDR", "news@example.com"),
    ]);
    let admin = server.admin_token();
    let client = server.http();

    for name in ["nl_alice", "nl_bob"] {
        let resp = client
            .post(format!("{}/auth/users", server.api_url))
            .bearer_auth(&admin)
            .json(&json!({
                "username": name,
                "email": format!("{}@example.com", name),
                "role": "user",
                "password": "userpw12345",
            }))
            .send()
            .expect("create user");
        assert!(resp.status().is_success(), "{}", resp.text().unwrap_or_default());
        let resp = client
            .put(format!("{}/auth/users/{}/newsletter", server.api_url, name))
            .bearer_auth(&admin)
            .json(&json!({"opt_in": true}))
            .send()
            .expect("opt in");
        assert!(resp.status().is_success());
    }

    let resp = client
        .post(format!("{}/newsletter/issues", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({
            "subject": "FusionHub 2.0 is out",
            "body_md": "# FusionHub 2.0\n\nFaster fusion - 100--500 ms.\n",
        }))
        .send()
        .expect("create issue");
    assert!(resp.status().is_success(), "create: {}", resp.text().unwrap_or_default());
    let id = resp.json::<Value>().expect("json")["id"].as_i64().expect("id");

    let get_issue = |id: i64| -> Value {
        client
            .get(format!("{}/newsletter/issues/{}", server.api_url, id))
            .bearer_auth(&admin)
            .send()
            .expect("get issue")
            .json::<Value>()
            .expect("issue json")
    };
    let issue = get_issue(id);
    assert_eq!(issue["status"], json!("draft"));
    assert_eq!(issue["created_by"], json!("admin"));
    assert_eq!(issue["pending"], json!(0));

    // Subject is validated.
    let resp = client
        .post(format!("{}/newsletter/issues", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"subject": "   ", "body_md": "x"}))
        .send()
        .expect("blank subject");
    assert_eq!(resp.status().as_u16(), 400);

    // A draft can be edited.
    let resp = client
        .put(format!("{}/newsletter/issues/{}", server.api_url, id))
        .bearer_auth(&admin)
        .json(&json!({
            "subject": "FusionHub 2.0 is here",
            "body_md": "# FusionHub 2.0\n\nEdited.\n",
        }))
        .send()
        .expect("update issue");
    assert!(resp.status().is_success(), "update: {}", resp.text().unwrap_or_default());
    assert_eq!(get_issue(id)["subject"], json!("FusionHub 2.0 is here"));

    // A stale recipient count blocks the send rather than mailing a list the
    // operator never reviewed.
    let resp = client
        .post(format!("{}/newsletter/issues/{}/send", server.api_url, id))
        .bearer_auth(&admin)
        .json(&json!({"expect_recipients": 99}))
        .send()
        .expect("send with stale count");
    assert_eq!(resp.status().as_u16(), 409, "stale audience count must block the send");
    assert_eq!(get_issue(id)["status"], json!("draft"), "a blocked send must not start");

    // Send for real.
    let resp = client
        .post(format!("{}/newsletter/issues/{}/send", server.api_url, id))
        .bearer_auth(&admin)
        .json(&json!({"expect_recipients": 2}))
        .send()
        .expect("send");
    assert!(resp.status().is_success(), "send: {}", resp.text().unwrap_or_default());
    assert_eq!(resp.json::<Value>().expect("json")["queued"], json!(2));

    let issue = get_issue(id);
    assert_eq!(issue["status"], json!("sending"));
    assert_eq!(issue["pending"], json!(2));

    // The snapshot is visible per address.
    let deliveries = client
        .get(format!("{}/newsletter/issues/{}/deliveries", server.api_url, id))
        .bearer_auth(&admin)
        .send()
        .expect("deliveries")
        .json::<Value>()
        .expect("deliveries json");
    let mails: Vec<String> = deliveries
        .as_array()
        .expect("array")
        .iter()
        .map(|d| d["email"].as_str().unwrap_or_default().to_string())
        .collect();
    assert_eq!(mails, vec!["nl_alice@example.com", "nl_bob@example.com"]);

    // A sending issue is frozen: no second campaign, no edits, no deletion.
    let resp = client
        .post(format!("{}/newsletter/issues/{}/send", server.api_url, id))
        .bearer_auth(&admin)
        .json(&json!({}))
        .send()
        .expect("double send");
    assert_eq!(resp.status().as_u16(), 409, "a second send must be refused");
    assert_eq!(get_issue(id)["pending"], json!(2), "and must not duplicate deliveries");

    let resp = client
        .put(format!("{}/newsletter/issues/{}", server.api_url, id))
        .bearer_auth(&admin)
        .json(&json!({"subject": "Rewritten", "body_md": "x"}))
        .send()
        .expect("edit sending");
    assert_eq!(resp.status().as_u16(), 409, "what was sent must stay what was sent");

    let resp = client
        .delete(format!("{}/newsletter/issues/{}", server.api_url, id))
        .bearer_auth(&admin)
        .send()
        .expect("delete sending");
    assert_eq!(resp.status().as_u16(), 409);

    // With nobody subscribed, a send is refused up front.
    let resp = client
        .post(format!("{}/newsletter/issues", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"subject": "Nobody", "body_md": "x"}))
        .send()
        .expect("create empty-audience issue");
    let empty_id = resp.json::<Value>().expect("json")["id"].as_i64().expect("id");
    let resp = client
        .post(format!("{}/auth/newsletter-bulk", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"usernames": ["nl_alice", "nl_bob"], "opt_in": false}))
        .send()
        .expect("unsubscribe everyone");
    assert!(resp.status().is_success());
    let resp = client
        .post(format!("{}/newsletter/issues/{}/send", server.api_url, empty_id))
        .bearer_auth(&admin)
        .json(&json!({}))
        .send()
        .expect("send empty");
    assert_eq!(resp.status().as_u16(), 400, "an empty audience must not look like a success");

    // Drafts delete cleanly.
    let resp = client
        .delete(format!("{}/newsletter/issues/{}", server.api_url, empty_id))
        .bearer_auth(&admin)
        .send()
        .expect("delete draft");
    assert!(resp.status().is_success());
    let resp = client
        .get(format!("{}/newsletter/issues/{}", server.api_url, empty_id))
        .bearer_auth(&admin)
        .send()
        .expect("get deleted");
    assert_eq!(resp.status().as_u16(), 404);

    // Every issue route is admin-only.
    let resp = client
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "nl_alice", "password": "userpw12345"}))
        .send()
        .expect("login");
    let alice = resp.json::<Value>().expect("json")["token"].as_str().expect("token").to_string();
    for path in [
        "/newsletter/issues".to_string(),
        format!("/newsletter/issues/{}", id),
        format!("/newsletter/issues/{}/deliveries", id),
    ] {
        let resp = client
            .get(format!("{}{}", server.api_url, path))
            .bearer_auth(&alice)
            .send()
            .expect("as user");
        assert_eq!(resp.status().as_u16(), 403, "GET {} must be admin-only", path);
    }
    let resp = client
        .post(format!("{}/newsletter/issues/{}/send", server.api_url, id))
        .bearer_auth(&alice)
        .json(&json!({}))
        .send()
        .expect("send as user");
    assert_eq!(
        resp.status().as_u16(), 403,
        "a non-admin must not be able to mail the customer base"
    );
}

/// The public newsletter archive: listing is opt-in per sent issue, the
/// public endpoint and the SSR /newsletter page show exactly the selected
/// issues, and the visibility toggle is owner-only.
#[test]
fn test_newsletter_public_archive_endpoints() {
    // Sent issues normally arrive via the campaign pipeline; seed them
    // directly so the test does not depend on a live relay.
    let dir = tempfile::tempdir().expect("temp dir");
    let db_path = dir.path().join("licenses.db");
    {
        let db = susi_core::db::LicenseDb::open(db_path.to_str().unwrap()).expect("open db");
        drop(db);
        let conn = rusqlite::Connection::open(&db_path).expect("raw open");
        conn.execute_batch(
            "INSERT INTO newsletter_issues (subject, body_md, status, created_by, created_at, updated_at, sent_at, public) VALUES
             ('March update', '[TOC]' || char(10) || '# Spring news' || char(10) || char(10) || '![robot](nl-1-robot.png)' || char(10), 'sent', 'admin', '2026-03-01T00:00:00Z', '2026-03-01T00:00:00Z', '2026-03-02T09:00:00+00:00', 1),
             ('April update', '# April news' || char(10), 'sent', 'admin', '2026-04-01T00:00:00Z', '2026-04-01T00:00:00Z', '2026-04-02T09:00:00+00:00', 0),
             ('Unsent draft', '# Not yet' || char(10), 'draft', 'admin', '2026-05-01T00:00:00Z', '2026-05-01T00:00:00Z', NULL, 0);",
        )
        .expect("seed issues");
    }
    let server = TestServer::start_in_dir(dir, &[]);
    let admin = server.admin_token();
    let client = server.http();

    let issue_id = |subject: &str| -> i64 {
        client
            .get(format!("{}/newsletter/issues", server.api_url))
            .bearer_auth(&admin)
            .send()
            .expect("list issues")
            .json::<Value>()
            .expect("issues json")
            .as_array()
            .expect("array")
            .iter()
            .find(|i| i["subject"] == json!(subject))
            .unwrap_or_else(|| panic!("{} missing from issue list", subject))["id"]
            .as_i64()
            .expect("id")
    };
    let (march, april, draft) =
        (issue_id("March update"), issue_id("April update"), issue_id("Unsent draft"));

    let public_subjects = || -> Vec<String> {
        client
            .get(format!("{}/newsletter/public", server.api_url))
            .send()
            .expect("public list")
            .json::<Value>()
            .expect("public json")["issues"]
            .as_array()
            .expect("issues array")
            .iter()
            .map(|i| i["subject"].as_str().unwrap_or_default().to_string())
            .collect()
    };

    // Anonymous list: only the issue selected for the site, with its content.
    let resp = client
        .get(format!("{}/newsletter/public", server.api_url))
        .send()
        .expect("public list");
    assert_eq!(resp.status().as_u16(), 200, "the archive list must be public");
    let body = resp.json::<Value>().expect("json");
    let issues = body["issues"].as_array().expect("array");
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0]["subject"], json!("March update"));
    assert!(issues[0]["body_md"].as_str().expect("body_md").contains("# Spring news"));
    assert_eq!(issues[0]["sent_at"], json!("2026-03-02T09:00:00+00:00"));

    // There is no built-in /newsletter route any more: the archive renders
    // on whatever page the author gives the {{newsletter-archive}} tag.
    let resp = client
        .get(format!("{}/site/newsletter", server.url))
        .send()
        .expect("old route");
    assert_eq!(
        resp.status().as_u16(),
        404,
        "without a page row, /newsletter is an ordinary missing slug"
    );
    let resp = client
        .put(format!("{}/website/pages/news", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({ "title": "News", "body_md": "# News\n\n{{newsletter-archive}}\n" }))
        .send()
        .expect("create news page");
    assert!(resp.status().is_success(), "{}", resp.text().unwrap_or_default());

    // SSR archive tag: selected issue rendered in full, bare image names
    // resolved against the asset store, the email-only [TOC] marker dropped,
    // unselected and draft issues absent.
    let ssr = client
        .get(format!("{}/site/news", server.url))
        .send()
        .expect("ssr")
        .text()
        .expect("ssr body");
    assert!(ssr.contains("March update"), "SSR must show the selected issue");
    assert!(ssr.contains("Spring news"));
    assert!(ssr.contains("March 2, 2026"), "the sent date is the issue's date line");
    assert!(
        ssr.contains("src=\"/api/v1/website/assets/nl-1-robot.png\""),
        "bare image filenames must resolve without JS: {}",
        ssr
    );
    assert!(!ssr.contains("<p>[TOC]</p>"), "the email-only TOC marker must not leak");
    assert!(!ssr.contains("April update"), "an unselected issue must stay off the page");
    assert!(!ssr.contains("Unsent draft"));

    // Selecting a second issue publishes it and invalidates the SSR cache;
    // the stream is newest first.
    let resp = client
        .post(format!("{}/newsletter/issues/{}/visibility", server.api_url, april))
        .bearer_auth(&admin)
        .json(&json!({ "public": true }))
        .send()
        .expect("publish april");
    assert_eq!(resp.status().as_u16(), 200, "publish: {}", resp.text().unwrap_or_default());
    assert_eq!(public_subjects(), vec!["April update", "March update"]);
    let ssr = client
        .get(format!("{}/site/news", server.url))
        .send()
        .expect("ssr again")
        .text()
        .expect("ssr body");
    assert!(ssr.contains("April update"), "publishing must invalidate the page cache");

    // Deselecting removes it again.
    let resp = client
        .post(format!("{}/newsletter/issues/{}/visibility", server.api_url, april))
        .bearer_auth(&admin)
        .json(&json!({ "public": false }))
        .send()
        .expect("unpublish april");
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(public_subjects(), vec!["March update"]);

    // Guards: a draft cannot be published, an unknown id 404s.
    let resp = client
        .post(format!("{}/newsletter/issues/{}/visibility", server.api_url, draft))
        .bearer_auth(&admin)
        .json(&json!({ "public": true }))
        .send()
        .expect("publish draft");
    assert_eq!(resp.status().as_u16(), 409, "a draft must not be publishable");
    let resp = client
        .post(format!("{}/newsletter/issues/9999/visibility", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({ "public": true }))
        .send()
        .expect("publish missing");
    assert_eq!(resp.status().as_u16(), 404);

    // The toggle is owner-only: anonymous and plain users are refused.
    let resp = client
        .post(format!("{}/newsletter/issues/{}/visibility", server.api_url, march))
        .json(&json!({ "public": false }))
        .send()
        .expect("anonymous toggle");
    assert_eq!(resp.status().as_u16(), 401, "anonymous must not reach the toggle");
    let resp = client
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({
            "username": "arch_user",
            "email": "arch_user@example.com",
            "role": "user",
            "password": "userpw12345",
        }))
        .send()
        .expect("create user");
    assert!(resp.status().is_success());
    let resp = client
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "arch_user", "password": "userpw12345"}))
        .send()
        .expect("login");
    let user = resp.json::<Value>().expect("json")["token"].as_str().expect("token").to_string();
    let resp = client
        .post(format!("{}/newsletter/issues/{}/visibility", server.api_url, march))
        .bearer_auth(&user)
        .json(&json!({ "public": false }))
        .send()
        .expect("user toggle");
    assert_eq!(resp.status().as_u16(), 403, "a non-owner must not curate the archive");
    assert_eq!(public_subjects(), vec!["March update"], "refused toggles must change nothing");
}

/// Per-site newsletters: public signup exists only on subscriber-based sites,
/// the subscriber admin and audience are site-scoped, issues stay on their
/// site, and per-site SMTP config is read from the environment.
#[test]
fn test_newsletter_per_site_signup() {
    let dir = tempfile::tempdir().expect("temp dir");
    // The relay is deliberately unreachable: config detection must see the
    // variables while an actual send fails fast.
    let server = TestServer::start_in_dir(
        dir,
        &[
            ("SUSI_NEWSLETTER_SMTP_HOST_KLAUS", "127.0.0.1"),
            ("SUSI_NEWSLETTER_SMTP_PORT_KLAUS", "1"),
            ("SUSI_NEWSLETTER_SMTP_USER_KLAUS", "klaus"),
            ("SUSI_NEWSLETTER_SMTP_PASSWORD_KLAUS", "pw"),
            ("SUSI_NEWSLETTER_SMTP_FROM_ADDR_KLAUS", "news@klaus.test"),
        ],
    );
    let admin = server.admin_token();
    let client = server.http();

    let resp = client
        .post(format!("{}/sites", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({
            "id": "klaus",
            "name": "Klaus",
            "tagline": "personal site",
            "hosts": ["klaus.test"],
            "public_base": "https://klaus.test",
            "has_newsletter": true,
        }))
        .send()
        .expect("create site");
    assert!(resp.status().is_success(), "create site: {}", resp.text().unwrap_or_default());

    // Per-site SMTP env is picked up; the default site stays unconfigured.
    let cfg = client
        .get(format!("{}/newsletter/config?site=klaus", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("config klaus")
        .json::<Value>()
        .expect("config json");
    assert_eq!(cfg["sending_configured"], json!(true));
    assert_eq!(cfg["smtp_env_suffix"], json!("KLAUS"));
    let cfg = client
        .get(format!("{}/newsletter/config", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("config default")
        .json::<Value>()
        .expect("config json");
    assert_eq!(cfg["sending_configured"], json!(false), "no global relay is set");

    // The default site accepts public signups too now; with its relay unset
    // the request is refused rather than an address silently swallowed.
    let resp = client
        .post(format!("{}/newsletter/subscribe", server.api_url))
        .json(&json!({ "email": "a@example.com" }))
        .send()
        .expect("subscribe default");
    assert_eq!(resp.status().as_u16(), 503);

    // A signup on the klaus site records the pending row and then fails on
    // the unreachable relay - the address is normalized on the way in.
    let resp = client
        .post(format!("{}/newsletter/subscribe?site=klaus", server.api_url))
        .json(&json!({ "email": " Fan@Example.com " }))
        .send()
        .expect("subscribe klaus");
    assert_eq!(resp.status().as_u16(), 502, "{}", resp.text().unwrap_or_default());

    // Honeypot submissions are swallowed; garbage addresses are refused.
    let resp = client
        .post(format!("{}/newsletter/subscribe?site=klaus", server.api_url))
        .json(&json!({ "email": "bot@example.com", "website": "spam" }))
        .send()
        .expect("honeypot");
    assert_eq!(resp.status().as_u16(), 200);
    let resp = client
        .post(format!("{}/newsletter/subscribe?site=klaus", server.api_url))
        .json(&json!({ "email": "not-an-address" }))
        .send()
        .expect("bad email");
    assert_eq!(resp.status().as_u16(), 400);

    let subscribers = || -> Vec<Value> {
        client
            .get(format!("{}/newsletter/subscribers?site=klaus", server.api_url))
            .bearer_auth(&admin)
            .send()
            .expect("subscribers")
            .json::<Value>()
            .expect("subscribers json")["subscribers"]
            .as_array()
            .expect("array")
            .clone()
    };
    let rows = subscribers();
    assert_eq!(rows.len(), 1, "only the real signup is stored: {:?}", rows);
    assert_eq!(rows[0]["email"], json!("fan@example.com"));
    assert_eq!(rows[0]["status"], json!("pending"));

    // Pending signups are not part of the audience.
    let audience = client
        .get(format!("{}/newsletter/audience?site=klaus", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("audience")
        .json::<Value>()
        .expect("audience json");
    assert_eq!(audience["recipients"], json!(0));
    assert_eq!(audience["pending"], json!(1));

    // A tampered confirmation link changes nothing.
    let resp = client
        .get(format!("{}/newsletter/confirm?token=garbage", server.api_url))
        .send()
        .expect("confirm");
    assert_eq!(resp.status().as_u16(), 400);

    // Issues are scoped to their site.
    let resp = client
        .post(format!("{}/newsletter/issues", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({ "subject": "Klaus news", "body_md": "# Hi", "site": "klaus" }))
        .send()
        .expect("create issue");
    assert!(resp.status().is_success(), "{}", resp.text().unwrap_or_default());
    let list = |q: &str| -> Vec<String> {
        client
            .get(format!("{}/newsletter/issues{}", server.api_url, q))
            .bearer_auth(&admin)
            .send()
            .expect("issues")
            .json::<Vec<Value>>()
            .expect("issues json")
            .iter()
            .map(|i| i["subject"].as_str().unwrap_or_default().to_string())
            .collect()
    };
    assert_eq!(list("?site=klaus"), vec!["Klaus news"]);
    assert!(list("").is_empty(), "the default site's list must not show klaus issues");

    // Standalone {{newsletter-signup}} / {{newsletter-archive}} markers in
    // page content render as the form and the issue listing on any newsletter
    // site's SSR pages, never as literal text. The shell's JS carries both
    // markups as string literals on every page, so rendering is asserted as
    // equal counts across sites plus at least one occurrence beyond the JS
    // literal.
    const FORM_TAG: &str = "<form class=\"contact-form newsletter-signup\"";
    for (slug, q) in [("start", "?site=klaus"), ("nl-marker", "")] {
        let resp = client
            .put(format!("{}/website/pages/{}{}", server.api_url, slug, q))
            .bearer_auth(&admin)
            .json(&json!({
                "title": "M",
                "body_md": "# Hi\n\n{{newsletter-signup}}\n\n{{newsletter-archive}}\n"
            }))
            .send()
            .expect("create page");
        assert!(resp.status().is_success(), "{}", resp.text().unwrap_or_default());
    }
    let ssr_page = |slug: &str, q: &str| -> String {
        client
            .get(format!("{}/site/{}{}", server.url, slug, q))
            .send()
            .expect("ssr page")
            .text()
            .expect("ssr body")
    };
    let klaus_ssr = ssr_page("start", "?site=klaus");
    let default_ssr = ssr_page("nl-marker", "");
    assert_eq!(
        klaus_ssr.matches(FORM_TAG).count(),
        default_ssr.matches(FORM_TAG).count(),
        "public signup renders on every newsletter site now"
    );
    assert!(klaus_ssr.matches(FORM_TAG).count() >= 2, "the form must actually render");
    for ssr in [&klaus_ssr, &default_ssr] {
        assert!(!ssr.contains("<p>{{newsletter-signup}}</p>"), "marker must not leak as text");
        assert!(!ssr.contains("<p>{{newsletter-archive}}</p>"), "marker must not leak as text");
    }

    // The subscriber admin is owner-gated and can remove an address.
    let resp = client
        .get(format!("{}/newsletter/subscribers?site=klaus", server.api_url))
        .send()
        .expect("anonymous subscribers");
    assert_eq!(resp.status().as_u16(), 401);
    let resp = client
        .delete(format!(
            "{}/newsletter/subscribers?site=klaus&email=fan%40example.com",
            server.api_url
        ))
        .bearer_auth(&admin)
        .send()
        .expect("delete subscriber");
    assert!(resp.status().is_success(), "{}", resp.text().unwrap_or_default());
    assert!(subscribers().is_empty());
}

/// Newsletter sending never falls back to the account-email relay. With the
/// dedicated credentials unset, send and test-send must refuse - silently
/// borrowing the sign-in-code relay is exactly the blast radius this avoids.
#[test]
fn test_newsletter_send_requires_dedicated_smtp() {
    let server = TestServer::start_with_env(&[
        ("SUSI_MAGIC_LINK_BASE_URL", "https://susi.test"),
        // The ACCOUNT relay is configured; the newsletter one deliberately is not.
        ("SUSI_SMTP_HOST", "127.0.0.1"),
        ("SUSI_SMTP_USER", "acct"),
        ("SUSI_SMTP_PASSWORD", "pw"),
        ("SUSI_SMTP_FROM_ADDR", "acct@example.com"),
    ]);
    let admin = server.admin_token();
    let client = server.http();

    let resp = client
        .post(format!("{}/newsletter/issues", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"subject": "Hi", "body_md": "x"}))
        .send()
        .expect("create issue");
    let id = resp.json::<Value>().expect("json")["id"].as_i64().expect("id");

    for path in ["send", "test"] {
        let resp = client
            .post(format!("{}/newsletter/issues/{}/{}", server.api_url, id, path))
            .bearer_auth(&admin)
            .json(&json!({}))
            .send()
            .expect("send without newsletter smtp");
        assert_eq!(
            resp.status().as_u16(), 503,
            "{} must refuse without SUSI_NEWSLETTER_SMTP_*", path
        );
        let body = resp.text().unwrap_or_default();
        assert!(
            body.contains("SUSI_NEWSLETTER_SMTP"),
            "the error must name the missing config: {}", body
        );
    }

    // Nothing was queued behind the refusal.
    let issue = client
        .get(format!("{}/newsletter/issues/{}", server.api_url, id))
        .bearer_auth(&admin)
        .send()
        .expect("get")
        .json::<Value>()
        .expect("json");
    assert_eq!(issue["status"], json!("draft"));
}

/// The unsubscribe route is public because a mail-client click carries no auth
/// header, so its token validation is the only thing between a stranger and
/// someone else's consent flag.
#[test]
fn test_newsletter_unsubscribe_rejects_bad_tokens() {
    let server = TestServer::start_with_env(&[("SUSI_MAGIC_LINK_BASE_URL", "https://susi.test")]);
    let client = server.http();

    for token in ["", "garbage", "a.b.c"] {
        let resp = client
            .get(format!("{}/newsletter/unsubscribe", server.api_url))
            .query(&[("token", token)])
            .send()
            .expect("unsubscribe");
        assert_eq!(resp.status().as_u16(), 400, "token {:?} must be rejected", token);
    }

    // A missing token is a request-shape error, not a silent success.
    let resp = client
        .get(format!("{}/newsletter/unsubscribe", server.api_url))
        .send()
        .expect("no token");
    assert!(
        resp.status().is_client_error(),
        "a missing token must not unsubscribe anyone: {}",
        resp.status()
    );
}

/// The background sender must actually run. This is a wiring test, not a logic
/// test: the drain loop was once spawned inside the `if backup.configured()`
/// block, so on any deployment without Dropbox backups a campaign queued
/// cleanly, reported success and then sat in `sending` forever with nothing
/// attempted. Nothing in the DB-level tests could see that.
///
/// The relay points at a closed port, so every attempt fails fast - what is
/// being asserted is that attempts happen at all.
#[test]
fn test_newsletter_sender_loop_runs() {
    let server = TestServer::start_with_env(&[
        ("SUSI_MAGIC_LINK_BASE_URL", "https://susi.test"),
        ("SUSI_NEWSLETTER_SMTP_HOST", "127.0.0.1"),
        ("SUSI_NEWSLETTER_SMTP_PORT", "1"),
        ("SUSI_NEWSLETTER_SMTP_USER", "news"),
        ("SUSI_NEWSLETTER_SMTP_PASSWORD", "pw"),
        ("SUSI_NEWSLETTER_SMTP_FROM_ADDR", "news@example.com"),
        // Deliberately NO Dropbox backup config.
    ]);
    let admin = server.admin_token();
    let client = server.http();

    let resp = client
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({
            "username": "send_alice",
            "email": "send_alice@example.com",
            "role": "user",
            "password": "userpw12345",
        }))
        .send()
        .expect("create user");
    assert!(resp.status().is_success(), "{}", resp.text().unwrap_or_default());
    let resp = client
        .put(format!("{}/auth/users/send_alice/newsletter", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"opt_in": true}))
        .send()
        .expect("opt in");
    assert!(resp.status().is_success());

    let resp = client
        .post(format!("{}/newsletter/issues", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"subject": "Ping", "body_md": "Hello."}))
        .send()
        .expect("create issue");
    let id = resp.json::<Value>().expect("json")["id"].as_i64().expect("id");

    let resp = client
        .post(format!("{}/newsletter/issues/{}/send", server.api_url, id))
        .bearer_auth(&admin)
        .json(&json!({"expect_recipients": 1}))
        .send()
        .expect("send");
    assert!(resp.status().is_success(), "send: {}", resp.text().unwrap_or_default());

    // Queueing notifies the loop, so the first attempt should land in seconds
    // rather than at the next tick boundary.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut attempts = 0;
    while Instant::now() < deadline {
        let rows = client
            .get(format!("{}/newsletter/issues/{}/deliveries", server.api_url, id))
            .bearer_auth(&admin)
            .send()
            .expect("deliveries")
            .json::<Value>()
            .expect("json");
        attempts = rows.as_array().expect("array")[0]["attempts"].as_i64().unwrap_or(0);
        if attempts > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(
        attempts > 0,
        "the newsletter sender never attempted a delivery - the drain loop is not running"
    );
}

/// The Gmail connector's OAuth handshake. The callback is a public route, so
/// its `state` validation is the only thing stopping a stranger from binding
/// their own Google account to this server's newsletter relay.
#[test]
fn test_newsletter_google_oauth_flow() {
    let server = TestServer::start_with_env(&[
        ("SUSI_MAGIC_LINK_BASE_URL", "https://susi.test"),
        ("SUSI_GOOGLE_CLIENT_ID", "test-client-id.apps.googleusercontent.com"),
        ("SUSI_GOOGLE_CLIENT_SECRET", "test-client-secret"),
    ]);
    let admin = server.admin_token();
    let client = server.http();

    // With an OAuth client but no connection yet, sending is still unavailable.
    let cfg = client
        .get(format!("{}/newsletter/config", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("config")
        .json::<Value>()
        .expect("config json");
    assert_eq!(cfg["google_oauth_available"], json!(true));
    assert_eq!(cfg["static_smtp_configured"], json!(false));
    assert_eq!(cfg["sending_configured"], json!(false), "no account connected yet");
    assert_eq!(cfg["google_account"], json!(null));

    // The consent URL must carry the parameters that make Google return a
    // refresh token; without access_type=offline + prompt=consent the
    // connection silently dies an hour after it is made.
    let resp = client
        .get(format!("{}/newsletter/google/authorize", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("authorize");
    assert!(resp.status().is_success(), "authorize: {}", resp.text().unwrap_or_default());
    let body = resp.json::<Value>().expect("authorize json");
    let url = body["url"].as_str().expect("url");
    for needle in [
        "accounts.google.com",
        "access_type=offline",
        "prompt=consent",
        "response_type=code",
        "gmail.send",
        "client_id=test-client-id",
        "state=",
    ] {
        assert!(url.contains(needle), "authorize URL missing {:?}: {}", needle, url);
    }
    assert_eq!(
        body["redirect_uri"],
        json!("https://susi.test/api/v1/newsletter/google/callback"),
        "the redirect URI is what must be registered in the Google console"
    );

    // Extract the signed state so the callback assertions below are realistic.
    let state_param = url
        .split("state=")
        .nth(1)
        .expect("state in url")
        .split('&')
        .next()
        .expect("state value")
        .to_string();
    assert!(!state_param.is_empty());

    // A callback with a forged or missing state must be refused outright.
    for bad in ["", "garbage", "a.b.c"] {
        let resp = client
            .get(format!("{}/newsletter/google/callback", server.api_url))
            .query(&[("code", "4/whatever"), ("state", bad)])
            .send()
            .expect("callback");
        assert_eq!(
            resp.status().as_u16(), 400,
            "state {:?} must be rejected - this route is public", bad
        );
    }

    // A valid state with no code is still a bad request, not a partial connect.
    let resp = client
        .get(format!("{}/newsletter/google/callback", server.api_url))
        .query(&[("state", state_param.as_str())])
        .send()
        .expect("callback no code");
    assert_eq!(resp.status().as_u16(), 400);

    // Google reporting a denial renders a page rather than erroring out.
    let resp = client
        .get(format!("{}/newsletter/google/callback", server.api_url))
        .query(&[("error", "access_denied"), ("state", state_param.as_str())])
        .send()
        .expect("callback denied");
    assert!(resp.status().is_success());
    assert!(resp.text().unwrap_or_default().contains("cancelled"));

    // Nothing above may have connected an account.
    let cfg = client
        .get(format!("{}/newsletter/config", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("config")
        .json::<Value>()
        .expect("json");
    assert_eq!(cfg["google_account"], json!(null), "no failed path may connect an account");

    // Authorize and disconnect are admin-only.
    let resp = client
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"username": "goog_bob", "email": "goog_bob@example.com",
                      "role": "user", "password": "userpw12345"}))
        .send()
        .expect("create user");
    assert!(resp.status().is_success());
    let bob = client
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({"username": "goog_bob", "password": "userpw12345"}))
        .send()
        .expect("login")
        .json::<Value>()
        .expect("json")["token"]
        .as_str()
        .expect("token")
        .to_string();
    let resp = client
        .get(format!("{}/newsletter/google/authorize", server.api_url))
        .bearer_auth(&bob)
        .send()
        .expect("authorize as user");
    assert_eq!(resp.status().as_u16(), 403);
    let resp = client
        .post(format!("{}/newsletter/google/disconnect", server.api_url))
        .bearer_auth(&bob)
        .json(&json!({}))
        .send()
        .expect("disconnect as user");
    assert_eq!(resp.status().as_u16(), 403);
}

/// Without an OAuth client configured the connector must not advertise itself,
/// and the authorize endpoint must say so rather than emitting a broken URL.
#[test]
fn test_newsletter_google_requires_client_config() {
    let server = TestServer::start_with_env(&[("SUSI_MAGIC_LINK_BASE_URL", "https://susi.test")]);
    let admin = server.admin_token();
    let client = server.http();

    let cfg = client
        .get(format!("{}/newsletter/config", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("config")
        .json::<Value>()
        .expect("json");
    assert_eq!(cfg["google_oauth_available"], json!(false));

    let resp = client
        .get(format!("{}/newsletter/google/authorize", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("authorize");
    assert_eq!(resp.status().as_u16(), 503);
    assert!(resp.text().unwrap_or_default().contains("SUSI_GOOGLE_CLIENT_ID"));
}

/// Static SMTP credentials take precedence over any Google connection, so an
/// existing app-password deployment is unaffected by this feature and the
/// dashboard knows to hide the connection card.
#[test]
fn test_newsletter_static_smtp_wins_over_google() {
    let server = TestServer::start_with_env(&[
        ("SUSI_MAGIC_LINK_BASE_URL", "https://susi.test"),
        ("SUSI_NEWSLETTER_SMTP_HOST", "127.0.0.1"),
        ("SUSI_NEWSLETTER_SMTP_PORT", "1"),
        ("SUSI_NEWSLETTER_SMTP_USER", "news"),
        ("SUSI_NEWSLETTER_SMTP_PASSWORD", "pw"),
        ("SUSI_NEWSLETTER_SMTP_FROM_ADDR", "news@example.com"),
        ("SUSI_GOOGLE_CLIENT_ID", "test-client-id.apps.googleusercontent.com"),
        ("SUSI_GOOGLE_CLIENT_SECRET", "test-client-secret"),
    ]);
    let admin = server.admin_token();

    let cfg = server
        .http()
        .get(format!("{}/newsletter/config", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("config")
        .json::<Value>()
        .expect("json");
    assert_eq!(cfg["static_smtp_configured"], json!(true));
    assert_eq!(
        cfg["sending_configured"], json!(true),
        "static credentials alone must be enough to send"
    );
    assert_eq!(cfg["google_account"], json!(null), "and no Google connection is needed");
}

/// A new-device login that skips email verification is a real downgrade: the
/// device is trusted permanently afterwards, so for an account without TOTP it
/// is a silent move to single-factor. It exists for first-run bootstrap, but it
/// also fires if SMTP config is ever lost - so it has to leave a trace an
/// operator can actually find, not just a container log line.
#[test]
fn test_unverified_new_device_is_audited() {
    // No SMTP configured, which is exactly the condition that opens the gate.
    let server = TestServer::start();
    let admin = server.admin_token();

    let audit = server
        .http()
        .get(format!("{}/audit", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("audit")
        .json::<Value>()
        .expect("audit json");
    let rows = audit
        .as_array()
        .cloned()
        .or_else(|| audit["entries"].as_array().cloned())
        .expect("audit rows");

    let hit = rows
        .iter()
        .find(|e| e["action"] == json!("auth.unverified_new_device"))
        .unwrap_or_else(|| panic!("no auth.unverified_new_device row in {:?}", rows));
    assert_eq!(hit["target"], json!("admin"));
    let details = hit["details"].as_str().unwrap_or_default();
    assert!(
        details.contains("signin_code_enabled=false"),
        "details must record why the gate was open, got {:?}",
        details
    );
}

/// When the sign-in-code gate IS armed but the relay is dead, login must say so
/// rather than reporting success. It used to spawn the send detached and return
/// `signin_code_sent: true` regardless, which left the user waiting forever for
/// a code that never left the building - the failure most easily mistaken for a
/// lockout, and visible nowhere but the logs.
#[test]
fn test_signin_code_send_failure_is_reported() {
    // SMTP "configured" but pointed at a closed port. EmailService::new never
    // contacts the relay, so this is precisely the revoked-credential shape:
    // configured has never meant working.
    let server = TestServer::start_with_env(&[
        ("SUSI_MAGIC_LINK_BASE_URL", "https://susi.test"),
        ("SUSI_SMTP_HOST", "127.0.0.1"),
        ("SUSI_SMTP_PORT", "1"),
        ("SUSI_SMTP_USER", "acct"),
        ("SUSI_SMTP_PASSWORD", "pw"),
        ("SUSI_SMTP_FROM_ADDR", "acct@example.com"),
    ]);
    // The admin has no email on file, so admin_token() still takes the
    // bootstrap path and works.
    let admin = server.admin_token();
    let client = server.http();

    let resp = client
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({
            "username": "gated_bob",
            "email": "gated_bob@example.com",
            "role": "user",
            "password": "userpw12345",
        }))
        .send()
        .expect("create user");
    assert!(resp.status().is_success(), "{}", resp.text().unwrap_or_default());

    // New device + email on file + SMTP armed => the code path runs, and the
    // send fails against the closed port.
    let resp = client
        .post(format!("{}/auth/login", server.api_url))
        .json(&json!({
            "username": "gated_bob",
            "password": "userpw12345",
            "device_fp": "11111111-2222-3333-4444-555555555555",
        }))
        .send()
        .expect("login");
    let status = resp.status().as_u16();
    let body = resp.json::<Value>().expect("login json");

    assert_eq!(status, 503, "a failed send must not look like success: {:?}", body);
    assert!(
        body.get("signin_code_sent").is_none(),
        "must not claim a code was sent: {:?}",
        body
    );
    assert!(
        body["error"].as_str().unwrap_or_default().contains("sign-in code"),
        "error should name the problem, got {:?}",
        body
    );
    assert!(
        body.get("token").is_none(),
        "a failed gate must never hand out a session: {:?}",
        body
    );

    // The failure is auditable too.
    let audit = client
        .get(format!("{}/audit", server.api_url))
        .bearer_auth(&admin)
        .send()
        .expect("audit")
        .json::<Value>()
        .expect("audit json");
    let rows = audit
        .as_array()
        .cloned()
        .or_else(|| audit["entries"].as_array().cloned())
        .expect("audit rows");
    assert!(
        rows.iter().any(|e| e["action"] == json!("auth.signin_code_send_failed")),
        "send failure must be audited"
    );
}

/// Owner is a SUPERSET of admin. Every admin gate must accept an owner - a
/// missed role comparison would silently strip their access to the rest of the
/// app rather than failing loudly, so this walks the main admin surfaces.
#[test]
fn test_owner_retains_every_admin_capability() {
    let server = TestServer::start();
    // The seeded bootstrap account is an owner (a fresh install must be able
    // to produce one; ownership cannot otherwise be granted).
    let owner = server.admin_token();
    let client = server.http();

    let status = client
        .get(format!("{}/auth/status", server.api_url))
        .bearer_auth(&owner)
        .send()
        .expect("status")
        .json::<Value>()
        .expect("json");
    assert_eq!(status["role"], json!("owner"), "seeded account must be an owner");

    // Admin-only surfaces, each of which compares a role somewhere.
    for path in ["/auth/users", "/licenses", "/audit", "/workspaces", "/admin/tickets"] {
        let resp = client
            .get(format!("{}{}", server.api_url, path))
            .bearer_auth(&owner)
            .send()
            .expect("admin surface");
        assert!(
            resp.status().is_success(),
            "owner must retain admin access to {} (got {})",
            path,
            resp.status()
        );
    }
}

/// Ownership is closed: an admin can neither grant it, take it, nor reach the
/// newsletter. Without the second half the privilege would only look elevated.
#[test]
fn test_owner_privileges_are_closed_to_admins() {
    let server = TestServer::start();
    let owner = server.admin_token();
    let client = server.http();

    // A plain admin, with a password so it can log in without email.
    let resp = client
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&owner)
        .json(&json!({
            "username": "plain_admin",
            "email": "plain_admin@example.com",
            "role": "admin",
            "password": "adminpw12345",
        }))
        .send()
        .expect("create admin");
    assert!(resp.status().is_success(), "{}", resp.text().unwrap_or_default());

    let admin_tok = server.elevated_token("plain_admin", "adminpw12345");

    // The newsletter is owner-only, end to end.
    for path in ["/newsletter/issues", "/newsletter/config"] {
        let resp = client
            .get(format!("{}{}", server.api_url, path))
            .bearer_auth(&admin_tok)
            .send()
            .expect("newsletter as admin");
        assert_eq!(resp.status().as_u16(), 403, "{} must be owner-only", path);
    }
    let resp = client
        .post(format!("{}/newsletter/issues", server.api_url))
        .bearer_auth(&admin_tok)
        .json(&json!({"subject": "Nope", "body_md": "x"}))
        .send()
        .expect("create issue as admin");
    assert_eq!(resp.status().as_u16(), 403);

    // An admin edits an existing site's identity but cannot create a site.
    let sites: Value = client.get(format!("{}/sites", server.api_url)).bearer_auth(&admin_tok)
        .send().expect("list sites").json().expect("sites json");
    let mut def = sites["sites"].as_array().unwrap().iter().find(|s| s["id"] == "lpr").expect("lpr")["def"].clone();
    def["tagline"] = json!("Edited by an admin");
    let resp = client.put(format!("{}/sites/lpr", server.api_url)).bearer_auth(&admin_tok)
        .json(&def).send().expect("update site as admin");
    assert_eq!(resp.status().as_u16(), 200, "{}", resp.text().unwrap_or_default());
    let mut new_site = def.clone();
    new_site["id"] = json!("smuggled");
    new_site["hosts"] = json!(["smuggled.example"]);
    let resp = client.post(format!("{}/sites", server.api_url)).bearer_auth(&admin_tok)
        .json(&new_site).send().expect("create site as admin");
    assert_eq!(resp.status().as_u16(), 403, "creating a site must stay owner-only");

    // Subscription management is part of the newsletter, so it is closed too.
    let resp = client
        .post(format!("{}/auth/newsletter-bulk", server.api_url))
        .bearer_auth(&admin_tok)
        .json(&json!({"usernames": ["plain_admin"], "opt_in": true}))
        .send()
        .expect("bulk as admin");
    assert_eq!(resp.status().as_u16(), 403);

    // An admin cannot promote anyone - including themselves - to owner.
    let resp = client
        .put(format!("{}/auth/users/plain_admin/role", server.api_url))
        .bearer_auth(&admin_tok)
        .json(&json!({"role": "owner"}))
        .send()
        .expect("self promote");
    assert!(
        resp.status().is_client_error(),
        "an admin must not be able to grant ownership: {}",
        resp.status()
    );

    let resp = client
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&admin_tok)
        .json(&json!({
            "username": "smuggled_owner",
            "email": "smuggled@example.com",
            "role": "owner",
            "password": "ownerpw12345",
        }))
        .send()
        .expect("create owner as admin");
    assert_eq!(resp.status().as_u16(), 403, "creating an owner is granting ownership");

    // And an admin cannot take ownership away from the existing owner.
    let resp = client
        .put(format!("{}/auth/users/admin/role", server.api_url))
        .bearer_auth(&admin_tok)
        .json(&json!({"role": "admin"}))
        .send()
        .expect("demote owner");
    assert_eq!(resp.status().as_u16(), 403, "an admin must not be able to demote an owner");
}

/// The interesting attacks are not on the role field itself: an admin who can
/// reset an owner's password, repoint their email, or delete them has taken
/// ownership by another route.
#[test]
fn test_admins_cannot_take_over_an_owner_account() {
    let server = TestServer::start();
    let owner = server.admin_token();
    let client = server.http();

    let resp = client
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&owner)
        .json(&json!({
            "username": "sneaky_admin",
            "email": "sneaky@example.com",
            "role": "admin",
            "password": "adminpw12345",
        }))
        .send()
        .expect("create admin");
    assert!(resp.status().is_success(), "{}", resp.text().unwrap_or_default());
    let admin_tok = server.elevated_token("sneaky_admin", "adminpw12345");

    // Password reset would let them log in as the owner.
    let resp = client
        .post(format!("{}/auth/users/admin/reset-password", server.api_url))
        .bearer_auth(&admin_tok)
        .json(&json!({"new_password": "hijacked12345"}))
        .send()
        .expect("reset owner password");
    assert_eq!(resp.status().as_u16(), 403, "must not reset an owner's password");

    // Repointing the address enables a password-reset takeover.
    let resp = client
        .put(format!("{}/auth/users/admin/email", server.api_url))
        .bearer_auth(&admin_tok)
        .json(&json!({"email": "attacker@example.com"}))
        .send()
        .expect("repoint owner email");
    assert_eq!(resp.status().as_u16(), 403, "must not repoint an owner's email");

    // Deleting every owner seizes the newsletter just as effectively.
    let resp = client
        .delete(format!("{}/auth/users/admin", server.api_url))
        .bearer_auth(&admin_tok)
        .send()
        .expect("delete owner");
    assert_eq!(resp.status().as_u16(), 403, "must not delete an owner");

    // The same operations against a non-owner still work, so the guard is
    // scoped to owners rather than blanket-denying admins.
    let resp = client
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&owner)
        .json(&json!({
            "username": "ordinary",
            "email": "ordinary@example.com",
            "role": "user",
            "password": "userpw12345",
        }))
        .send()
        .expect("create user");
    assert!(resp.status().is_success());
    let resp = client
        .post(format!("{}/auth/users/ordinary/reset-password", server.api_url))
        .bearer_auth(&admin_tok)
        .json(&json!({"new_password": "newpass12345"}))
        .send()
        .expect("reset ordinary password");
    assert!(
        resp.status().is_success(),
        "admins must still administer non-owners: {}",
        resp.text().unwrap_or_default()
    );
}

/// Ownership cannot be granted from inside the app without an existing owner,
/// so a database predating the role needs an out-of-band way in.
#[test]
fn test_owner_emails_env_promotes_at_startup() {
    let dir = tempfile::tempdir().expect("temp dir");
    // First boot: no promotion configured, create a plain admin with an email.
    let server = TestServer::start_in_dir(dir, &[]);
    let owner = server.admin_token();
    let resp = server
        .http()
        .post(format!("{}/auth/users", server.api_url))
        .bearer_auth(&owner)
        .json(&json!({
            "username": "future_owner",
            "email": "Klaus@Example.COM",
            "role": "admin",
            "password": "userpw12345",
        }))
        .send()
        .expect("create admin");
    assert!(resp.status().is_success(), "{}", resp.text().unwrap_or_default());
    let dir = server.into_dir();

    // Reboot the same data directory with the promotion configured. Matching
    // is case-insensitive: the address is typed by a human into a .env file.
    let server = TestServer::start_in_dir(dir, &[("SUSI_OWNER_EMAILS", "klaus@example.com")]);
    // Read the promoted account's own status - no admin rights needed, and the
    // bootstrap password has already been rotated by the first boot.
    let tok = server.login_token("future_owner", "userpw12345");
    let status = server
        .http()
        .get(format!("{}/auth/status", server.api_url))
        .bearer_auth(&tok)
        .send()
        .expect("status")
        .json::<Value>()
        .expect("json");
    assert_eq!(status["role"], json!("owner"), "env promotion must apply on boot");
}

/// GET /workspaces reports the caller's relation to each row: "owner" for
/// the creator, "member" for a plain membership, "admin" for rows an admin
/// sees only through admin rights.
#[test]
fn test_list_workspaces_reports_role() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    let own_ws = client
        .post(format!("{}/workspaces", server.api_url))
        .bearer_auth(&admin)
        .json(&json!({"name": "Role Own", "product": "fusionhub", "description": ""}))
        .send()
        .expect("create ws")
        .json::<Value>()
        .expect("ws json")["id"]
        .as_str()
        .expect("ws id")
        .to_string();

    for (name, role) in [("role_user", "user"), ("role_admin2", "admin")] {
        client
            .post(format!("{}/auth/users", server.api_url))
            .bearer_auth(&admin)
            .json(&json!({"username": name, "email": format!("{}@example.com", name), "role": role, "password": "rolepass123"}))
            .send()
            .expect("create user")
            .error_for_status()
            .expect("create user ok");
    }
    client
        .post(format!("{}/workspaces/{}/members", server.api_url, own_ws))
        .bearer_auth(&admin)
        .json(&json!({"username": "role_user"}))
        .send()
        .expect("add member")
        .error_for_status()
        .expect("add member ok");

    let admin2 = server.elevated_token("role_admin2", "rolepass123");
    let other_ws = client
        .post(format!("{}/workspaces", server.api_url))
        .bearer_auth(&admin2)
        .json(&json!({"name": "Role Other", "product": "fusionhub", "description": ""}))
        .send()
        .expect("create other ws")
        .json::<Value>()
        .expect("ws json")["id"]
        .as_str()
        .expect("ws id")
        .to_string();

    let roles = |token: &str| -> std::collections::HashMap<String, String> {
        client
            .get(format!("{}/workspaces", server.api_url))
            .bearer_auth(token)
            .send()
            .expect("list")
            .json::<Value>()
            .expect("json")["workspaces"]
            .as_array()
            .expect("array")
            .iter()
            .map(|w| (w["id"].as_str().unwrap().to_string(), w["role"].as_str().unwrap_or("").to_string()))
            .collect()
    };

    let admin_roles = roles(&admin);
    assert_eq!(admin_roles[&own_ws], "owner");
    assert_eq!(admin_roles[&other_ws], "admin");

    let admin2_roles = roles(&admin2);
    assert_eq!(admin2_roles[&other_ws], "owner");
    assert_eq!(admin2_roles[&own_ws], "admin");

    let user_token = server.elevated_token("role_user", "rolepass123");
    let user_roles = roles(&user_token);
    assert_eq!(user_roles[&own_ws], "member");
    assert!(!user_roles.contains_key(&other_ws), "non-member must not see other ws");
}

// ---------------------------------------------------------------------------
// MCP relay: OAuth for MCP clients, hub tunnel, /mcp forwarding
// ---------------------------------------------------------------------------

mod mcp_relay {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use sha2::{Digest, Sha256};
    use tungstenite::client::IntoClientRequest;
    use tungstenite::Message;

    const REDIRECT: &str = "http://localhost:9/cb";
    const VERIFIER: &str = "test-verifier-0123456789-0123456789-0123456789";

    fn challenge() -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()))
    }

    fn register(server: &TestServer) -> String {
        let resp = server
            .http()
            .post(format!("{}/oauth/register", server.url))
            .json(&json!({"client_name": "Test <Client>", "redirect_uris": [REDIRECT]}))
            .send()
            .expect("register");
        assert_eq!(resp.status(), 201);
        resp.json::<Value>().expect("register json")["client_id"].as_str().expect("client_id").to_string()
    }

    /// Approve as the session owner and return the authorization code.
    fn approve(server: &TestServer, jwt: &str, client_id: &str) -> String {
        let resp = server
            .http()
            .post(format!("{}/oauth/approve", server.api_url))
            .bearer_auth(jwt)
            .json(&json!({"client_id": client_id, "redirect_uri": REDIRECT,
                          "code_challenge": challenge(), "state": "xyz"}))
            .send()
            .expect("approve");
        assert_eq!(resp.status(), 200);
        let redirect = resp.json::<Value>().expect("approve json")["redirect"].as_str().expect("redirect").to_string();
        let url = reqwest::Url::parse(&redirect).expect("redirect url");
        assert!(redirect.starts_with(REDIRECT));
        let pairs: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(pairs["state"], "xyz");
        pairs["code"].clone()
    }

    fn token(server: &TestServer, form: &[(&str, &str)]) -> (reqwest::StatusCode, Value) {
        let resp = server.http().post(format!("{}/oauth/token", server.url)).form(form).send().expect("token");
        (resp.status(), resp.json().unwrap_or(Value::Null))
    }

    /// Full authorization-code flow. Returns (access, refresh, client_id).
    fn authorize(server: &TestServer, jwt: &str) -> (String, String, String) {
        let client_id = register(server);
        let code = approve(server, jwt, &client_id);
        let (status, body) = token(server, &[
            ("grant_type", "authorization_code"), ("client_id", &client_id), ("code", &code),
            ("code_verifier", VERIFIER), ("redirect_uri", REDIRECT),
        ]);
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["token_type"], "Bearer");
        (body["access_token"].as_str().unwrap().to_string(), body["refresh_token"].as_str().unwrap().to_string(), client_id)
    }

    fn mcp(server: &TestServer, access: &str, body: Value) -> reqwest::blocking::Response {
        server.http().post(format!("{}/mcp", server.url)).bearer_auth(access).json(&body).send().expect("mcp")
    }

    fn call(server: &TestServer, access: &str, method: &str, params: Value) -> Value {
        let resp = mcp(server, access, json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}));
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().expect("mcp json");
        assert_eq!(body["id"], 7);
        body
    }

    fn tool(server: &TestServer, access: &str, name: &str, args: Value) -> (String, bool) {
        let body = call(server, access, "tools/call", json!({"name": name, "arguments": args}));
        let result = &body["result"];
        (result["content"][0]["text"].as_str().unwrap_or_default().to_string(), result["isError"] == true)
    }

    fn hub_request(server: &TestServer, jwt: &str, id: &str) -> tungstenite::handshake::client::Request {
        let ws = format!("{}/mcp/hub?id={id}&label=Hub%20{id}", server.api_url.replacen("http", "ws", 1));
        let mut req = ws.into_client_request().expect("ws request");
        req.headers_mut().insert("Authorization", format!("Bearer {jwt}").parse().unwrap());
        req
    }

    /// A hub that answers every request with a result naming itself.
    fn spawn_hub(server: &TestServer, jwt: &str, id: &'static str) {
        let (mut socket, _) = tungstenite::connect(hub_request(server, jwt, id)).expect("hub connect");
        std::thread::spawn(move || {
            while let Ok(msg) = socket.read() {
                let Message::Text(text) = msg else { continue };
                let frame: Value = serde_json::from_str(&text).expect("frame json");
                let req = &frame["message"];
                let result = match req["method"].as_str().unwrap_or_default() {
                    "initialize" => json!({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                                            "serverInfo": {"name": id, "version": "1"}}),
                    "tools/list" => json!({"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]}),
                    "tools/call" => json!({"content": [{"type": "text",
                        "text": format!("{id}:{}", req["params"]["name"].as_str().unwrap_or_default())}], "isError": false}),
                    _ => json!({}),
                };
                let reply = json!({"id": frame["id"], "message": {"jsonrpc": "2.0", "id": req["id"], "result": result}});
                if socket.send(Message::text(reply.to_string())).is_err() {
                    break;
                }
            }
        });
    }

    fn hub_names(server: &TestServer, access: &str) -> Vec<String> {
        let (text, _) = tool(server, access, "list_hubs", json!({}));
        let hubs: Vec<Value> = serde_json::from_str(&text).expect("list_hubs json");
        hubs.iter().map(|h| h["id"].as_str().unwrap().to_string()).collect()
    }

    fn wait_hubs(server: &TestServer, access: &str, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while hub_names(server, access).len() != count {
            assert!(Instant::now() < deadline, "hubs did not reach {count}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn test_mcp_relay_discovery_and_challenge() {
        let server = TestServer::start();
        let resp = server.http().post(format!("{}/mcp", server.url))
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"})).send().expect("mcp");
        assert_eq!(resp.status(), 401);
        let challenge = resp.headers()["www-authenticate"].to_str().unwrap().to_string();
        assert!(challenge.contains("resource_metadata=") && challenge.contains("/.well-known/oauth-protected-resource"));
        assert_eq!(mcp(&server, "susi_mcp_bogus", json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})).status(), 401);

        let get = |path: &str| server.http().get(format!("{}{}", server.url, path)).send().expect("get").json::<Value>().expect("json");
        let resource = get("/.well-known/oauth-protected-resource");
        assert_eq!(resource["resource"], format!("{}/mcp", server.url));
        assert_eq!(resource["authorization_servers"][0], server.url.as_str());
        assert_eq!(get("/.well-known/oauth-protected-resource/mcp"), resource);
        let meta = get("/.well-known/oauth-authorization-server");
        assert_eq!(meta["issuer"], server.url.as_str());
        assert_eq!(meta["token_endpoint"], format!("{}/oauth/token", server.url));
        assert_eq!(meta["code_challenge_methods_supported"][0], "S256");
    }

    #[test]
    fn test_mcp_relay_oauth_rules() {
        let server = TestServer::start();
        let admin = server.admin_token();
        let http = server.http();

        for bad in [json!(["http://example.com/cb"]), json!([]), json!(["javascript:alert(1)"])] {
            let resp = http.post(format!("{}/oauth/register", server.url))
                .json(&json!({"redirect_uris": bad})).send().expect("register");
            assert_eq!(resp.status(), 400);
        }

        let client_id = register(&server);
        let authorize = |query: &str| http.get(format!("{}/oauth/authorize?{}", server.url, query)).send().expect("authorize");
        let good = format!("client_id={client_id}&redirect_uri={REDIRECT}&response_type=code&code_challenge={}&code_challenge_method=S256", challenge());
        let page = authorize(&good);
        assert_eq!(page.status(), 200);
        let html = page.text().unwrap();
        assert!(html.contains("&lt;Client&gt;") &&!html.contains("<Client>"), "client name must be escaped");
        assert_eq!(authorize(&good.replace("localhost:9", "evil.example")).status(), 400);
        assert_eq!(authorize(&good.replace("S256", "plain")).status(), 400);
        assert_eq!(authorize(&good.replace(&client_id, "unknown")).status(), 400);

        // Approval needs a session and a registered redirect target.
        let body = json!({"client_id": client_id, "redirect_uri": REDIRECT, "code_challenge": challenge()});
        assert_eq!(http.post(format!("{}/oauth/approve", server.api_url)).json(&body).send().unwrap().status(), 401);
        let mut foreign = body.clone();
        foreign["redirect_uri"] = json!("https://evil.example/cb");
        assert_eq!(http.post(format!("{}/oauth/approve", server.api_url)).bearer_auth(&admin).json(&foreign).send().unwrap().status(), 400);

        // Wrong verifier burns the code; a code is single use; client must match.
        let exchange = |code: &str, verifier: &str, client: &str| token(&server, &[
            ("grant_type", "authorization_code"), ("client_id", client), ("code", code),
            ("code_verifier", verifier), ("redirect_uri", REDIRECT),
        ]);
        let code = approve(&server, &admin, &client_id);
        assert_eq!(exchange(&code, "wrong-verifier", &client_id).1["error"], "invalid_grant");
        assert_eq!(exchange(&code, VERIFIER, &client_id).1["error"], "invalid_grant");
        let code = approve(&server, &admin, &client_id);
        assert_eq!(exchange(&code, VERIFIER, "other-client").1["error"], "invalid_grant");
        let code = approve(&server, &admin, &client_id);
        let (status, first) = exchange(&code, VERIFIER, &client_id);
        assert_eq!(status, 200);
        assert_eq!(exchange(&code, VERIFIER, &client_id).1["error"], "invalid_grant");
        assert_eq!(token(&server, &[("grant_type", "password")]).1["error"], "unsupported_grant_type");

        // Refresh rotates both tokens.
        let access = first["access_token"].as_str().unwrap();
        let refresh = first["refresh_token"].as_str().unwrap();
        assert_eq!(call(&server, access, "ping", json!({}))["result"], json!({}));
        let rotate = |r: &str, client: &str| token(&server, &[("grant_type", "refresh_token"), ("client_id", client), ("refresh_token", r)]);
        assert_eq!(rotate(refresh, "other-client").1["error"], "invalid_grant");
        let (status, second) = rotate(refresh, &client_id);
        assert_eq!(status, 200);
        assert_eq!(rotate(refresh, &client_id).1["error"], "invalid_grant");
        assert_eq!(mcp(&server, access, json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})).status(), 401);
        assert_eq!(call(&server, second["access_token"].as_str().unwrap(), "ping", json!({}))["result"], json!({}));
        // An access token is not a session, and a session is not an access token.
        assert_eq!(http.get(format!("{}/auth/status", server.api_url)).bearer_auth(second["access_token"].as_str().unwrap()).send().unwrap().status(), 401);
        assert_eq!(mcp(&server, &admin, json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})).status(), 401);
    }

    #[test]
    fn test_mcp_relay_forwards_to_own_hubs() {
        let server = TestServer::start();
        let admin = server.admin_token();
        let (access, _, _) = authorize(&server, &admin);

        // No hub online: the connector still initializes and explains itself.
        let init = call(&server, &access, "initialize", json!({"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}));
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
        assert!(init["result"]["instructions"].as_str().unwrap().contains("No FusionHub is online"));
        let names = |v: &Value| v["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(names(&call(&server, &access, "tools/list", json!({}))), ["list_hubs", "select_hub"]);
        let (text, is_error) = tool(&server, &access, "echo", json!({}));
        assert!(is_error && text.contains("No FusionHub is online"));
        assert!(call(&server, &access, "resources/list", json!({}))["error"]["message"].as_str().unwrap().contains("No FusionHub"));
        assert_eq!(mcp(&server, &access, json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).status(), 202);

        // A hub needs a valid session.
        assert!(tungstenite::connect(hub_request(&server, "bogus", "x")).is_err());

        // One hub: everything is forwarded to it.
        spawn_hub(&server, &admin, "a");
        wait_hubs(&server, &access, 1);
        let init = call(&server, &access, "initialize", json!({"protocolVersion": "2025-06-18"}));
        assert_eq!(init["result"]["serverInfo"]["name"], "a");
        assert_eq!(names(&call(&server, &access, "tools/list", json!({}))), ["echo", "list_hubs", "select_hub"]);
        assert_eq!(tool(&server, &access, "echo", json!({})), ("a:echo".to_string(), false));

        // Another user's grant sees none of it.
        server.http().post(format!("{}/auth/users", server.api_url)).bearer_auth(&admin)
            .json(&json!({"username": "bob", "email": "bob@example.com", "role": "user", "password": "bobpass12345"}))
            .send().expect("create user").error_for_status().expect("create user ok");
        let bob = server.elevated_token("bob", "bobpass12345");
        let (bob_access, _, _) = authorize(&server, &bob);
        assert!(hub_names(&server, &bob_access).is_empty());
        assert!(tool(&server, &bob_access, "echo", json!({})).1);
        assert!(tool(&server, &bob_access, "select_hub", json!({"hub": "a"})).1);

        // Two hubs: the caller has to pick one.
        spawn_hub(&server, &admin, "b");
        wait_hubs(&server, &access, 2);
        let (text, is_error) = tool(&server, &access, "echo", json!({}));
        assert!(is_error && text.contains("Hub a") && text.contains("Hub b"), "{text}");
        assert!(tool(&server, &access, "select_hub", json!({"hub": "nope"})).1);
        assert_eq!(tool(&server, &access, "select_hub", json!({"hub": "Hub b"})).0, "Selected 'Hub b'");
        assert_eq!(tool(&server, &access, "echo", json!({})).0, "b:echo");
        assert_eq!(tool(&server, &access, "select_hub", json!({"hub": "a"})).0, "Selected 'Hub a'");
        assert_eq!(tool(&server, &access, "echo", json!({})).0, "a:echo");
        let (text, _) = tool(&server, &access, "list_hubs", json!({}));
        let hubs: Vec<Value> = serde_json::from_str(&text).unwrap();
        assert!(hubs.iter().any(|h| h["id"] == "a" && h["selected"] == true && h["hub"] == "Hub a"));
        assert!(hubs.iter().any(|h| h["id"] == "b" && h["selected"] == false));

        // Reconnecting under the same id replaces the old entry.
        spawn_hub(&server, &admin, "b");
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(hub_names(&server, &access).len(), 2);

        // A logged-out session cannot bring up another hub.
        server.http().post(format!("{}/auth/logout", server.api_url)).bearer_auth(&admin).send().expect("logout");
        assert!(tungstenite::connect(hub_request(&server, &admin, "c")).is_err());
    }
}

#[test]
fn test_page_nav_title() {
    let server = TestServer::start();
    let token = server.admin_token();
    let http = server.http();
    let put = |body: Value| {
        http.put(format!("{}/website/pages/lpms-ig1", server.api_url))
            .bearer_auth(&token)
            .json(&body)
            .send()
            .expect("put")
            .status()
            .as_u16()
    };
    let get = || {
        http.get(format!("{}/website/pages/lpms-ig1", server.api_url))
            .send().expect("get").json::<Value>().unwrap()
    };

    // A home page first, so the sensor page renders as an ordinary page.
    let resp = http.put(format!("{}/website/pages/home", server.api_url))
        .bearer_auth(&token)
        .json(&json!({ "title": "Home", "body_md": "# Home", "ord": 0 }))
        .send().expect("home");
    assert_eq!(resp.status().as_u16(), 200);

    // The label round-trips through the single-page and list endpoints; the
    // SEO title stays untouched.
    assert_eq!(put(json!({ "title": "LPMS-IG1 High-Precision 9-Axis IMU", "body_md": "# x", "ord": 10, "nav_title": " LPMS-IG1 " })), 200);
    let body = get();
    assert_eq!(body["title"].as_str().unwrap(), "LPMS-IG1 High-Precision 9-Axis IMU");
    assert_eq!(body["nav_title"].as_str().unwrap(), "LPMS-IG1");
    let list = http.get(format!("{}/website/pages", server.api_url))
        .send().expect("list").json::<Value>().unwrap();
    let row = list["pages"].as_array().unwrap().iter().find(|p| p["slug"] == "lpms-ig1").unwrap();
    assert_eq!(row["nav_title"].as_str().unwrap(), "LPMS-IG1");
    let ssr = http.get(format!("{}/site/lpms-ig1", server.url))
        .send().expect("ssr").text().unwrap();
    assert!(ssr.contains("<title>LPMS-IG1 High-Precision 9-Axis IMU"), "SEO title unchanged: {}", ssr);

    // Omitted preserves, empty clears, overlong is rejected.
    assert_eq!(put(json!({ "title": "LPMS-IG1 High-Precision 9-Axis IMU", "body_md": "# y" })), 200);
    assert_eq!(get()["nav_title"].as_str().unwrap(), "LPMS-IG1");
    assert_eq!(put(json!({ "title": "LPMS-IG1 High-Precision 9-Axis IMU", "body_md": "# y", "nav_title": "" })), 200);
    assert_eq!(get()["nav_title"].as_str().unwrap(), "");
    assert_eq!(put(json!({ "title": "t", "body_md": "# y", "nav_title": "x".repeat(101) })), 400);
}

/// Deleting an API token only works once it is revoked; the row then
/// disappears from both the owner's and the admin listing.
#[test]
fn test_delete_api_token() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();

    let mint = |name: &str| -> i64 {
        client
            .post(format!("{}/auth/api-tokens", server.api_url))
            .bearer_auth(&admin)
            .json(&json!({"name": name}))
            .send()
            .expect("mint")
            .json::<Value>()
            .expect("json")["id"]
            .as_i64()
            .expect("id")
    };
    let status = |req: reqwest::blocking::RequestBuilder| req.bearer_auth(&admin).send().expect("send").status().as_u16();
    let count = |path: &str| -> usize {
        client
            .get(format!("{}{}", server.api_url, path))
            .bearer_auth(&admin)
            .send()
            .expect("list")
            .json::<Value>()
            .expect("json")
            .as_array()
            .expect("array")
            .len()
    };

    let own = mint("own");
    let other = mint("other");
    assert_eq!(count("/auth/api-tokens"), 2);

    let del_own = format!("{}/auth/api-tokens/{}/delete", server.api_url, own);
    assert_eq!(status(client.post(&del_own)), 409, "active token must be revoked first");
    assert_eq!(status(client.delete(format!("{}/auth/api-tokens/{}", server.api_url, own))), 200);
    assert_eq!(status(client.post(&del_own)), 200);
    assert_eq!(status(client.post(&del_own)), 404);

    let del_other = format!("{}/auth/api-tokens/all/{}/delete", server.api_url, other);
    assert_eq!(status(client.post(&del_other)), 409);
    assert_eq!(status(client.delete(format!("{}/auth/api-tokens/all/{}", server.api_url, other))), 200);
    assert_eq!(status(client.post(&del_other)), 200);

    assert_eq!(count("/auth/api-tokens"), 0);
    assert_eq!(count("/auth/api-tokens/all"), 0);
}

// ---------------------------------------------------------------------------
// Hub tunnel: a hub's web UI on its own subdomain, for its owner only
// ---------------------------------------------------------------------------

mod hub_tunnel {
    use super::*;
    use std::pin::Pin;
    use std::task::{ready, Context, Poll};

    use axum::body::{Body, Bytes};
    use axum::extract::ws::WebSocketUpgrade;
    use axum::http::HeaderMap;
    use axum::routing::{get, post};
    use futures_util::{Sink, StreamExt};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

    const DOMAIN: &str = "hubs.test";

    struct WsIo {
        socket: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
        pending: Bytes,
    }

    impl AsyncRead for WsIo {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
            loop {
                if !self.pending.is_empty() {
                    let n = buf.remaining().min(self.pending.len());
                    buf.put_slice(&self.pending.split_to(n));
                    return Poll::Ready(Ok(()));
                }
                match ready!(self.socket.poll_next_unpin(cx)) {
                    Some(Ok(Message::Binary(bytes))) => self.pending = bytes,
                    Some(Ok(Message::Close(_))) | None => return Poll::Ready(Ok(())),
                    Some(Ok(_)) => {}
                    Some(Err(e)) => return Poll::Ready(Err(std::io::Error::other(e))),
                }
            }
        }
    }

    impl AsyncWrite for WsIo {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            let mut socket = Pin::new(&mut self.socket);
            ready!(socket.as_mut().poll_ready(cx)).map_err(std::io::Error::other)?;
            socket.start_send(Message::Binary(Bytes::copy_from_slice(buf))).map_err(std::io::Error::other)?;
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.socket).poll_flush(cx).map_err(std::io::Error::other)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.socket).poll_close(cx).map_err(std::io::Error::other)
        }
    }

    /// The hub's own web server: what a browser on the hub machine would see.
    fn hub_app(id: &'static str) -> axum::Router {
        let header = |h: &HeaderMap, name: &str| h.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
        axum::Router::new()
            .route("/", get(move || async move { format!("ui of {id}") }))
            .route("/api/info/", get(move |h: HeaderMap| async move {
                axum::Json(json!({"id": id, "host": header(&h, "host"), "cookie": header(&h, "cookie"),
                                  "forwarded": h.contains_key("x-forwarded-for") || h.contains_key("x-real-ip")}))
            }))
            .route("/api/stream", get(|| async {
                Body::from_stream(futures_util::stream::unfold(0, |n| async move {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    (n < 3).then(|| (Ok::<_, std::io::Error>(format!("chunk{n}\n")), n + 1))
                }))
            }))
            .route("/api/upload", post(|body: Bytes| async move { body.len().to_string() }))
            .route("/api/ws", get(|ws: WebSocketUpgrade| async {
                ws.on_upgrade(|mut socket| async move {
                    while let Some(Ok(msg)) = socket.recv().await {
                        if socket.send(msg).await.is_err() {
                            break;
                        }
                    }
                })
            }))
            .layer(axum::extract::DefaultBodyLimit::max(8 * 1024 * 1024))
    }

    /// Start a hub and its tunnel. Dropping the returned sender takes it offline.
    fn spawn_hub(server: &TestServer, jwt: &str, id: &'static str) -> tokio::sync::oneshot::Sender<()> {
        let url = format!("{}/hub/tunnel?id={id}&label=Hub%20{id}", server.api_url.replacen("http", "ws", 1));
        let mut request = url.into_client_request().expect("ws request");
        request.headers_mut().insert("Authorization", format!("Bearer {jwt}").parse().unwrap());
        let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
        std::thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                tokio::spawn(async move { axum::serve(listener, hub_app(id)).await });
                let (socket, _) = tokio_tungstenite::connect_async(request).await.expect("tunnel connect");
                let io = WsIo { socket, pending: Bytes::new() };
                let mut session = tokio_yamux::Session::new_server(io, tokio_yamux::Config::default());
                let mut closing = false;
                loop {
                    tokio::select! {
                        stream = session.next() => {
                            let Some(Ok(mut stream)) = stream else { break };
                            tokio::spawn(async move {
                                let mut local = tokio::net::TcpStream::connect(addr).await.unwrap();
                                let _ = tokio::io::copy_bidirectional(&mut stream, &mut local).await;
                            });
                        }
                        // Close in-band: on Windows a sibling test's server process can inherit the socket and keep it open.
                        _ = &mut stopped, if !closing => {
                            closing = true;
                            let mut control = session.control();
                            tokio::spawn(async move { control.close().await });
                        }
                    }
                }
            });
        });
        stop
    }

    fn hubs(server: &TestServer, jwt: &str) -> Vec<Value> {
        server.http().get(format!("{}/hubs", server.api_url)).bearer_auth(jwt).send().expect("hubs")
            .json().expect("hubs json")
    }

    fn wait_slug(server: &TestServer, jwt: &str, id: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(hub) = hubs(server, jwt).iter().find(|h| h["id"] == id) {
                return hub["slug"].as_str().unwrap().to_string();
            }
            assert!(Instant::now() < deadline, "hub {id} did not come online");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn browser() -> Client {
        Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap()
    }

    /// A request as the browser sends it to the hub's own host.
    fn on_host(server: &TestServer, method: reqwest::Method, slug: &str, path: &str, cookie: &str) -> reqwest::blocking::RequestBuilder {
        browser().request(method, format!("{}{path}", server.url))
            .header("Host", format!("{slug}.{DOMAIN}"))
            .header("Cookie", cookie)
            .header("X-Forwarded-For", "203.0.113.9")
    }

    fn get_on(server: &TestServer, slug: &str, path: &str, cookie: &str) -> reqwest::blocking::Response {
        on_host(server, reqwest::Method::GET, slug, path, cookie).send().expect("hub request")
    }

    fn open_status(server: &TestServer, jwt: &str, slug: &str) -> reqwest::StatusCode {
        server.http().post(format!("{}/hubs/{slug}/open", server.api_url)).bearer_auth(jwt).send().expect("open").status()
    }

    /// Open the hub as its owner and return the session cookie pair.
    fn open(server: &TestServer, jwt: &str, slug: &str) -> String {
        let resp = server.http().post(format!("{}/hubs/{slug}/open", server.api_url)).bearer_auth(jwt).send().expect("open");
        assert_eq!(resp.status(), 200);
        let url = reqwest::Url::parse(resp.json::<Value>().unwrap()["url"].as_str().unwrap()).expect("open url");
        assert_eq!(url.host_str().unwrap(), format!("{slug}.{DOMAIN}"));
        let path = format!("{}?{}", url.path(), url.query().unwrap());

        let resp = get_on(server, slug, &path, "");
        assert_eq!(resp.status(), 303);
        assert_eq!(resp.headers()["location"], "/");
        let set = resp.headers()["set-cookie"].to_str().unwrap().to_string();
        assert!(set.contains("HttpOnly") && set.contains("SameSite=Lax"), "{set}");
        // A ticket works once.
        assert_eq!(get_on(server, slug, &path, "").status(), 401);
        set.split(';').next().unwrap().to_string()
    }

    #[test]
    fn test_hub_tunnel_serves_the_owner_only() {
        let server = TestServer::start_with_env(&[("SUSI_HUB_DOMAIN", DOMAIN)]);
        let admin = server.admin_token();
        server.http().post(format!("{}/auth/users", server.api_url)).bearer_auth(&admin)
            .json(&json!({"username": "bob", "email": "bob@example.com", "role": "user", "password": "bobpass12345"}))
            .send().expect("create user").error_for_status().expect("create user ok");
        let bob = server.elevated_token("bob", "bobpass12345");

        assert!(hubs(&server, &admin).is_empty());
        let stop_a = spawn_hub(&server, &admin, "a");
        let _stop_b = spawn_hub(&server, &bob, "b");
        let a = wait_slug(&server, &admin, "a");
        let b = wait_slug(&server, &bob, "b");
        assert_ne!(a, b);

        // Each account lists and opens only its own hubs.
        assert_eq!(hubs(&server, &admin).len(), 1);
        assert_eq!(hubs(&server, &admin)[0]["label"], "Hub a");
        assert_eq!(open_status(&server, &bob, &a), 404);
        assert_eq!(open_status(&server, &admin, "nosuchhub"), 404);
        assert_eq!(server.http().get(format!("{}/hubs", server.api_url)).send().unwrap().status(), 401);

        // Without a session the hub host answers nothing of the hub.
        assert_eq!(get_on(&server, &a, "/", "").status(), 401);
        assert_eq!(get_on(&server, &a, "/api/info/", "susi_hub=bogus").status(), 401);

        let cookie_a = open(&server, &admin, &a);
        let cookie_b = open(&server, &bob, &b);
        assert_eq!(get_on(&server, &a, "/", &cookie_a).text().unwrap(), "ui of a");
        assert_eq!(get_on(&server, &b, "/", &cookie_b).text().unwrap(), "ui of b");
        // A session is bound to its hub's host.
        assert_eq!(get_on(&server, &b, "/", &cookie_a).status(), 401);
        assert_eq!(get_on(&server, &a, "/", &cookie_b).status(), 401);

        // The hub sees a local browser: loopback host, no proxy headers, no
        // session cookie, other cookies and the path untouched.
        let info: Value = get_on(&server, &a, "/api/info/", &format!("theme=dark; {cookie_a}; lang=en")).json().unwrap();
        assert_eq!(info, json!({"id": "a", "host": "localhost", "cookie": "theme=dark; lang=en", "forwarded": false}));

        // The dashboard itself is not reachable through a hub host.
        assert_eq!(get_on(&server, &a, "/api/v1/hubs", &cookie_a).status(), 404);

        // Streamed responses arrive chunk by chunk.
        let started = Instant::now();
        let mut resp = get_on(&server, &a, "/api/stream", &cookie_a);
        let mut first = [0u8; 7];
        std::io::Read::read_exact(&mut resp, &mut first).unwrap();
        assert_eq!(&first, b"chunk0\n");
        assert!(started.elapsed() < Duration::from_millis(400), "first chunk was held back");
        let mut rest = String::new();
        std::io::Read::read_to_string(&mut resp, &mut rest).unwrap();
        assert_eq!(rest, "chunk1\nchunk2\n");

        // Uploads pass through whole.
        let resp = on_host(&server, reqwest::Method::POST, &a, "/api/upload", &cookie_a).body(vec![7u8; 3_000_000]).send().unwrap();
        assert_eq!(resp.text().unwrap(), "3000000");

        // WebSockets are relayed both ways.
        let mut request = format!("{}/api/ws", server.url.replacen("http", "ws", 1)).into_client_request().unwrap();
        request.headers_mut().insert("Host", format!("{a}.{DOMAIN}").parse().unwrap());
        request.headers_mut().insert("Cookie", cookie_a.parse().unwrap());
        let (mut ws, _) = tungstenite::connect(request).expect("ws through tunnel");
        ws.send(tungstenite::Message::text("ping over tunnel")).unwrap();
        assert_eq!(ws.read().unwrap().into_text().unwrap().as_str(), "ping over tunnel");
        drop(ws);

        // An offline hub is reported as such and leaves the list.
        drop(stop_a);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !hubs(&server, &admin).is_empty() {
            assert!(Instant::now() < deadline, "hub a stayed online");
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(get_on(&server, &a, "/", &cookie_a).status(), 502);
        assert_eq!(get_on(&server, &b, "/", &cookie_b).text().unwrap(), "ui of b");
    }

    #[test]
    fn test_hub_tunnel_is_off_without_a_domain() {
        let server = TestServer::start();
        let admin = server.admin_token();
        let _stop = spawn_hub(&server, &admin, "a");
        let slug = wait_slug(&server, &admin, "a");
        assert_eq!(open_status(&server, &admin, &slug), 404);
        // The host header alone selects nothing: the dashboard answers.
        assert_eq!(get_on(&server, &slug, "/api/v1/hubs", "").status(), 401);
    }
}

/// A restricted product (unencrypted firmware) is seen and downloaded only by
/// admins and the `production` role - not even a license for it helps.
#[test]
fn test_restricted_product_download() {
    let server = TestServer::start();
    let admin = server.admin_token();
    let client = server.http();
    let post = |path: &str, body: Value| client.post(format!("{}{path}", server.api_url)).bearer_auth(&admin).json(&body).send().expect("post");
    let put = |body: Value| client.put(format!("{}/products/lpms-firmware", server.api_url)).bearer_auth(&admin).json(&body).send().expect("put").status().as_u16();

    assert_eq!(post("/products", json!({"slug": "bad", "name": "Bad", "download_public": true, "restricted": true})).status().as_u16(), 400);
    assert_eq!(post("/products", json!({"slug": "lpms-firmware", "name": "LPMS Firmware", "restricted": true})).status().as_u16(), 200);

    let boundary = "susiTESTboundary7c1e";
    let body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"tag\"\r\n\r\n4.2.1\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"product\"\r\n\r\nlpms-firmware\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"fw.bin\"\r\n\r\nPLAIN\r\n--{boundary}--\r\n"
    );
    let uploaded = client
        .post(format!("{}/releases", server.api_url))
        .bearer_auth(&admin)
        .header("content-type", format!("multipart/form-data; boundary={boundary}"))
        .body(body)
        .send()
        .expect("upload release");
    assert_eq!(uploaded.status().as_u16(), 200);

    let license = post("/licenses", json!({"customer": "Test Corp", "product": "LPMS Firmware", "days": 30, "features": []}));
    assert_eq!(license.status().as_u16(), 201);
    let key = license.json::<Value>().expect("json")["license_key"].as_str().expect("key").to_string();

    let login = |name: &str, role: &str| {
        post("/auth/users", json!({"username": name, "email": format!("{name}@example.com"), "role": role, "password": "stationpass123"})).error_for_status().expect("create user");
        let jwt = |path: &str, auth: &str, body: Value| {
            client.post(format!("{}{path}", server.api_url)).bearer_auth(auth).json(&body).send().expect("auth").json::<Value>().expect("json")["token"].as_str().expect("token").to_string()
        };
        let first = jwt("/auth/login", "", json!({"username": name, "password": "stationpass123"}));
        jwt("/auth/change-password", &first, json!({"current_password": "stationpass123", "new_password": "stationpass456"}))
    };
    let station = login("station", "production");
    let customer = login("customer", "user");
    post(&format!("/licenses/{key}/users"), json!({"username": "customer"})).error_for_status().expect("assign license");

    let none = [("accept", "*/*".to_string())];
    let licensed = [("x-license-key", key.clone())];
    let bearer = |t: &str| [("authorization", format!("Bearer {t}"))];
    let statuses = |who: &[(&str, String); 1]| {
        let with = |r: reqwest::blocking::RequestBuilder| r.header(who[0].0, &who[0].1).send().expect("send");
        let listed = with(client.get(format!("{}/products", server.api_url))).json::<Value>().expect("json");
        let visible = listed["products"].as_array().expect("products").iter().any(|p| p["slug"] == "lpms-firmware");
        let list = with(client.get(format!("{}/updates/releases?product=lpms-firmware", server.api_url))).status().as_u16();
        let ticket = with(client.post(format!("{}/updates/download-ticket", server.api_url)).json(&json!({"tag": "4.2.1", "asset": "fw.bin", "product": "lpms-firmware"}))).status().as_u16();
        let download = with(client.get(format!("{}/updates/download/4.2.1/fw.bin?product=lpms-firmware", server.api_url)));
        (visible, list, ticket, download.status().as_u16(), download.text().expect("text") == "PLAIN")
    };
    assert_eq!(statuses(&none), (false, 401, 401, 401, false));
    assert_eq!(statuses(&licensed), (false, 401, 401, 401, false));
    assert_eq!(statuses(&bearer(&customer)), (false, 403, 403, 403, false));
    assert_eq!(statuses(&bearer(&station)), (true, 200, 200, 200, true));
    assert_eq!(statuses(&bearer(&admin)), (true, 200, 200, 200, true));

    // An update that does not mention the flag keeps it.
    assert_eq!(put(json!({"name": "LPMS Firmware"})), 200);
    assert_eq!(statuses(&bearer(&customer)).3, 403);
    assert_eq!(put(json!({"name": "LPMS Firmware", "download_public": true})), 400);
    // The product's license applies once it is no longer restricted.
    assert_eq!(put(json!({"name": "LPMS Firmware", "restricted": false})), 200);
    assert_eq!(statuses(&licensed), (true, 200, 200, 200, true));
}
