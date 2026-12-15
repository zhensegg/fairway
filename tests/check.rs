use std::fs;
use std::net::TcpListener;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_fairway");
const CONFIG: &str = r#"
[listeners.http]
addr = "127.0.0.1:8080"
[admin]
addr = "127.0.0.1:9999"
[[upstreams]]
name = "app"
hosts = ["app.invalid:3000", "[::1]:3000"]
[[routes]]
path = "/"
upstream = "app"
"#;

fn check(config: &str) -> Output {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "fairway-check-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("config.toml");
    fs::write(&path, config).unwrap();
    let out = Command::new(BIN)
        .current_dir(&dir)
        .arg("check")
        .output()
        .unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), config);
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap();
    out
}

fn rejects(config: &str, reason: &str) {
    let out = check(config);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(reason),
        "{out:?}"
    );
}

#[test]
fn offline_check_ignores_occupied_port_and_unresolvable_host() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let out = check(&CONFIG.replace("127.0.0.1:8080", &addr));
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("configuration OK"));
}

#[test]
fn checks_bundled_files_by_path() {
    for path in [
        "config.toml",
        "config-docker.toml",
        "config-bench.toml",
        "bench/bench.toml",
    ] {
        let out = Command::new(BIN).args(["check", path]).output().unwrap();
        assert!(out.status.success(), "{path}: {out:?}");
    }
}

#[test]
fn rejects_dangling_route_and_duplicate_upstream() {
    rejects(
        &CONFIG.replace("name = \"app\"", "name = \"other\""),
        "unknown upstream",
    );
    rejects(
        &format!("{CONFIG}\n[[upstreams]]\nname='app'\nhosts=['localhost:3001']"),
        "duplicate upstream",
    );
}

#[test]
fn rejects_ambiguous_routes_and_invalid_hosts() {
    for bad in [
        "",
        "*.test",
        "a.test:443",
        "-invalid.test",
        "a..test",
        "a.test..",
        "a/b",
    ] {
        rejects(&format!("{CONFIG}\nhost='{bad}'"), "exact ASCII domain");
    }
    let site = format!("{CONFIG}\nhost='A.Test.'");
    let mixed = format!("{site}\n[[routes]]\npath='/'\nupstream='app'");
    rejects(&mixed, "every route");
    rejects(&format!("{mixed}\nhost='a.test'"), "duplicate route");
    rejects(&format!("{CONFIG}\nhosts=['a.test']"), "invalid TOML");
}

#[test]
fn rejects_malformed_addresses() {
    rejects(
        &CONFIG.replace("127.0.0.1:8080", "bad"),
        "listeners.http.addr",
    );
    rejects(
        &CONFIG.replace("127.0.0.1:9999", "localhost:99999"),
        "admin.addr",
    );
    rejects(&CONFIG.replace("app.invalid:3000", "no-port"), "host:port");
}

#[test]
fn parse_error_does_not_echo_token_line() {
    let out = check("[admin]\ntoken = 'private-test-value' broken");
    let message = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(message.contains("line 2"), "{message}");
    assert!(!message.contains("private-test-value"));
}

#[test]
fn acme_can_derive_domain_list_offline() {
    let derived = format!("{CONFIG}\nhost='A.Test.'\n[[routes]]\nhost='a.test'\npath='/api'\nupstream='app'\n[acme]\nemail='admin@example.test'");
    assert!(check(&derived).status.success());
    let cfg = fairway::config::Config::parse(&derived).unwrap();
    assert_eq!(cfg.acme.unwrap().domains, ["a.test"]);
    rejects(
        &format!("{derived}\ndomains=['b.test']"),
        "missing from domains",
    );
    assert!(check(&format!("{derived}\ndomains=['a.test','b.test']"))
        .status
        .success());
}

#[test]
fn acme_rejects_bad_names_and_conflicting_sources() {
    let acme = format!("{CONFIG}\n[acme]\nemail='admin@example.test'");
    rejects(&acme, "specify domains");
    for name in [
        "*.example.test",
        "127.0.0.1",
        "localhost",
        "../file",
        "a.test:80",
        "",
    ] {
        rejects(&format!("{acme}\ndomains=['{name}']"), "[acme]");
    }
    rejects(
        &format!("{acme}\ndomains=['a.test','A.Test.']"),
        "duplicate domain",
    );
    let site = format!("{acme}\ndomains=['a.test']");
    assert!(check(&site).status.success());
    rejects(&format!("{site}\nstagging=true"), "invalid TOML");
    rejects(
        &format!("{site}\ndirectory_url='http://insecure.test'"),
        "HTTPS",
    );
    rejects(
        &format!("{site}\nca_root='ca.pem'"),
        "requires directory_url",
    );
    rejects(
        &format!("{site}\ndirectory_url='https://ca.test'\nstaging=true"),
        "without staging",
    );
    rejects(
        &format!("{site}\n[listeners.http.tls]\ncert='c'\nkey='k'"),
        "mutually exclusive",
    );
}

#[test]
fn version_and_argument_handling() {
    let out = Command::new(BIN).arg("--version").output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        concat!("fairway ", env!("CARGO_PKG_VERSION"))
    );
    for args in [
        vec!["check", "missing-config-123.toml"],
        vec!["check", "config.toml", "extra"],
        vec!["--unknown"],
    ] {
        assert!(!Command::new(BIN)
            .args(args)
            .output()
            .unwrap()
            .status
            .success());
    }
}

#[test]
fn admin_access_policy_and_limits() {
    for addr in ["0.0.0.0:9999", "[::]:9999", "192.0.2.1:9999"] {
        let public = CONFIG.replace("127.0.0.1:9999", addr);
        rejects(&public, "admin.token");
        let weak = public.replace("[admin]", "[admin]\ntoken='private-test-value'");
        rejects(&weak, "admin.token");
        assert!(!String::from_utf8_lossy(&check(&weak).stderr).contains("private-test-value"));
        assert!(
            check(&public.replace("[admin]", &format!("[admin]\ntoken='{}'", "a".repeat(48))))
                .status
                .success()
        );
    }
    assert!(check(&CONFIG.replace("127.0.0.1:9999", "[::1]:9999"))
        .status
        .success());
    for bad in [
        "workers=999999",
        "request_timeout_ms=0",
        "max_conns=0",
        "header_read_timeout_ms=0",
        "passive_cooldown_secs=9223372036854775807",
    ] {
        rejects(&format!("{CONFIG}\n[global]\n{bad}"), "invalid global");
    }
    rejects(
        &format!("{CONFIG}\n[tunnel]\nenabled=true\ntoken=''"),
        "private token",
    );
    assert_eq!(
        fairway::config::Config::parse(&format!("{CONFIG}\n[global]\nworkers=1"))
            .unwrap()
            .global
            .request_timeout_ms,
        Some(30000)
    );
}

#[test]
fn config_mutations_are_fallible_without_panics() {
    // Deterministic corpus for every CI run. Exercise the same offline parser
    // as startup without resolving hosts, opening sockets or writing files.
    let mut seed = 0x9e37_79b9_u32;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed as usize
    };
    for _ in 0..10_000 {
        let mut input = CONFIG.as_bytes().to_vec();
        for _ in 0..=next() % 6 {
            let at = next() % input.len();
            match next() % 3 {
                0 => {
                    input.remove(at);
                }
                1 => input.insert(at, next() as u8),
                _ => input[at] = next() as u8,
            }
        }
        let _ = fairway::config::Config::parse(&String::from_utf8_lossy(&input));
    }
}
