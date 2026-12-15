//! `portico doctor` — zero-dependency toolchain, workspace fitness, and live slice HMAC health probe.

use std::fmt;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use portico_core::{ServiceTransport, WidgetRuntime};

use crate::planner::CliError;
use crate::sync_verify::{VerifyReport, discover_slices, verify_workspace};

const PROBE_TIMEOUT: Duration = Duration::from_millis(800);

/// Severity outcome of an individual `portico doctor` diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    /// Check passed cleanly.
    Pass,
    /// Optional dependency or non-critical warning.
    Warn,
    /// Required check failed.
    Fail,
}

impl CheckStatus {
    const fn badge(self) -> &'static str {
        match self {
            Self::Pass => "OK",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

/// Single structured diagnostic line emitted by `portico doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    /// Logical section (`toolchain`, `workspace`, or `live`).
    pub category: &'static str,
    /// Short identifier of the tool, slice, or endpoint probed.
    pub name: String,
    /// Diagnostic status.
    pub status: CheckStatus,
    /// Concise human-readable details (version, HTTP status, or error).
    pub detail: String,
}

/// Aggregate result of running `portico doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    /// Scanned workspace directory.
    pub root: PathBuf,
    /// Whether live HTTP `/healthz` + BFF HMAC probes were executed.
    pub live: bool,
    /// Ordered list of toolchain and live diagnostic checks.
    pub checks: Vec<DoctorCheck>,
    /// Embedded `portico verify` architectural fitness report.
    pub verify: VerifyReport,
}

impl DoctorReport {
    /// Returns true if `portico verify` passed and no required doctor check failed.
    pub fn is_ok(&self) -> bool {
        self.verify.is_ok() && !self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }

    fn count_by(&self, target: CheckStatus) -> usize {
        self.checks.iter().filter(|c| c.status == target).count()
    }
}

impl fmt::Display for DoctorReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = if self.is_ok() { "PASS" } else { "FAIL" };
        let ok_n = self.count_by(CheckStatus::Pass);
        let warn_n = self.count_by(CheckStatus::Warn);
        let fail_n = self.count_by(CheckStatus::Fail) + usize::from(!self.verify.is_ok());

        writeln!(
            f,
            "portico doctor [{status}] root={} (live={}, {} ok, {} warn, {} fail)",
            self.root.display(),
            self.live,
            ok_n,
            warn_n,
            fail_n
        )?;

        for (section, title) in [
            ("toolchain", "Toolchain"),
            ("live", "Live Slice Health & BFF HMAC Enforcement"),
        ] {
            let items: Vec<&DoctorCheck> = self
                .checks
                .iter()
                .filter(|c| c.category == section)
                .collect();
            if items.is_empty() {
                continue;
            }
            writeln!(f, "\n{title}:")?;
            for item in items {
                writeln!(
                    f,
                    "  [{:<4}] {:<28} {}",
                    item.status.badge(),
                    item.name,
                    item.detail
                )?;
            }
        }

        writeln!(f, "\nWorkspace Architectural Fitness:")?;
        for line in self.verify.to_string().lines() {
            writeln!(f, "  {line}")?;
        }
        Ok(())
    }
}

/// Executes `portico doctor` against `root`, optionally probing live slice HTTP endpoints and HMAC gates.
pub fn run_doctor(root: &Path, live: bool) -> Result<DoctorReport, CliError> {
    let mut checks = probe_toolchain();
    let verify = verify_workspace(root)?;

    if live {
        let slices = discover_slices(root).unwrap_or_default();
        checks.extend(probe_live_portal());
        checks.extend(probe_live_slices(&slices));
    }

    Ok(DoctorReport {
        root: root.to_path_buf(),
        live,
        checks,
        verify,
    })
}

fn probe_toolchain() -> Vec<DoctorCheck> {
    let tools: &[(&str, &str, bool)] = &[
        ("cargo", "--version", true),
        ("roc", "--version", false),
        ("node", "--version", false),
        ("python3", "--version", false),
        ("docker", "--version", false),
    ];

    tools
        .iter()
        .map(|&(bin, flag, required)| probe_binary(bin, flag, required))
        .collect()
}

fn probe_binary(bin: &str, flag: &str, required: bool) -> DoctorCheck {
    match Command::new(bin).arg(flag).output() {
        Ok(output) if output.status.success() => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let first_line = stdout
                .lines()
                .chain(stderr.lines())
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("installed")
                .to_owned();
            DoctorCheck {
                category: "toolchain",
                name: bin.to_owned(),
                status: CheckStatus::Pass,
                detail: first_line,
            }
        }
        Ok(output) => DoctorCheck {
            category: "toolchain",
            name: bin.to_owned(),
            status: if required {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            },
            detail: format!("exited with status {}", output.status),
        },
        Err(_) => DoctorCheck {
            category: "toolchain",
            name: bin.to_owned(),
            status: if required {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            },
            detail: if required {
                "not found on PATH (required)".to_owned()
            } else {
                "not found on PATH (optional for polyglot/infra tasks)".to_owned()
            },
        },
    }
}

const DEFAULT_LIVE_PORTAL_URL: &str = "http://127.0.0.1:3040";

fn probe_live_portal() -> Vec<DoctorCheck> {
    let portal_url = std::env::var("PORTICO_PORTAL_URL")
        .unwrap_or_else(|_| DEFAULT_LIVE_PORTAL_URL.to_owned());
    let Some(host_port) = extract_http_host_port(&portal_url) else {
        return Vec::new();
    };
    let mut checks = Vec::new();

    match probe_http_status_and_body(&host_port, "GET", "/healthz", &[]) {
        Ok((200, _)) => checks.push(DoctorCheck {
            category: "live",
            name: "portal /healthz".to_owned(),
            status: CheckStatus::Pass,
            detail: format!("200 OK (http://{host_port}/healthz)"),
        }),
        Ok((code, _)) => checks.push(DoctorCheck {
            category: "live",
            name: "portal /healthz".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("unexpected HTTP {code} (http://{host_port}/healthz)"),
        }),
        Err(err) => checks.push(DoctorCheck {
            category: "live",
            name: "portal /healthz".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("unreachable (http://{host_port}/healthz): {err}"),
        }),
    }

    match probe_http_status_and_body(&host_port, "GET", "/.well-known/jwks.json", &[]) {
        Ok((200, body)) if body.contains("\"Ed25519\"") => checks.push(DoctorCheck {
            category: "live",
            name: "portal OIDC JWKS".to_owned(),
            status: CheckStatus::Pass,
            detail: "200 OK · RFC 8037 Ed25519 OKP public key published".to_owned(),
        }),
        Ok((code, _)) => checks.push(DoctorCheck {
            category: "live",
            name: "portal OIDC JWKS".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("HTTP {code} without Ed25519 OKP key"),
        }),
        Err(err) => checks.push(DoctorCheck {
            category: "live",
            name: "portal OIDC JWKS".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("unreachable: {err}"),
        }),
    }

    match probe_http_status_and_body(&host_port, "GET", "/api/telemetry/slot-health", &[]) {
        Ok((200, body)) if body.contains("\"active_unhealthy\":0") => checks.push(DoctorCheck {
            category: "live",
            name: "portal slot resilience".to_owned(),
            status: CheckStatus::Pass,
            detail: "200 OK · 0 active unhealthy portlet slots".to_owned(),
        }),
        Ok((200, _)) => checks.push(DoctorCheck {
            category: "live",
            name: "portal slot resilience".to_owned(),
            status: CheckStatus::Warn,
            detail: "200 OK · one or more portlet slots currently failed/degraded".to_owned(),
        }),
        Ok((code, _)) => checks.push(DoctorCheck {
            category: "live",
            name: "portal slot resilience".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("unexpected HTTP {code} on /api/telemetry/slot-health"),
        }),
        Err(err) => checks.push(DoctorCheck {
            category: "live",
            name: "portal slot resilience".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("unreachable: {err}"),
        }),
    }

    checks
}

fn probe_live_slices(slices: &[crate::sync_verify::DiscoveredSlice]) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();

    for slice in slices {
        let Some(upstream) = slice.manifest.service.upstream.as_deref() else {
            continue;
        };
        let Some(host_port) = extract_http_host_port(upstream) else {
            checks.push(DoctorCheck {
                category: "live",
                name: format!("{} /healthz", slice.manifest.id.as_str()),
                status: CheckStatus::Warn,
                detail: format!("skipping non-http upstream '{upstream}'"),
            });
            continue;
        };

        // 1. Probe GET /healthz on the slice upstream's host:port
        let health_status = probe_http_status(&host_port, "GET", "/healthz", &[]);
        match health_status {
            Ok(200) => checks.push(DoctorCheck {
                category: "live",
                name: format!("{} /healthz", slice.manifest.id.as_str()),
                status: CheckStatus::Pass,
                detail: format!("200 OK (http://{host_port}/healthz)"),
            }),
            Ok(code) => checks.push(DoctorCheck {
                category: "live",
                name: format!("{} /healthz", slice.manifest.id.as_str()),
                status: CheckStatus::Fail,
                detail: format!("unexpected HTTP {code} (http://{host_port}/healthz)"),
            }),
            Err(err) => checks.push(DoctorCheck {
                category: "live",
                name: format!("{} /healthz", slice.manifest.id.as_str()),
                status: CheckStatus::Fail,
                detail: format!("unreachable (http://{host_port}/healthz): {err}"),
            }),
        }

        // 2. Probe unsigned direct-call rejection (BFF HMAC fail-closed check)
        let is_render_slot = slice
            .manifest
            .widgets
            .iter()
            .any(|w| w.runtime == WidgetRuntime::RenderSlot);
        let is_arrow_flight = slice.manifest.service.transport == ServiceTransport::ArrowFlight;

        let hmac_probe = if is_render_slot {
            Some(("GET", "/fragment"))
        } else if is_arrow_flight {
            Some(("POST", "/internal/revocations/del-doctor-probe"))
        } else {
            None
        };

        if let Some((method, path)) = hmac_probe {
            let spoof_headers = [
                ("X-Portico-Principal", "alice"),
                ("X-Portico-Can-Write", "true"),
            ];
            let res = probe_http_status(&host_port, method, path, &spoof_headers);
            let check = match res {
                Ok(401) => DoctorCheck {
                    category: "live",
                    name: format!("{} HMAC guard", slice.manifest.id.as_str()),
                    status: CheckStatus::Pass,
                    detail: format!("unsigned {method} {path} rejected with 401 (fail-closed)"),
                },
                Ok(code) => DoctorCheck {
                    category: "live",
                    name: format!("{} HMAC guard", slice.manifest.id.as_str()),
                    status: CheckStatus::Fail,
                    detail: format!(
                        "expected 401 on unsigned {method} {path}, got HTTP {code}"
                    ),
                },
                Err(err) => DoctorCheck {
                    category: "live",
                    name: format!("{} HMAC guard", slice.manifest.id.as_str()),
                    status: CheckStatus::Fail,
                    detail: format!("probe failed on {method} {path}: {err}"),
                },
            };
            checks.push(check);
        }
    }

    checks
}

/// Extracts `host:port` from an `http://host:port[/...]` URL.
pub(crate) fn extract_http_host_port(url: &str) -> Option<String> {
    let rest = url.strip_prefix("http://")?;
    let authority = rest.split('/').next()?.trim();
    if authority.is_empty() {
        None
    } else if authority.contains(':') {
        Some(authority.to_owned())
    } else {
        Some(format!("{authority}:80"))
    }
}

/// Sends a minimal HTTP/1.1 request over a loopback/LAN TCP socket and parses the status code.
pub(crate) fn probe_http_status(
    host_port: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<u16, String> {
    probe_http_status_and_body(host_port, method, path, headers).map(|(code, _)| code)
}

fn probe_http_status_and_body(
    host_port: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<(u16, String), String> {
    let addr: SocketAddr = host_port
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host_port}: {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address for {host_port}"))?;

    let mut stream =
        TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(PROBE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(PROBE_TIMEOUT));

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host_port}\r\n");
    for &(k, v) in headers {
        use std::fmt::Write as _;
        let _ = write!(req, "{k}: {v}\r\n");
    }
    if method == "POST" {
        req.push_str("Content-Length: 0\r\n");
    }
    req.push_str("Connection: close\r\n\r\n");

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    stream.flush().map_err(|e| format!("flush: {e}"))?;

    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).map_err(|e| format!("read: {e}"))?;
    let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
    let code = raw
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status from {host_port}"))?;
    let body = raw
        .split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, b)| b.to_owned());
    Ok((code, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn extract_http_host_port_parses_loopback_and_strips_paths() {
        assert_eq!(
            extract_http_host_port("http://127.0.0.1:4042"),
            Some("127.0.0.1:4042".to_owned())
        );
        assert_eq!(
            extract_http_host_port("http://localhost:4043/api"),
            Some("localhost:4043".to_owned())
        );
        assert_eq!(
            extract_http_host_port("http://example.local"),
            Some("example.local:80".to_owned())
        );
        assert_eq!(extract_http_host_port("https://secure.local"), None);
    }

    #[test]
    fn probe_http_status_reads_healthz_200_and_hmac_401() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let handle = thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut req_buf = [0u8; 1024];
                    let n = stream.read(&mut req_buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let resp = if req.starts_with("GET /healthz ") {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    } else {
                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    };
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let host_port = addr.to_string();
        assert_eq!(probe_http_status(&host_port, "GET", "/healthz", &[]), Ok(200));
        assert_eq!(
            probe_http_status(
                &host_port,
                "GET",
                "/fragment",
                &[("X-Portico-Principal", "alice")]
            ),
            Ok(401)
        );
        handle.join().expect("server thread");
    }
}
