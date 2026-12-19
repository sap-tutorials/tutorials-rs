//! Lightweight semver parsing and `X-Sage-Version` HTTP 426 version-gate logic.

use std::cmp::Ordering;

/// Parsed `major.minor.patch` semver tuple (optional leading `v`, optional `-pre` suffix ignored for gate ordering).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl SemVer {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
        let core = trimmed.split(['-', '+']).next()?;
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next()?.parse::<u64>().ok()?;
        let patch = parts.next()?.parse::<u64>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch))
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Returns `true` when `path` is exempt from the `X-Sage-Version` 426 gate.
pub fn is_version_gate_exempt(path: &str) -> bool {
    path == "/healthz"
        || path == "/health/ready"
        || path == "/api/sage/version"
        || path.starts_with("/api/sage/releases/")
}

/// Returns `true` when `client_version` is a valid semver strictly lower than `min_required`.
/// Missing or unparseable headers fail open (return `false`), matching `srv-sage/server.js`.
pub fn is_version_blocked(client_header: Option<&str>, min_required: Option<&str>) -> bool {
    let Some(client_raw) = client_header else {
        return false;
    };
    let Some(min_raw) = min_required else {
        return false;
    };
    match (SemVer::parse(client_raw), SemVer::parse(min_raw)) {
        (Some(client), Some(min)) => client < min,
        _ => false,
    }
}
