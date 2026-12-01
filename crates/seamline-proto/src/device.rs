//! The computers using a vault (D-176): each one writes its own line into the vault, which
//! the sync carries to the others; Settings › Devices lists them.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    /// Made once on the computer, kept beside the vault (`<vault>.device`).
    pub id: String,
    /// The computer's name.
    pub name: String,
    /// Windows, macOS, Linux.
    pub os: String,
    /// Cleis's version there.
    pub version: String,
    pub first_seen: i64,
    pub last_seen: i64,
}

/// A line is written again only after this long, or when its name or version changed: each
/// write is a change to sync.
pub const REFRESH_SECS: i64 = 3600;

impl Device {
    /// Whether `self` (the line in the vault) needs writing again for what this computer is now.
    pub fn stale(&self, name: &str, os: &str, version: &str, now: i64) -> bool {
        self.name != name
            || self.os != os
            || self.version != version
            || now - self.last_seen >= REFRESH_SECS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn written_again_when_needed() {
        let d = Device {
            id: "a".into(),
            name: "PC-STUDIO".into(),
            os: "Windows".into(),
            version: "0.3.2".into(),
            first_seen: 100,
            last_seen: 1000,
        };
        assert!(!d.stale("PC-STUDIO", "Windows", "0.3.2", 1000 + REFRESH_SECS - 1));
        assert!(d.stale("PC-STUDIO", "Windows", "0.3.2", 1000 + REFRESH_SECS));
        assert!(d.stale("PC-STUDIO", "Windows", "0.3.3", 1001));
        assert!(d.stale("PC-HOME", "Windows", "0.3.2", 1001));
    }
}
