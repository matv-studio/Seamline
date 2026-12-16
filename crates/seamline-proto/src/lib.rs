//! Seamline's shared formats: what the server and the apps of an organization (Cleis, Reelin)
//! exchange. Moved out of `cleis-core` (Cleis D-257): the organization API (`org`), the signed
//! journal (`journal`), ids, TOTP, the record kinds a server keeps. Changing one of them changes
//! the protocol: see `docs/FORMATS.md`.
#![forbid(unsafe_code)]

pub mod ids;
pub mod journal;
pub mod org;
pub mod project;
pub mod text;
pub mod totp;

pub use ids::{
    ColumnId, ContactId, EntryId, EventId, GroupId, MemberId, PageId, SpaceId, TaskId, now,
};

/// The kinds of sealed records an organization's server keeps and its members exchange (D-148:
/// events, tasks, the answers, groups and published calendars since 0.3.0).
pub const RECORD_KINDS: &[&str] = &[
    "entry",
    "contact",
    "event",
    "task",
    "reply",
    "group",
    "mirror",
    "page",
    "blob",
    // An organization's contact type and its fields (D-161; retired 14/12/2026: still
    // accepted, so an older app's sync is not refused, and read once to keep its fields).
    "ctype", // A calendar link for everyone of an organization (mockup 59h).
    "osub",
    // An organization's mailbox of contacts (mockup 69d), in its admins' space.
    "mbox", // The colours of an organization's contact labels (10/12/2026).
    "clabel",
    // Billing (lot 70, D-245): settings, catalog, costs, quotes, invoices, purchases, projects,
    // the figures shared by an admin.
    "bset",
    "brates",
    "bcosts",
    "bquote",
    "binvoice",
    "bpurchase",
    "bproj",
    "bshared",
    "bspace",
];

/// D-251: Reelin keeps its own kinds, all named `r.` then 1 to 32 lower-case letters or `_`;
/// the server and the vaults carry them sealed like the others, and Cleis shows none of them.
pub fn is_record_kind(kind: &str) -> bool {
    RECORD_KINDS.contains(&kind)
        || kind.strip_prefix("r.").is_some_and(|k| {
            !k.is_empty() && k.len() <= 32 && k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        })
}

#[cfg(test)]
mod kind_tests {
    #[test]
    fn reelin_kinds() {
        assert!(super::is_record_kind("entry"));
        assert!(super::is_record_kind("r.lead"));
        assert!(super::is_record_kind("r.mail_link"));
        assert!(!super::is_record_kind("r."));
        assert!(!super::is_record_kind("r.Lead"));
        assert!(!super::is_record_kind("r.lead-1"));
        assert!(!super::is_record_kind(&format!("r.{}", "a".repeat(33))));
        assert!(!super::is_record_kind("x.lead"));
    }
}
