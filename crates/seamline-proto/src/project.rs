//! S-05: a project's number, the key the apps share. Reelin's dossier and the rows of Cleis's
//! projects tables that carry the same number are one project. Numbers are written by people
//! ("5738", "05738 ", "ao-12"), so they are compared once normalized.

/// The server counter that gives projects their numbers (`POST /v1/counter`): one series for
/// every app of the organization, so two apps never give the same number to two projects.
pub const COUNTER: &str = "dossier";

/// A project number as compared: spaces dropped, letters in capitals, and leading zeros
/// dropped from a number made of digits only. `None` for an empty one.
pub fn normalize(number: &str) -> Option<String> {
    let s: String = number
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_uppercase)
        .collect();
    if s.is_empty() {
        return None;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let t = s.trim_start_matches('0');
        return Some(if t.is_empty() { "0".into() } else { t.into() });
    }
    Some(s)
}

/// Whether two numbers name the same project.
pub fn same(a: &str, b: &str) -> bool {
    matches!((normalize(a), normalize(b)), (Some(x), Some(y)) if x == y)
}

/// The value of a number made of digits only (what the counter gives).
pub fn value(number: &str) -> Option<u32> {
    normalize(number)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_compared_as_people_write_them() {
        assert_eq!(normalize(" 05738 ").as_deref(), Some("5738"));
        assert_eq!(normalize("ao-12").as_deref(), Some("AO-12"));
        assert_eq!(normalize("000").as_deref(), Some("0"));
        assert_eq!(normalize("  "), None);
        assert!(same("5738", "05738"));
        assert!(same("AO 12", "ao12"));
        assert!(!same("5738", "5739"));
        assert!(!same("", ""));
        assert_eq!(value("006001"), Some(6001));
        assert_eq!(value("AO-12"), None);
    }
}
