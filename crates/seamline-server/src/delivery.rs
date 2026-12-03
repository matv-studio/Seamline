//! Verification codes sent by e-mail (SMTP) or SMS (any HTTP gateway), D-64. Configured in
//! `cleis-server.toml`; a test server keeps them in its outbox instead.

use crate::config::{Sms, Smtp};
use std::time::Duration;

/// Where a code goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum To {
    Email(String),
    Phone(String),
}

/// A code as sent (kept by a test server).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    pub to: To,
    pub code: String,
}

pub fn text(org: &str, code: &str) -> String {
    format!("{code} is your Cleis code for {org}. It expires in 10 minutes.")
}

/// What a code e-mail says (mockup 56e): who asked for it, from where.
#[derive(Clone, Debug, Default)]
pub struct CodeMail {
    pub org: String,
    pub code: String,
    /// The address that asked for the code, if known.
    pub from: Option<String>,
}

pub fn code_subject(m: &CodeMail) -> String {
    format!("{} — your Cleis code for {}", spaced(&m.code), m.org)
}

pub fn code_text(m: &CodeMail) -> String {
    let mut t = text(&m.org, &m.code);
    if let Some(ip) = &m.from {
        t.push_str(&format!(" Asked from {ip}."));
    }
    t.push_str(
        "\n\nNot you? Do not give this code to anyone, and tell your administrator: someone may have your master password.",
    );
    t
}

pub fn code_html(m: &CodeMail) -> String {
    let from = m
        .from
        .as_ref()
        .map(|ip| format!(" · asked from <b style=\"color:{INK}\">{}</b>", esc(ip)))
        .unwrap_or_default();
    let body = format!(
        r#"<tr><td style="padding:28px 24px;text-align:center">
<div style="font-size:14px;color:{MUTED}">Your sign-in code for {org}</div>
<div style="font-family:{MONO};font-size:38px;font-weight:700;letter-spacing:6px;color:{INK};margin:14px 0 6px">{code}</div>
<div style="font-size:12px;color:{MUTED}">Expires in <b style="color:{INK}">10 minutes</b>{from}</div>
<div style="margin:20px auto 0;max-width:420px;font-size:12px;color:{MUTED};line-height:1.55;border-top:1px solid {RULE};padding-top:14px">Not you? Do not give this code to anyone, and tell your administrator: someone may have your master password.</div>
</td></tr>"#,
        org = esc(&m.org),
        code = esc(&spaced(&m.code)),
    );
    frame(&m.org, &body)
}

pub fn send_email(cfg: &Smtp, m: &CodeMail, to: &str) -> Result<(), String> {
    send_mail(cfg, to, &code_subject(m), code_text(m), Some(code_html(m)))
}

/// What an invitation says (mockup 56d).
#[derive(Clone, Debug, Default)]
pub struct Invite {
    pub org: String,
    /// `host:port` to type in Cleis.
    pub address: String,
    pub code: String,
    /// Who invites, when known.
    pub by: Option<String>,
    pub role: String,
    pub spaces: usize,
    /// When the code stops working (Unix seconds; `NO_EXPIRY`: never).
    pub expires: i64,
    /// "Add a device" (D-193): another computer for a member already in.
    pub device: bool,
}

impl Invite {
    fn title(&self) -> String {
        if self.device {
            return format!("Open {} on another computer", self.org);
        }
        match &self.by {
            Some(n) if !n.trim().is_empty() => format!("{} invites you to {}", n.trim(), self.org),
            _ => format!("You are invited to {}", self.org),
        }
    }

    /// "until <day>", or that it waits for its use.
    fn until(&self) -> String {
        if self.expires == cleis_core::org::NO_EXPIRY {
            "until it is used or revoked".into()
        } else {
            format!("until {}", day(self.expires))
        }
    }

    /// The sentence under the title.
    fn intro(&self) -> String {
        if self.device {
            format!(
                "{} keeps its passwords, contacts, calendar and pages in Cleis, end-to-end encrypted. This code adds another computer of yours, with your role and spaces.",
                self.org
            )
        } else {
            format!(
                "{} keeps its passwords, contacts, calendar and pages in Cleis, end-to-end encrypted. You are invited as {}{}.",
                self.org,
                self.role,
                self.access()
            )
        }
    }

    fn access(&self) -> String {
        match self.spaces {
            0 => String::new(),
            1 => ", with access to 1 space".into(),
            n => format!(", with access to {n} spaces"),
        }
    }
}

/// The invitation's text: what to type in Cleis (audit L-17).
pub fn invite_text(i: &Invite) -> String {
    format!(
        "{}.\n\n\
         {}\n\n\
         1. Install Cleis: {RELEASES}\n\
         2. Choose \"Join an organization\"\n\
         3. Enter:\n\
         Server: {}\n\
         Invitation code: {}\n\n\
         The code works once, {}.",
        i.title(),
        i.intro(),
        i.address,
        i.code,
        i.until(),
    )
}

pub fn invite_html(i: &Invite) -> String {
    let code = i.code.splitn(5, '-').collect::<Vec<_>>();
    // Two lines of four groups, so it never wraps in the middle of a group.
    let code = if code.len() == 5 {
        format!("{}<br>{}", esc(&code[..4].join("-")), esc(code[4]))
    } else {
        esc(&i.code)
    };
    let body = format!(
        r#"<tr><td style="padding:24px">
<div style="font-size:20px;font-weight:700;color:{INK}">{title}</div>
<div style="font-size:13px;color:{MUTED};margin-top:6px;line-height:1.55">{intro}</div>
<div style="margin-top:18px;font-size:12px;font-weight:600;color:{MUTED}">In three steps</div>
<ol style="margin:6px 0 0;padding-left:18px;font-size:13px;line-height:1.9;color:{INK}">
<li>Install Cleis — <a href="https://{RELEASES}" style="color:{ACCENT}">{RELEASES}</a></li>
<li>Choose <b>Join an organization</b></li>
<li>Enter the server and the code below</li></ol>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:14px;border:1px solid #dcdcda;border-radius:8px;background:#fafaf8;border-collapse:separate">
<tr><td style="padding:10px 14px;border-bottom:1px solid {RULE};font-size:12px;color:{MUTED};width:120px">Server</td><td style="padding:10px 14px;border-bottom:1px solid {RULE};font-family:{MONO};font-size:13px;color:{INK}">{address}</td></tr>
<tr><td style="padding:10px 14px;font-size:12px;color:{MUTED}">Invitation code</td><td style="padding:10px 14px;font-family:{MONO};font-size:15px;font-weight:700;letter-spacing:1px;color:{INK}">{code}</td></tr>
</table>
<div style="font-size:12px;color:{MUTED};margin-top:10px">Works once, <b style="color:{INK}">{until}</b>. The code also checks the server's key: nobody can sit in between.</div>
</td></tr>"#,
        title = esc(&i.title()),
        intro = esc(&i.intro()),
        address = esc(&i.address),
        until = esc(&i.until()),
    );
    frame(&i.org, &body)
}

pub fn send_invite(cfg: &Smtp, to: &str, i: &Invite) -> Result<(), String> {
    send_mail(cfg, to, &i.title(), invite_text(i), Some(invite_html(i)))
}

/// The test sent from Settings › Server (D-187).
pub fn send_test_email(cfg: &Smtp, org: &str, to: &str) -> Result<(), String> {
    let body = format!(
        "This is a test from the {org} Cleis server: e-mail works. Invitations and sign-in codes will arrive like this one."
    );
    let html = frame(
        org,
        &format!(
            r#"<tr><td style="padding:24px;font-size:14px;color:{INK};line-height:1.55">This is a test from the <b>{}</b> Cleis server: e-mail works.<br><span style="color:{MUTED}">Invitations and sign-in codes will arrive like this one.</span></td></tr>"#,
            esc(org)
        ),
    );
    send_mail(
        cfg,
        to,
        &format!("Cleis e-mail works for {org}"),
        body,
        Some(html),
    )
}

const RELEASES: &str = "github.com/matv-studio/Cleis/releases";
const INK: &str = "#1a1a1a";
const MUTED: &str = "#5c5c5c";
const RULE: &str = "#eeeeec";
const ACCENT: &str = "#494a6a";
const MONO: &str = "ui-monospace,SFMono-Regular,Menlo,Consolas,monospace";

/// The card every e-mail is drawn in (tables and inline styles: what mail programs keep).
fn frame(org: &str, rows: &str) -> String {
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><meta name="color-scheme" content="light"></head>
<body style="margin:0;padding:28px 12px;background:#f4f4f2;font-family:-apple-system,'Segoe UI',Helvetica,Arial,sans-serif;color:{INK}">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center">
<table role="presentation" width="560" cellpadding="0" cellspacing="0" style="max-width:560px;width:100%;background:#ffffff;border:1px solid #e2e2e0;border-radius:10px;border-collapse:separate">
<tr><td style="padding:18px 24px;border-bottom:1px solid {RULE}">
<span style="display:inline-block;width:28px;height:28px;border-radius:7px;background:{ACCENT};color:#fff;font-weight:700;font-size:15px;line-height:28px;text-align:center;vertical-align:middle">C</span>
<b style="font-size:14px;vertical-align:middle;margin-left:8px">Cleis</b><span style="color:#9a9a9a;vertical-align:middle"> · </span><span style="font-size:13px;color:{MUTED};vertical-align:middle">{org}</span></td></tr>
{rows}
<tr><td style="padding:14px 24px;border-top:1px solid {RULE};font-size:11px;color:#9a9a9a;line-height:1.5">Sent by the {org} Cleis server. Not expecting it? Ignore this message: nothing happens without the code.</td></tr>
</table></td></tr></table></body></html>"#,
        org = esc(org),
    )
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// `482913` → `482 913`.
fn spaced(code: &str) -> String {
    if code.len() == 6 && code.chars().all(|c| c.is_ascii_digit()) {
        format!("{} {}", &code[..3], &code[3..])
    } else {
        code.to_owned()
    }
}

/// `Wed, Dec 9, 2026` (UTC).
fn day(ts: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = ts.div_euclid(86_400);
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{}, {} {d}, {y}",
        DAYS[days.rem_euclid(7) as usize],
        MONTHS[(m - 1) as usize]
    )
}

fn send_mail(
    cfg: &Smtp,
    to: &str,
    subject: &str,
    body: String,
    html: Option<String>,
) -> Result<(), String> {
    use lettre::message::{MultiPart, header::ContentType};
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{Message, SmtpTransport, Transport};
    let builder = Message::builder()
        .from(cfg.from.parse().map_err(|e| format!("from: {e}"))?)
        .to(to.parse().map_err(|e| format!("{to}: {e}"))?)
        .subject(subject);
    let msg = match html {
        Some(h) => builder.multipart(MultiPart::alternative_plain_html(body, h)),
        None => builder.header(ContentType::TEXT_PLAIN).body(body),
    }
    .map_err(|e| e.to_string())?;
    let builder = match cfg.security.as_str() {
        "tls" => SmtpTransport::relay(&cfg.host),
        "none" => Ok(SmtpTransport::builder_dangerous(&cfg.host)),
        _ => SmtpTransport::starttls_relay(&cfg.host),
    }
    .map_err(|e| e.to_string())?;
    let mut builder = builder
        .port(cfg.port)
        .timeout(Some(Duration::from_secs(15)));
    if !cfg.username.is_empty() {
        builder = builder.credentials(Credentials::new(cfg.username.clone(), cfg.password.clone()));
    }
    builder
        .build()
        .send(&msg)
        .map(|_| ())
        .map_err(|e| format!("e-mail not sent: {e}"))
}

/// Replaces `{to}`, `{code}` and `{text}`: percent-encoded in the URL; in the body, JSON-escaped
/// when it is JSON, percent-encoded when it is a form, as is otherwise.
pub fn sms_request(cfg: &Sms, org: &str, to: &str, code: &str) -> (String, String) {
    sms_request_text(cfg, to, code, &text(org, code))
}

fn sms_request_text(cfg: &Sms, to: &str, code: &str, text: &str) -> (String, String) {
    let vars = [("{to}", to), ("{code}", code), ("{text}", text)];
    let mut url = cfg.url.clone();
    for (k, v) in vars {
        url = url.replace(k, &pct(v));
    }
    let json = cfg.body.trim_start().starts_with('{');
    let form = cfg
        .headers
        .iter()
        .any(|h| h.to_ascii_lowercase().contains("x-www-form-urlencoded"));
    let mut body = cfg.body.clone();
    for (k, v) in vars {
        let v = if json {
            let s = serde_json::to_string(v).unwrap_or_default();
            s[1..s.len() - 1].to_owned()
        } else if form {
            pct(v)
        } else {
            v.to_owned()
        };
        body = body.replace(k, &v);
    }
    (url, body)
}

pub fn send_sms(cfg: &Sms, org: &str, to: &str, code: &str) -> Result<(), String> {
    let (url, body) = sms_request(cfg, org, to, code);
    send_sms_request(cfg, url, body)
}

/// A message of its own (the test from Settings › Server, D-187).
pub fn send_sms_text(cfg: &Sms, to: &str, text: &str) -> Result<(), String> {
    let (url, body) = sms_request_text(cfg, to, "", text);
    send_sms_request(cfg, url, body)
}

fn send_sms_request(cfg: &Sms, url: String, body: String) -> Result<(), String> {
    if !url.starts_with("https://") {
        return Err("the SMS gateway must be reached by HTTPS".into());
    }
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .new_agent();
    let mut req = http_request(&cfg.method, &url)?;
    for h in &cfg.headers {
        if let Some((k, v)) = h.split_once(':') {
            req = req.header(k.trim(), v.trim());
        }
    }
    let req = req.body(body.into_bytes()).map_err(|e| e.to_string())?;
    agent
        .run(req)
        .map(|_| ())
        .map_err(|e| format!("SMS not sent: {e}"))
}

fn http_request(method: &str, url: &str) -> Result<ureq::http::request::Builder, String> {
    let m = ureq::http::Method::from_bytes(method.to_ascii_uppercase().as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(ureq::http::Request::builder().method(m).uri(url))
}

fn pct(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `l•••@example-studio.com`, `•••• 00 12`.
pub fn masked(to: &To) -> String {
    match to {
        To::Email(e) => match e.split_once('@') {
            Some((u, d)) => format!("{}•••@{d}", u.chars().next().unwrap_or('•')),
            None => "•••".into(),
        },
        To::Phone(p) => {
            let digits: Vec<char> = p.chars().filter(char::is_ascii_digit).collect();
            let tail: String = digits[digits.len().saturating_sub(4)..].iter().collect();
            format!(
                "•••• {} {}",
                &tail[..tail.len().min(2)],
                &tail[tail.len().min(2)..]
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sms_templates() {
        let mut cfg = Sms {
            url: "https://sms.example-gateway.com/send?to={to}".into(),
            method: "POST".into(),
            headers: vec!["Content-Type: application/json".into()],
            body: r#"{"to":"{to}","message":"{text}"}"#.into(),
        };
        let (url, body) = sms_request(&cfg, "Example \"Studio\"", "+33 6 99 00 00 12", "123456");
        assert_eq!(
            url,
            "https://sms.example-gateway.com/send?to=%2B33%206%2099%2000%2000%2012"
        );
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["to"], "+33 6 99 00 00 12");
        assert!(
            v["message"]
                .as_str()
                .unwrap()
                .contains("Example \"Studio\"")
        );
        cfg.headers = vec!["Content-Type: application/x-www-form-urlencoded".into()];
        cfg.body = "To={to}&Body={code}".into();
        let (_, body) = sms_request(&cfg, "X", "+33699000012", "123456");
        assert_eq!(body, "To=%2B33699000012&Body=123456");
    }

    #[test]
    fn masks() {
        assert_eq!(
            masked(&To::Email("lea@example-studio.com".into())),
            "l•••@example-studio.com"
        );
        assert_eq!(masked(&To::Phone("+33 6 99 00 00 12".into())), "•••• 00 12");
    }
}

#[cfg(test)]
mod mail_tests {
    use super::*;

    #[test]
    fn invitation_says_who_what_and_until_when() {
        let i = Invite {
            org: "Example <Studio>".into(),
            address: "vault.example-studio.lan:8443".into(),
            code: "K7Q2-9MXA-4TRE-LB2C-WQ7N".into(),
            by: Some("Lea Martin".into()),
            role: "Member".into(),
            spaces: 2,
            expires: 1_796_774_400, // 2026-12-09
            device: false,
        };
        let t = invite_text(&i);
        assert!(t.starts_with("Lea Martin invites you to Example <Studio>."));
        assert!(t.contains("Invitation code: K7Q2-9MXA-4TRE-LB2C-WQ7N"));
        assert!(t.contains("until Wed, Dec 9, 2026"), "{t}");
        let h = invite_html(&i);
        assert!(h.contains("Example &lt;Studio&gt;") && !h.contains("Example <Studio>"));
        assert!(h.contains("K7Q2-9MXA-4TRE-LB2C<br>WQ7N"));
        assert!(h.contains(", with access to 2 spaces"));
        // D-193: a device code that never expires.
        let d = Invite {
            device: true,
            expires: cleis_core::org::NO_EXPIRY,
            ..i
        };
        let t = invite_text(&d);
        assert!(
            t.starts_with("Open Example <Studio> on another computer."),
            "{t}"
        );
        assert!(t.contains("until it is used or revoked") && !t.contains("invited as"));
    }

    #[test]
    fn code_mail_names_the_asker() {
        let m = CodeMail {
            org: "Example Studio".into(),
            code: "482913".into(),
            from: Some("192.168.1.24".into()),
        };
        assert_eq!(
            code_subject(&m),
            "482 913 — your Cleis code for Example Studio"
        );
        assert!(code_text(&m).contains("Asked from 192.168.1.24."));
        assert!(code_html(&m).contains("482 913"));
    }

    #[test]
    fn days_read_right() {
        assert_eq!(day(0), "Thu, Jan 1, 1970");
        assert_eq!(day(951_782_400), "Tue, Feb 29, 2000");
    }
}
