# Seamline

The server of MATV Studio's internal apps (Cleis, Reelin): one binary that keeps an
organization's members, their access and its encrypted spaces, and the formats those apps
exchange with it. It never sees a clear record: every record is sealed by the apps with the
space's key.

- `crates/seamline-crypto`: key derivation (Argon2id), AES-256-GCM, X25519 key wrapping,
  Ed25519 signatures, RS256 checks of identity-provider tokens (feature `rs256`).
- `crates/seamline-proto`: the shared formats: organization API types (`org`), the signed
  activity journal (`journal`), ids, TOTP, the record kinds a server keeps.
- `crates/seamline-net`: the apps' HTTPS client (certificate pinned, HTTP/1.1).
- `crates/seamline-server`: the server (`seamline-server` binary) and `local`, the same API
  replayed inside an app for an organization kept in a shared folder.
- `packaging/qnap`: the QNAP package; `deploy`: Docker and the guide (`deploy/README.md`).

Apps depend on it by a tag of this repository:

```toml
seamline-proto = { git = "https://github.com/matv-studio/Seamline", tag = "v0.5.0" }
```

Moved out of Cleis on 14/12/2026 with its history (Cleis D-257).
