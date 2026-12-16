# Seamline

The core of the Seamline apps (Cleis, Reelin, and those to come): one server that keeps an
organization's members, their access and its encrypted spaces, and the formats the apps
share with it and with each other. It never sees a clear record: every record is sealed by the apps with the
space's key.

- `crates/seamline-crypto`: key derivation (Argon2id), AES-256-GCM, X25519 key wrapping,
  Ed25519 signatures, RS256 checks of identity-provider tokens (feature `rs256`).
- `crates/seamline-proto`: the shared formats: organization API types (`org`), the signed
  activity journal (`journal`), ids, TOTP, the record kinds a server keeps.
- `crates/seamline-net`: the apps' HTTPS client (certificate pinned, HTTP/1.1).
- `crates/seamline-server`: the server (`seamline-server` binary) and `local`, the same API
  replayed inside an app for an organization kept in a shared folder.
- `docs/API.md`: what each version changes for the apps.
- `packaging/qnap`: the QNAP package; `deploy`: Docker and the guide (`deploy/README.md`).

Apps depend on it by a tag of this repository:

```toml
seamline-proto = { git = "<this repository>", tag = "v0.5.1" }
```
