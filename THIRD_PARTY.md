# Third-party software

Seamline builds on these projects. Their licences require keeping their notices: every release
archive carries `THIRD_PARTY_LICENSES.txt` (the licence files of each crate built in, made by
`tools/licenses.py`).

| Component | Use in Seamline | Licence |
|---|---|---|
| RustCrypto `aes-gcm`, `argon2`, `sha1`, `sha2`, `hmac`, `hkdf` | encryption, key derivation, hashing, TOTP | MIT OR Apache-2.0 |
| dalek-cryptography `x25519-dalek`, `ed25519-dalek` | key wrapping, signatures | BSD-3-Clause |
| `getrandom` | operating-system randomness | MIT OR Apache-2.0 |
| `zeroize`, `subtle` | wiping secrets, constant-time comparison | MIT OR Apache-2.0 / BSD-3-Clause |
| `rusqlite` + SQLite (bundled) | server file | MIT / public domain |
| `serde`, `serde_json`, `uuid`, `url`, `data-encoding`, `thiserror` | data handling | MIT OR Apache-2.0 / MIT |
| `unicode-normalization` (includes Unicode data) | NFC form of passwords | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `rustls`, `tokio-rustls`, `ring` | TLS with a pinned certificate; RS256 check of identity-provider tokens (`seamline-crypto`, feature `rs256`) | Apache-2.0 OR ISC OR MIT / ISC-style + OpenSSL notices (ring) |
| `rcgen` | the server's self-signed certificate | MIT OR Apache-2.0 |
| `axum`, `hyper`, `hyper-util`, `tower`, `tokio` | the server | MIT |
| `toml` | configuration file | MIT OR Apache-2.0 |
| `ureq` | HTTPS calls to identity providers, SMS gateways, GitHub | MIT OR Apache-2.0 |
| `zip`, `flate2` | the server's own update read from a version's archive | MIT / MIT OR Apache-2.0 |
| `if-addrs` | the server's own addresses | MIT OR BSD-3-Clause |
| Mullvad `windows-service` (Windows) | server as a Windows service | MIT OR Apache-2.0 |
| `russh` | SFTP copies | Apache-2.0 |
| `smb` (smb-rs) | copies to a network folder (SMB) | MIT |
| Devolutions `sspi` 0.23.1, copied in `vendor/sspi` | NTLM sign-in of `smb`; the copy only changes its `Cargo.toml` (rsa 0.10, picky 7.0.1 in place of their release candidates, RUSTSEC-2023-0071) and leaves out its examples and tests | MIT OR Apache-2.0 |
| `fs4` | free space of a disk | MIT OR Apache-2.0 |

## QNAP QDK (build tool)

The Seamline Server package for QNAP (`SeamlineServer_*.qpkg`) is assembled with QNAP's QDK
(https://github.com/qnap-dev/QDK, GNU GPL). QDK is not part of this repository; the package it
builds contains QDK's installer script (`qinstall.sh`, GPL) next to Seamline Server, as a
separate program. `packaging/qnap/` (configuration, start script) is Seamline's own.
