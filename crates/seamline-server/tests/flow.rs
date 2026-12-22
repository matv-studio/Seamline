//! The server driven by the real client over TLS on 127.0.0.1: joining with an invitation code,
//! signing in, sharing a space, pushing and pulling sealed rows, rights, verification codes,
//! revocation, re-encryption, the activity log and backups.

use seamline_crypto::{KeyPair, SigningKeyPair, SymmetricKey, seal, unwrap_key, wrap_key};
use seamline_net::{Client, NetError, Trust};
use seamline_proto::org::*;
use seamline_proto::{MemberId, SpaceId};
use seamline_server::App;
use std::path::PathBuf;
use std::sync::Arc;

struct Server {
    addr: String,
    dir: PathBuf,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    fn start(dir: PathBuf) -> Self {
        let app = App::open(&dir).unwrap();
        Self::start_app(app, dir)
    }

    fn start_app(app: Arc<App>, dir: PathBuf) -> Self {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let (atx, arx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                atx.send(l.local_addr().unwrap().to_string()).unwrap();
                seamline_server::serve(app, l, async {
                    let _ = rx.await;
                })
                .await
                .unwrap();
            });
        });
        Self {
            addr: arx.recv().unwrap(),
            dir,
            stop: Some(tx),
            thread: Some(thread),
        }
    }

    fn stop(mut self) -> PathBuf {
        let _ = self.stop.take().unwrap().send(());
        self.thread.take().unwrap().join().unwrap();
        self.dir.clone()
    }
}

struct Person {
    account: KeyPair,
    signing: SigningKeyPair,
    /// The organization's PIN given at sign-in (D-79).
    pin: Option<String>,
    member: MemberId,
    client: Client,
}

fn join(addr: &str, code: &str, name: &str, email: &str) -> Result<Person, NetError> {
    join_with(
        addr,
        code,
        name,
        email,
        KeyPair::generate().unwrap(),
        SigningKeyPair::generate().unwrap(),
    )
}

/// The same with a vault's keys (a vault joining again).
fn join_with(
    addr: &str,
    code: &str,
    name: &str,
    email: &str,
    account: KeyPair,
    signing: SigningKeyPair,
) -> Result<Person, NetError> {
    let inv = Invitation::parse(code).unwrap();
    let mut req = JoinRequest {
        token: inv.token.to_vec(),
        name: name.into(),
        email: email.into(),
        device: format!("PC-{name}"),
        account_public: account.public().0,
        verify_key: signing.verifying_key().0,
        signature: [0; 64],
        proof: vec![],
    };
    req.signature = signing.sign(JOIN_DOMAIN, &req.signed_bytes());
    let first = Client::new(addr, Trust::Prefix(inv.pin));
    let reply: JoinReply = first.call("/v1/join", &req)?;
    Ok(Person {
        account,
        signing,
        pin: None,
        member: reply.member,
        client: Client::new(addr, Trust::Pinned(vec![reply.org.cert])),
    })
}

impl Person {
    fn sign_in(&mut self, code: Option<String>) -> Result<SessionReply, NetError> {
        self.sign_in_with(code, None)
    }

    fn sign_in_with(
        &mut self,
        code: Option<String>,
        id_token: Option<String>,
    ) -> Result<SessionReply, NetError> {
        let c: Challenge = self.client.call("/v1/challenge", &())?;
        let r = self.client.send("POST", "/v1/hello", None);
        let cert = match r {
            Ok(r) => r.cert,
            Err(_) => [0; 32],
        };
        let sig = self
            .signing
            .sign(SIGN_IN_DOMAIN, &sign_in_message(&c.nonce, &cert));
        let reply: SessionReply = self.client.call(
            "/v1/session",
            &SessionRequest {
                member: self.member,
                nonce: c.nonce,
                signature: sig,
                device: "PC".into(),
                code,
                remembered: None,
                id_token,
                pin: self.pin.clone(),
                key: Some(self.account.public().0.to_vec()),
            },
        )?;
        self.client.token = Some(reply.token.clone());
        Ok(reply)
    }

    fn state(&self) -> State {
        self.client.get("/v1/state").unwrap()
    }
}

fn row(space: SpaceId, key: &SymmetricKey, id: &str, text: &str, changed: i64, gen_: u32) -> Row {
    Row {
        kind: "entry".into(),
        id: id.into(),
        space,
        sealed: seal(
            key,
            format!("cleis/entry/{id}/{space}").as_bytes(),
            text.as_bytes(),
        )
        .unwrap(),
        rev: 1,
        updated: 0,
        deleted: None,
        changed,
        key_gen: gen_,
    }
}

fn tempdir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("seamline-server-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn organization_flow() {
    let dir = tempdir().join("data");
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let srv = Server::start(dir.clone());

    // A code with a wrong pin is refused at the TLS level.
    let mut bad = Invitation::parse(&code).unwrap();
    bad.pin[0] ^= 1;
    let e = join(&srv.addr, &bad.code(), "Lea", "lea@example-studio.com")
        .err()
        .unwrap();
    assert!(matches!(e, NetError::Untrusted), "{e:?}");

    // What the code is for.
    let inv = Invitation::parse(&code).unwrap();
    let info: InviteInfo = Client::new(&srv.addr, Trust::Prefix(inv.pin))
        .call(
            "/v1/invite-info",
            &InviteLookup {
                token: inv.token.to_vec(),
            },
        )
        .unwrap();
    assert_eq!(
        (info.org.as_str(), info.name.as_str()),
        ("Example Studio", "")
    );

    // The first admin joins and sets the organization key.
    let mut lea = join(&srv.addr, &code, "Lea Martin", "lea@example-studio.com").unwrap();
    // The code is used up.
    assert!(join(&srv.addr, &code, "X", "x@example-studio.com").is_err());
    lea.sign_in(None).unwrap();
    let st = lea.state();
    assert_eq!(st.org.name, "Example Studio");
    assert_eq!(st.me.role, SUPER_ADMIN);
    assert!(st.org.org_public.is_none());
    let org = KeyPair::generate().unwrap();
    let org_secret = SymmetricKey::from_bytes(*org.secret_bytes());
    let _: PushReply = lea
        .client
        .call(
            "/v1/admin-keys",
            &AdminKeys {
                org_public: Some(org.public().0.to_vec()),
                wraps: vec![Wrap {
                    space: SpaceId(uuid::Uuid::nil()),
                    member: lea.member,
                    wrapped: wrap_key(&lea.account.public(), &org_secret, b"cleis/org-key")
                        .unwrap(),
                    key: None,
                }],
            },
        )
        .unwrap();
    let st = lea.state();
    assert!(st.org_key.is_some() && st.org.org_public.is_some());

    // A Standard space: key wrapped to Lea and to the organization key.
    let general = SpaceId::new();
    let k1 = SymmetricKey::generate().unwrap();
    let _: PushReply = lea
        .client
        .call(
            "/v1/spaces",
            &NewSpace {
                id: general,
                sealed: seal(&k1, b"space", b"General").unwrap(),
                mode: SpaceMode::Standard,
                reserved: false,
                wrapped: wrap_key(&lea.account.public(), &k1, general.0.as_bytes()).unwrap(),
                org_wrapped: Some(wrap_key(&org.public(), &k1, general.0.as_bytes()).unwrap()),
                recovery_wrapped: None,
                only: None,
            },
        )
        .unwrap();
    let r: PushReply = lea
        .client
        .call(
            "/v1/push",
            &Changes {
                rows: vec![row(general, &k1, "a", "Figma", 1000, 1)],
                purged: vec![],
                seq: 0,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(r.refused.is_empty());

    // Lea invites Hugo as Read only in General.
    let inv: InviteReply = lea
        .client
        .call(
            "/v1/invites",
            &NewInvite {
                name: "Hugo Bernard".into(),
                email: "hugo@example-studio.com".into(),
                role: "read_only".into(),
                spaces: vec![general],
                address: String::new(),
                secret: None,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(lea.state().invites.len(), 1);
    let mut hugo = join(&srv.addr, &inv.code, "", "").unwrap();
    hugo.sign_in(None).unwrap();
    let st = hugo.state();
    assert_eq!(st.me.name, "Hugo Bernard");
    assert!(
        st.spaces[0].wrapped.is_none(),
        "no key until someone wraps it"
    );
    // Hugo cannot manage.
    let e = hugo
        .client
        .call::<_, InviteReply>(
            "/v1/invites",
            &NewInvite {
                name: String::new(),
                email: "x@example-studio.com".into(),
                role: "member".into(),
                spaces: vec![],
                address: String::new(),
                secret: None,
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(e.code(), Some("forbidden"));

    // Lea's app wraps the key for the pending member.
    let st = lea.state();
    assert_eq!(st.pending.len(), 1);
    let p = &st.pending[0];
    let _: PushReply = lea
        .client
        .call(
            "/v1/grants",
            &Grants {
                wraps: vec![Wrap {
                    space: p.space,
                    member: p.member,
                    wrapped: wrap_key(
                        &seamline_crypto::PublicKey(p.account_public),
                        &k1,
                        general.0.as_bytes(),
                    )
                    .unwrap(),
                    key: None,
                }],
            },
        )
        .unwrap();
    let st = hugo.state();
    let hk = unwrap_key(
        &hugo.account,
        st.spaces[0].wrapped.as_ref().unwrap(),
        general.0.as_bytes(),
    )
    .unwrap();
    assert_eq!(hk, k1);
    let ch: Changes = hugo
        .client
        .call(
            "/v1/pull",
            &Pull {
                since: 0,
                full: vec![],
                full_after: None,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(ch.rows.len(), 1);
    // Read only: writes are refused.
    let r: PushReply = hugo
        .client
        .call(
            "/v1/push",
            &Changes {
                rows: vec![row(general, &k1, "b", "Slack", 2000, 1)],
                purged: vec![],
                seq: 0,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(r.refused.len(), 1);

    // Promoted to Member: Hugo writes; an older copy from Lea is refused, a newer one kept.
    let _: MemberView = lea
        .client
        .call(
            "/v1/members",
            &MemberChange {
                member: hugo.member,
                role: Some("member".into()),
                ..Default::default()
            },
        )
        .unwrap();
    hugo.sign_in(None).unwrap();
    let r: PushReply = hugo
        .client
        .call(
            "/v1/push",
            &Changes {
                rows: vec![row(general, &k1, "a", "Figma 2", 3000, 1)],
                purged: vec![],
                seq: 0,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(r.refused.is_empty());
    let r: PushReply = lea
        .client
        .call(
            "/v1/push",
            &Changes {
                rows: vec![row(general, &k1, "a", "Figma old", 2500, 1)],
                purged: vec![],
                seq: 0,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(r.refused.len(), 1);
    let v: VersionList = lea
        .client
        .call(
            "/v1/versions",
            &Versions {
                kind: "entry".into(),
                id: "a".into(),
            },
        )
        .unwrap();
    assert_eq!(v.rows.len(), 1);
    let ch: Changes = lea
        .client
        .call(
            "/v1/pull",
            &Pull {
                since: 1,
                full: vec![],
                full_after: None,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(ch.rows.len(), 1);
    assert_eq!(ch.rows[0].changed, 3000);

    // Per member (04/12/2026): required of Hugo only once he is ticked.
    let mut policy = lea.state().policy;
    policy.code_per_member = true;
    let _: Policy = lea.client.call("/v1/policy", &policy).unwrap();
    assert!(!hugo.sign_in(None).unwrap().setup_code);
    policy.code_for.insert(hugo.state().me.id);
    let _: Policy = lea.client.call("/v1/policy", &policy).unwrap();
    assert!(hugo.sign_in(None).unwrap().setup_code);
    assert!(!lea.sign_in(None).unwrap().setup_code, "not Lea");
    policy.code_per_member = false;
    policy.code_for.clear();

    // Policy: verification code required. Hugo gets a set-up-only session until he sets it.
    policy.code_required = true;
    policy.detail = LogDetail::Everything;
    let _: Policy = lea.client.call("/v1/policy", &policy).unwrap();
    let s = hugo.sign_in(None).unwrap();
    assert!(s.setup_code);
    let e = hugo
        .client
        .call::<_, Changes>(
            "/v1/pull",
            &Pull {
                since: 0,
                full: vec![],
                full_after: None,
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(e.code(), Some("setup_code"));
    let setup: CodeSetup = hugo.client.call("/v1/me/code", &()).unwrap();
    let totp = seamline_proto::totp::Totp::from_base32(&setup.secret).unwrap();
    let now = seamline_proto::now();
    let _: SessionReply = hugo
        .client
        .call(
            "/v1/me/code/confirm",
            &CodeCheck {
                code: totp.code_at(now),
            },
        )
        .unwrap();
    let _: Changes = hugo
        .client
        .call(
            "/v1/pull",
            &Pull {
                since: 0,
                full: vec![],
                full_after: None,
                ..Default::default()
            },
        )
        .unwrap();
    // Next sign-in asks for the code; the code just used is refused (replay).
    assert_eq!(
        hugo.sign_in(None).unwrap_err().code(),
        Some("code_required")
    );
    assert_eq!(
        hugo.sign_in(Some(totp.code_at(now))).unwrap_err().code(),
        Some("wrong_code")
    );
    let ok = hugo.sign_in(Some(totp.code_at(now + 30)));
    assert!(ok.is_ok(), "{ok:?}");
    policy.code_required = false;
    let _: Policy = lea.client.call("/v1/policy", &policy).unwrap();

    // Reported events and exports.
    let _: PushReply = hugo
        .client
        .call(
            "/v1/log",
            &Report {
                action: Action::Copied,
                space: Some(general),
                item: Some("entry/a".into()),
                detail: Some(
                    seamline_crypto::seal_to(
                        &org.public(),
                        DETAIL_CONTEXT,
                        b"{\"item\":\"Figma\"}",
                    )
                    .unwrap(),
                ),
            },
        )
        .unwrap();
    let e = hugo
        .client
        .call::<_, PushReply>(
            "/v1/log",
            &Report {
                action: Action::Exported,
                space: Some(general),
                item: None,
                detail: None,
            },
        )
        .unwrap_err();
    assert_eq!(e.code(), Some("forbidden"));
    let page: LogPage = lea
        .client
        .call(
            "/v1/log/query",
            &LogQuery {
                action: Some(Action::Copied),
                limit: 50,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(page.events.len(), 1);
    let detail = seamline_crypto::open_from(
        &org,
        DETAIL_CONTEXT,
        page.events[0].detail.as_ref().unwrap(),
    )
    .unwrap();
    assert_eq!(&detail[..], b"{\"item\":\"Figma\"}");
    let integrity: Integrity = lea.client.call("/v1/log/verify", &()).unwrap();
    assert!(integrity.intact, "{integrity:?}");
    assert!(integrity.checked >= 8);

    // Super Admin (D-60): Lea makes Hugo Admin; an Admin cannot change admins or roles; the
    // Super Admin role is handed to Hugo and back; the last Super Admin cannot step down.
    let change = |m: MemberId, role: &str| MemberChange {
        member: m,
        role: Some(role.into()),
        ..Default::default()
    };
    let _: MemberView = lea
        .client
        .call("/v1/members", &change(hugo.member, ADMIN))
        .unwrap();
    let e = hugo
        .client
        .call::<_, MemberView>("/v1/members", &change(lea.member, "member"))
        .unwrap_err();
    assert_eq!(e.code(), Some("forbidden"));
    let e = hugo
        .client
        .call::<_, Vec<Role>>("/v1/roles", &Role::defaults())
        .unwrap_err();
    assert_eq!(e.code(), Some("forbidden"));

    // Reserved space (D-61): Lea's "Accounting" is hidden from Hugo, an Admin, who can neither
    // join it, rename it nor delete it. A Standard space cannot be reserved as it is.
    let acc = SpaceId::new();
    let k_acc = SymmetricKey::generate().unwrap();
    let e = hugo
        .client
        .call::<_, PushReply>(
            "/v1/spaces",
            &NewSpace {
                id: SpaceId::new(),
                sealed: vec![1],
                mode: SpaceMode::EndToEnd,
                reserved: true,
                wrapped: vec![1],
                org_wrapped: None,
                recovery_wrapped: None,
                only: None,
            },
        )
        .unwrap_err();
    assert_eq!(e.code(), Some("forbidden"), "only a Super Admin reserves");
    let _: PushReply = lea
        .client
        .call(
            "/v1/spaces",
            &NewSpace {
                id: acc,
                sealed: seal(&k_acc, b"space", b"Accounting").unwrap(),
                mode: SpaceMode::EndToEnd,
                reserved: true,
                wrapped: wrap_key(&lea.account.public(), &k_acc, acc.0.as_bytes()).unwrap(),
                org_wrapped: None,
                recovery_wrapped: None,
                only: None,
            },
        )
        .unwrap();
    assert!(lea.state().spaces.iter().any(|s| s.id == acc && s.reserved));
    assert!(
        hugo.state().spaces.iter().all(|s| s.id != acc),
        "hidden from an Admin"
    );
    let e = hugo
        .client
        .call::<_, MemberView>(
            "/v1/members",
            &MemberChange {
                member: hugo.member,
                spaces: Some(vec![general, acc]),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(e.code(), Some("forbidden"));
    for (path, body) in [
        ("/v1/spaces/delete", serde_json::json!({ "id": acc.0 })),
        (
            "/v1/spaces/reserve",
            serde_json::json!({ "id": acc.0, "reserved": false }),
        ),
    ] {
        let e = hugo.client.call::<_, PushReply>(path, &body).unwrap_err();
        assert_eq!(e.code(), Some("forbidden"), "{path}");
    }
    let e = lea
        .client
        .call::<_, PushReply>(
            "/v1/spaces/reserve",
            &Reserve {
                id: general,
                reserved: true,
            },
        )
        .unwrap_err();
    assert_eq!(e.code(), Some("bad_request"));
    // Lea gives Hugo the space herself: allowed, and marked as hers.
    let _: MemberView = lea
        .client
        .call(
            "/v1/members",
            &MemberChange {
                member: hugo.member,
                spaces: Some(vec![general, acc]),
                ..Default::default()
            },
        )
        .unwrap();
    let p = lea
        .state()
        .pending
        .into_iter()
        .find(|p| p.space == acc)
        .unwrap();
    assert_eq!(p.granted_by, Some(lea.member));
    // Given by a Super Admin, the space shows for Hugo; leaving it still needs one.
    assert!(hugo.state().spaces.iter().any(|s| s.id == acc));
    let e = hugo
        .client
        .call::<_, MemberView>(
            "/v1/members",
            &MemberChange {
                member: hugo.member,
                spaces: Some(vec![general]),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(e.code(), Some("forbidden"));
    let e = lea
        .client
        .call::<_, MemberView>("/v1/members", &change(lea.member, ADMIN))
        .unwrap_err();
    assert_eq!(e.code(), Some("bad_request"), "last Super Admin");
    let _: MemberView = lea
        .client
        .call("/v1/members/transfer", &IdOnly { id: hugo.member.0 })
        .unwrap();
    let st = lea.state();
    assert_eq!(st.me.role, ADMIN);
    assert_eq!(
        st.members
            .iter()
            .find(|m| m.id == hugo.member)
            .unwrap()
            .role,
        SUPER_ADMIN
    );
    let _: MemberView = hugo
        .client
        .call("/v1/members/transfer", &IdOnly { id: lea.member.0 })
        .unwrap();
    assert_eq!(lea.state().me.role, SUPER_ADMIN);

    // Profile, devices, renaming and deleting a space (D-60).
    let me: MemberView = lea
        .client
        .call(
            "/v1/me",
            &ProfileChange {
                name: "Léa Martin".into(),
                email: "lea@example-studio.com".into(),
                photo: Some("data:image/jpeg;base64,/9j/AA==".into()),
            },
        )
        .unwrap();
    assert_eq!(me.name, "Léa Martin");
    assert_eq!(me.photo.as_deref(), Some("data:image/jpeg;base64,/9j/AA=="));
    // 09/12/2026: an administrator corrects a member's name; an empty one is refused.
    let renamed: MemberView = lea
        .client
        .call(
            "/v1/members",
            &MemberChange {
                member: me.id,
                name: Some("Lea Martin".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(renamed.name, "Lea Martin");
    assert!(
        lea.client
            .call::<_, MemberView>(
                "/v1/members",
                &MemberChange {
                    member: me.id,
                    name: Some("  ".into()),
                    ..Default::default()
                },
            )
            .is_err()
    );
    // D-101: an older app sends no photo: kept; too large or not a picture: refused; "": gone.
    let me: MemberView = lea
        .client
        .call(
            "/v1/me",
            &ProfileChange {
                name: "Léa Martin".into(),
                email: "lea@example-studio.com".into(),
                photo: None,
            },
        )
        .unwrap();
    assert!(me.photo.is_some());
    // The e-mail is optional: none sent, the member keeps the one the organization has.
    let me: MemberView = lea
        .client
        .call(
            "/v1/me",
            &ProfileChange {
                name: "Léa M.".into(),
                email: String::new(),
                photo: None,
            },
        )
        .unwrap();
    assert_eq!(me.name, "Léa M.");
    assert_eq!(me.email, "lea@example-studio.com");
    for bad in [
        "https://example-studio.com/a.png".to_owned(),
        format!("data:image/png;base64,{}", "A".repeat(PHOTO_MAX)),
    ] {
        assert!(
            lea.client
                .call::<_, MemberView>(
                    "/v1/me",
                    &ProfileChange {
                        name: "Léa Martin".into(),
                        email: "lea@example-studio.com".into(),
                        photo: Some(bad),
                    },
                )
                .is_err()
        );
    }
    let me: MemberView = lea
        .client
        .call(
            "/v1/me",
            &ProfileChange {
                name: "Léa Martin".into(),
                email: "lea@example-studio.com".into(),
                photo: Some(String::new()),
            },
        )
        .unwrap();
    assert!(me.photo.is_none());
    let devs: Vec<DeviceView> = hugo.client.call("/v1/me/devices", &()).unwrap();
    assert!(devs.iter().any(|d| d.current && d.device == "PC"));
    assert!(
        devs.iter().any(|d| d.remembered_until.is_some()),
        "{devs:?}"
    );
    let _: PushReply = lea
        .client
        .call(
            "/v1/spaces/update",
            &SpaceUpdate {
                id: general,
                sealed: seal(&k1, b"space", b"General 2").unwrap(),
            },
        )
        .unwrap();
    let tmp = SpaceId::new();
    let _: PushReply = lea
        .client
        .call(
            "/v1/spaces",
            &NewSpace {
                id: tmp,
                sealed: vec![1],
                mode: SpaceMode::EndToEnd,
                reserved: false,
                wrapped: wrap_key(&lea.account.public(), &k1, tmp.0.as_bytes()).unwrap(),
                org_wrapped: None,
                recovery_wrapped: None,
                only: None,
            },
        )
        .unwrap();
    let _: PushReply = lea
        .client
        .call("/v1/spaces/delete", &IdOnly { id: tmp.0 })
        .unwrap();
    assert!(lea.state().spaces.iter().all(|s| s.id != tmp));
    let _: PushReply = hugo
        .client
        .call(
            "/v1/me/devices/sign-out",
            &DeviceRef {
                device: "PC".into(),
            },
        )
        .unwrap();
    assert_eq!(
        hugo.client.get::<State>("/v1/state").unwrap_err().code(),
        Some("unauthorized")
    );
    hugo.sign_in(Some(totp.code_at(now + 30))).ok();

    // Hugo is revoked: his session ends, General is marked for re-encryption.
    let _: PushReply = lea
        .client
        .call("/v1/members/revoke", &IdOnly { id: hugo.member.0 })
        .unwrap();
    assert_eq!(
        hugo.client.get::<State>("/v1/state").unwrap_err().code(),
        Some("unauthorized")
    );
    assert_eq!(hugo.sign_in(None).unwrap_err().code(), Some("revoked"));
    let st = lea.state();
    assert!(st.spaces[0].needs_rekey);
    assert_eq!(st.members.len(), 1);

    // Re-encryption: every row under a new key, generation 2; old-key writes refused after.
    let k2 = SymmetricKey::generate().unwrap();
    let ch: Changes = lea
        .client
        .call(
            "/v1/pull",
            &Pull {
                since: 0,
                full: vec![general],
                full_after: None,
                ..Default::default()
            },
        )
        .unwrap();
    let rows: Vec<Row> = ch
        .rows
        .iter()
        .map(|r| row(general, &k2, &r.id, "re-sealed", r.changed, 2))
        .collect();
    let _: PushReply = lea
        .client
        .call(
            "/v1/spaces/rekey",
            &Rekey {
                space: general,
                key_gen: 2,
                sealed: seal(&k2, b"space", b"General").unwrap(),
                mode: SpaceMode::EndToEnd,
                wraps: vec![Wrap {
                    space: general,
                    member: lea.member,
                    wrapped: wrap_key(&lea.account.public(), &k2, general.0.as_bytes()).unwrap(),
                    key: None,
                }],
                org_wrapped: None,
                recovery_wrapped: None,
                rows,
                staged: false,
            },
        )
        .unwrap();
    let st = lea.state();
    assert!(!st.spaces[0].needs_rekey);
    assert_eq!(st.spaces[0].key_gen, 2);
    assert_eq!(st.spaces[0].mode, SpaceMode::EndToEnd);
    let r: PushReply = lea
        .client
        .call(
            "/v1/push",
            &Changes {
                rows: vec![row(general, &k1, "c", "old key", 9000, 1)],
                purged: vec![],
                seq: 0,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(r.refused.len(), 1);
    // Erase for good.
    let _: PushReply = lea
        .client
        .call(
            "/v1/push",
            &Changes {
                rows: vec![],
                purged: vec![("entry".into(), "a".into())],
                seq: 0,
                ..Default::default()
            },
        )
        .unwrap();
    let ch: Changes = lea
        .client
        .call(
            "/v1/pull",
            &Pull {
                since: st.seq,
                full: vec![],
                full_after: None,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(ch.purged, vec![("entry".to_owned(), "a".to_owned())]);

    // Backup and restore of the server file.
    let backup = lea.client.send("GET", "/v1/backup", None).unwrap();
    assert_eq!(backup.status, 200);
    assert!(backup.body.starts_with(b"SQLite format 3"));
    let mut admin_rest = lea.client.clone();
    admin_rest.timeout = std::time::Duration::from_secs(30);
    let r = admin_rest
        .send("POST", "/v1/restore", Some(&backup.body))
        .unwrap();
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    lea.sign_in(None).unwrap();
    assert_eq!(lea.state().spaces[0].key_gen, 2);
    // S-20: the same as files, read and sent as they go; more than 256 MiB is read whole (then
    // refused here, being nothing), and nothing is left on the server's disk.
    admin_rest.token = lea.client.token.clone();
    let mut copy = vec![];
    let n = admin_rest.download("/v1/backup", &mut copy).unwrap();
    assert_eq!(n as usize, copy.len());
    assert!(copy.starts_with(b"SQLite format 3"));
    let r = admin_rest
        .upload("/v1/restore", &mut &copy[..], copy.len() as u64)
        .unwrap();
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    lea.sign_in(None).unwrap();
    admin_rest.token = lea.client.token.clone();
    let big = 260u64 << 20;
    let r = admin_rest
        .upload("/v1/restore", &mut std::io::repeat(1), big)
        .unwrap();
    assert_ne!(r.status, 413);
    assert!(r.status >= 400);
    let left: Vec<_> = std::fs::read_dir(&srv.dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("restore-") || n.starts_with("snapshot-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    let e = admin_rest.download("/v1/none", &mut vec![]).unwrap_err();
    assert!(matches!(e, NetError::Api(404, _)), "{e}");
    // Audit S-18: a copy whose activity log was changed is refused.
    let tampered = {
        let f = tempdir().join("copy.db");
        std::fs::write(&f, &backup.body).unwrap();
        let c = seamline_server::db::open(&f).unwrap();
        c.execute_batch(
            "DELETE FROM log WHERE seq = (SELECT min(seq) + 1 FROM log);
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
        drop(c);
        std::fs::read(&f).unwrap()
    };
    let r = admin_rest
        .send("POST", "/v1/restore", Some(&tampered))
        .unwrap();
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
    lea.sign_in(None).unwrap();

    // Key rotation: announced, then in use after the switch; apps that stored both still connect.
    let info: OrgInfo = lea.client.call("/v1/rotate", &()).unwrap();
    let next: [u8; 32] = info.next_cert.unwrap().try_into().unwrap();
    let dir = srv.stop();
    {
        let conn = seamline_server::db::open(&dir.join(seamline_server::DB_FILE)).unwrap();
        let c = seamline_server::db::meta_get(&conn, "next_cert")
            .unwrap()
            .unwrap();
        let k = seamline_server::db::meta_get(&conn, "next_cert_key")
            .unwrap()
            .unwrap();
        seamline_server::finish_rotation(&conn, &c, &k).unwrap();
    }
    let srv = Server::start(dir);
    let mut lea2 = Client::new(&srv.addr, Trust::Pinned(vec![info.cert]));
    assert!(matches!(
        lea2.get::<Hello>("/v1/hello"),
        Err(NetError::Untrusted)
    ));
    lea2.trust = Trust::Pinned(vec![info.cert, next]);
    lea.client = lea2;
    lea.sign_in(None).unwrap();
    assert!(lea.state().org.next_cert.is_none());
    srv.stop();
}

fn token(n: usize) -> String {
    include_str!("fixtures/oidc-tokens.txt")
        .lines()
        .find_map(|l| l.strip_prefix(&format!("T{n} ")))
        .unwrap()
        .to_owned()
}

/// Second steps by SMS and an identity provider (D-64), codes kept by the server instead of
/// being sent, the provider's keys given beforehand. E-mail retired (D-195): an `[smtp]` section
/// left in the file is ignored, nothing is mailed.
#[test]
fn second_steps() {
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    std::fs::write(
        dir.join("seamline-server.toml"),
        r#"
[smtp]
host = "smtp.example-studio.com"
from = "Cleis <vault@example-studio.com>"
[sms]
url = "https://sms.example-gateway.com/send"
body = "{to} {code}"
[[oidc]]
name = "google"
issuer = "https://idp.example-idp.com"
client_id = "cleis-test"
domains = ["example-studio.com"]
# The fixed test tokens were issued on 25/11/2026.
max_token_age = 3_000_000_000
"#,
    )
    .unwrap();
    let app = App::open(&dir).unwrap();
    app.capture_codes();
    app.keys.put(
        "https://idp.example-idp.com",
        vec![seamline_server::oidc::Jwk {
            kid: "k1".into(),
            kty: "RSA".into(),
            n: "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ".into(),
            e: "AQAB".into(),
        }],
    );
    let srv = Server::start_app(app.clone(), dir);
    let mut lea = join(&srv.addr, &code, "Lea Martin", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let st = lea.state();
    assert_eq!(st.methods.len(), 3);
    assert!(!st.methods.contains(&Method::Email));
    assert_eq!(st.providers[0].method, Method::Google);

    // No invitation goes by e-mail any more, nor on Resend (D-195).
    let inv: InviteReply = lea
        .client
        .call(
            "/v1/invites",
            &NewInvite {
                name: "Noa".into(),
                email: "noa@example-studio.com".into(),
                role: "member".into(),
                spaces: vec![],
                address: "vault.example-studio.lan:8443".into(),
                secret: None,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!inv.emailed && !inv.code.is_empty());
    let again: InviteReply = lea
        .client
        .call(
            "/v1/invites/renew",
            &RenewInvite {
                id: inv.id,
                address: "vault.example-studio.lan:8443".into(),
                secret: None,
            },
        )
        .unwrap();
    assert!(!again.emailed);
    assert!(app.sent_codes().is_empty());

    // Not allowed by the policy yet.
    let start = |m: Method, target: &str| CodeStart {
        method: m,
        target: target.into(),
    };
    let e = lea
        .client
        .call::<_, CodeSetup>("/v1/me/code", &start(Method::Sms, "+33 6 99 00 00 12"))
        .unwrap_err();
    assert_eq!(e.code(), Some("forbidden"));
    let hello: Hello = lea.client.get("/v1/hello").unwrap();
    assert_eq!(hello.methods, vec![Method::AuthenticatorApp]);
    let mut policy = st.policy;
    policy.methods = Method::ALL.into_iter().collect();
    let _: Policy = lea.client.call("/v1/policy", &policy).unwrap();
    let hello: Hello = lea.client.get("/v1/hello").unwrap();
    assert_eq!(hello.methods.len(), 3);
    let last = || app.sent_codes().last().cloned().unwrap();
    // E-mail is refused even by a policy that names it.
    policy.methods.insert(Method::Email);
    let _: Policy = lea.client.call("/v1/policy", &policy).unwrap();
    assert!(
        lea.client
            .call::<_, CodeSetup>("/v1/me/code", &start(Method::Email, ""))
            .is_err()
    );

    // SMS.
    let e = lea
        .client
        .call::<_, CodeSetup>("/v1/me/code", &start(Method::Sms, "12"))
        .unwrap_err();
    assert_eq!(e.code(), Some("bad_request"));
    let setup: CodeSetup = lea
        .client
        .call("/v1/me/code", &start(Method::Sms, "+33 6 99 00 00 12"))
        .unwrap();
    assert_eq!(setup.sent_to, "•••• 00 12");
    let _: SessionReply = lea
        .client
        .call("/v1/me/code/confirm", &CodeCheck { code: last().code })
        .unwrap();
    assert_eq!(lea.sign_in(None).unwrap_err().code(), Some("code_sent"));
    assert_eq!(
        last().to,
        seamline_server::delivery::To::Phone("+33699000012".into())
    );
    let n = app.sent_codes().len();
    assert_eq!(lea.sign_in(None).unwrap_err().code(), Some("code_sent"));
    assert_eq!(
        app.sent_codes().len(),
        n,
        "no second message within a minute"
    );
    let c = last().code;
    let wrong = if c == "000000" { "111111" } else { "000000" };
    assert_eq!(
        lea.sign_in(Some(wrong.into())).unwrap_err().code(),
        Some("wrong_code")
    );
    lea.sign_in(Some(c.clone())).unwrap();
    assert_eq!(lea.sign_in(Some(c)).unwrap_err().code(), Some("wrong_code"));

    // Google: bound at set-up, each token used once, another account refused.
    let setup: CodeSetup = lea
        .client
        .call("/v1/me/code", &start(Method::Google, &token(1)))
        .unwrap();
    assert!(setup.done);
    assert_eq!(lea.state().me.factor, Some(Method::Google));
    assert_eq!(
        lea.sign_in(None).unwrap_err().code(),
        Some("identity_google")
    );
    assert_eq!(
        lea.sign_in_with(None, Some(token(1))).unwrap_err().code(),
        Some("wrong_code"),
        "token used at set-up"
    );
    lea.sign_in_with(None, Some(token(2))).unwrap();
    assert_eq!(
        lea.sign_in_with(None, Some(token(2))).unwrap_err().code(),
        Some("wrong_code")
    );
    assert_eq!(
        lea.sign_in_with(None, Some(token(3))).unwrap_err().code(),
        Some("wrong_code"),
        "other domain"
    );
    srv.stop();
}

/// D-67 and audit S-1: what an Admin may do alone, what a Super Admin delegates.
#[test]
fn admin_delegations() {
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let srv = Server::start(dir);
    let mut lea = join(&srv.addr, &code, "Lea", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let inv = |p: &Person, email: &str, role: &str| -> Result<InviteReply, NetError> {
        p.client.call(
            "/v1/invites",
            &NewInvite {
                name: "X".into(),
                email: email.into(),
                role: role.into(),
                spaces: vec![],
                address: String::new(),
                secret: None,
                ..Default::default()
            },
        )
    };
    let tom_code = inv(&lea, "tom@example-studio.com", ADMIN).unwrap();
    let mut tom = join(&srv.addr, &tom_code.code, "", "").unwrap();
    tom.sign_in(None).unwrap();

    // S-1: a Super Admin's invitation for an admin is neither seen, renewed nor revoked by an
    // Admin.
    let noa = inv(&lea, "noa@example-studio.com", SUPER_ADMIN).unwrap();
    assert!(!tom.state().invites.iter().any(|i| i.id == noa.id));
    let r: Result<InviteReply, NetError> =
        tom.client.call("/v1/invites/renew", &IdOnly { id: noa.id });
    assert_eq!(r.unwrap_err().code(), Some("forbidden"));
    let r: Result<PushReply, NetError> = tom
        .client
        .call("/v1/invites/revoke", &IdOnly { id: noa.id });
    assert_eq!(r.unwrap_err().code(), Some("forbidden"));
    let plain = inv(&tom, "sam@example-studio.com", "member").unwrap();
    let _: InviteReply = tom
        .client
        .call("/v1/invites/renew", &IdOnly { id: plain.id })
        .unwrap();

    // Not delegated: backups, keys, sign-in and log rules.
    let b = tom.client.send("GET", "/v1/backup", None).unwrap();
    assert_eq!(b.status, 403);
    let r: Result<OrgInfo, NetError> = tom.client.call("/v1/rotate", &());
    assert_eq!(r.unwrap_err().code(), Some("forbidden"));
    let mut p = tom.state().policy;
    p.record_activity = false;
    let r: Result<Policy, NetError> = tom.client.call("/v1/policy", &p);
    assert_eq!(r.unwrap_err().code(), Some("forbidden"));
    // The rest of the policy stays his.
    let mut p = tom.state().policy;
    p.min_length = 16;
    let _: Policy = tom.client.call("/v1/policy", &p).unwrap();
    // The Admin cannot delegate to himself.
    let mut roles = tom.state().roles;
    roles[1].perms.insert(Perm::Backups);
    let r: Result<Vec<Role>, NetError> = tom.client.call("/v1/roles", &roles);
    assert!(r.is_err());

    // Lea delegates backups and rules, takes the log back.
    let mut roles = lea.state().roles;
    roles[1].perms.insert(Perm::Backups);
    roles[1].perms.insert(Perm::Rules);
    roles[1].perms.remove(&Perm::Audit);
    let _: Vec<Role> = lea.client.call("/v1/roles", &roles).unwrap();
    let b = tom.client.send("GET", "/v1/backup", None).unwrap();
    assert_eq!(b.status, 200);
    let mut p = tom.state().policy;
    p.record_activity = false;
    let _: Policy = tom.client.call("/v1/policy", &p).unwrap();
    let r: Result<LogPage, NetError> = tom.client.call(
        "/v1/log/query",
        &LogQuery {
            member: None,
            action: None,
            space: None,
            after: None,
            before: None,
            limit: 10,
        },
    );
    assert_eq!(r.unwrap_err().code(), Some("forbidden"));
    srv.stop();
}

/// D-79: the organization's PIN. Set by an admin, asked of the others at sign-in and again
/// once "Ask again after" has passed; wrong PINs lock the member out until an admin unlocks.
#[test]
fn organization_pin() {
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let app = App::open(&dir).unwrap();
    let srv = Server::start_app(app.clone(), dir);
    let mut lea = join(&srv.addr, &code, "Lea", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let noa_code: InviteReply = lea
        .client
        .call(
            "/v1/invites",
            &NewInvite {
                name: "Noa".into(),
                email: "noa@example-studio.com".into(),
                role: "member".into(),
                spaces: vec![],
                address: String::new(),
                secret: None,
                ..Default::default()
            },
        )
        .unwrap();
    let mut noa = join(&srv.addr, &noa_code.code, "Noa", "noa@example-studio.com").unwrap();

    let mut p = lea.state().policy;
    p.access = AccessRule {
        on: true,
        with: AccessWith::Pin,
        length: 4,
        again_hours: 8,
        again_secs: None,
        idle_mins: None,
        tries: 3,
        ..Default::default()
    };
    let _: Policy = lea.client.call("/v1/policy", &p).unwrap();
    // Only a digest comes (D-98); an unreadable one is refused.
    let r: Result<PushReply, NetError> = lea.client.call(
        "/v1/policy/access",
        &AccessSecret {
            salt: "00".into(),
            hash: "zz".into(),
            params: seamline_crypto::KdfParams::default(),
        },
    );
    assert_eq!(r.unwrap_err().code(), Some("bad_request"));
    let _: PushReply = lea
        .client
        .call(
            "/v1/policy/access",
            &seamline_server::new_access_secret("4821").unwrap(),
        )
        .unwrap();
    // The admin who set it goes on; the member is asked it.
    lea.state();
    // The refusal names the PIN's length: the app shows that many boxes.
    match noa.sign_in(None).unwrap_err() {
        NetError::Api(_, a) => {
            assert_eq!((a.error.as_str(), a.pin_length), ("pin_required", Some(4)))
        }
        e => panic!("{e}"),
    }
    noa.pin = Some("0000".into());
    let e = noa.sign_in(None).unwrap_err();
    assert_eq!(e.code(), Some("wrong_pin"));
    noa.pin = Some("4821".into());
    noa.sign_in(None).unwrap();
    noa.state();

    // "Ask again after" passed on this device: the session asks the PIN again.
    {
        let conn = app.db.lock().unwrap();
        conn.execute(
            "UPDATE pin_ok SET expires = 0 WHERE member = ?1",
            [noa.member.to_string()],
        )
        .unwrap();
    }
    let r: Result<State, NetError> = noa.client.get("/v1/state");
    assert_eq!(r.unwrap_err().code(), Some("pin_required"));

    // Three wrong PINs in a row: locked out, even with the right one.
    noa.pin = Some("1111".into());
    assert_eq!(noa.sign_in(None).unwrap_err().code(), Some("wrong_pin"));
    assert_eq!(noa.sign_in(None).unwrap_err().code(), Some("wrong_pin"));
    assert_eq!(noa.sign_in(None).unwrap_err().code(), Some("pin_locked"));
    noa.pin = Some("4821".into());
    assert_eq!(noa.sign_in(None).unwrap_err().code(), Some("pin_locked"));
    let st = lea.state();
    assert!(
        st.members
            .iter()
            .find(|m| m.id == noa.member)
            .unwrap()
            .pin_locked
    );
    // An admin unlocks.
    let _: PushReply = lea
        .client
        .call("/v1/members/reset-pin", &IdOnly { id: noa.member.0 })
        .unwrap();
    noa.sign_in(None).unwrap();
    assert!(
        !lea.state()
            .members
            .iter()
            .find(|m| m.id == noa.member)
            .unwrap()
            .pin_locked
    );
    // The admin's unlock is dated for the computers of a shared folder (D-98).
    assert!(
        lea.state()
            .members
            .iter()
            .find(|m| m.id == noa.member)
            .unwrap()
            .pin_reset
            .is_some()
    );
    // Typed again after inactivity (D-98): checked even before "Ask again after", and counted.
    let r: Result<PushReply, NetError> = noa.client.call(
        "/v1/access/check",
        &AccessCheck {
            secret: "9999".into(),
        },
    );
    assert_eq!(r.unwrap_err().code(), Some("wrong_pin"));
    let _: PushReply = noa
        .client
        .call(
            "/v1/access/check",
            &AccessCheck {
                secret: "4821".into(),
            },
        )
        .unwrap();
    // A member cannot change it.
    let r: Result<PushReply, NetError> = noa.client.call(
        "/v1/policy/access",
        &seamline_server::new_access_secret("1234").unwrap(),
    );
    assert_eq!(r.unwrap_err().code(), Some("forbidden"));
    // A password in place of the PIN (D-98): the old PIN no longer counts, the refusal says a
    // password is asked.
    p.access.with = AccessWith::Password;
    let _: Policy = lea.client.call("/v1/policy", &p).unwrap();
    assert!(!lea.state().pin_set);
    let _: PushReply = lea
        .client
        .call(
            "/v1/policy/access",
            &seamline_server::new_access_secret("a long organization password").unwrap(),
        )
        .unwrap();
    noa.pin = None;
    match noa.sign_in(None).unwrap_err() {
        NetError::Api(_, a) => {
            assert_eq!(a.error, "pin_required");
            assert!(a.password && a.pin_length.is_none());
        }
        e => panic!("{e}"),
    }
    noa.pin = Some("a long organization password".into());
    noa.sign_in(None).unwrap();
    // Windows Hello: checked by the member's computer, the server asks nothing.
    p.access.with = AccessWith::Hello;
    let _: Policy = lea.client.call("/v1/policy", &p).unwrap();
    noa.pin = None;
    noa.sign_in(None).unwrap();
    // The state never carries the digest from a server.
    assert!(noa.state().access_secret.is_none());
    srv.stop();
}

/// D-98: the logo, set by an admin, seen by the members; the Super Admin deletes the
/// organization, and every request then answers `deleted`.
#[test]
fn logo_and_deletion() {
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let app = App::open(&dir).unwrap();
    let srv = Server::start_app(app.clone(), dir);
    let mut lea = join(&srv.addr, &code, "Lea", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let png = [b"\x89PNG\r\n\x1a\n".as_slice(), &[0; 32]].concat();
    let _: PushReply = lea
        .client
        .call(
            "/v1/org/logo",
            &LogoSet {
                png: Some(png.clone()),
            },
        )
        .unwrap();
    assert_eq!(lea.state().org.logo.as_deref(), Some(png.as_slice()));
    let r: Result<PushReply, NetError> = lea.client.call(
        "/v1/org/logo",
        &LogoSet {
            png: Some(b"GIF89a".to_vec()),
        },
    );
    assert_eq!(r.unwrap_err().code(), Some("bad_request"));
    // The name typed again.
    let r: Result<PushReply, NetError> = lea.client.call(
        "/v1/org/delete",
        &OrgDelete {
            name: "Example".into(),
        },
    );
    assert_eq!(r.unwrap_err().code(), Some("bad_request"));
    let _: PushReply = lea
        .client
        .call(
            "/v1/org/delete",
            &OrgDelete {
                name: "Example Studio".into(),
            },
        )
        .unwrap();
    let r: Result<State, NetError> = lea.client.get("/v1/state");
    assert_eq!(r.unwrap_err().code(), Some("deleted"));
    assert_eq!(lea.sign_in(None).unwrap_err().code(), Some("deleted"));
    // Nothing left but the name and the mark.
    let conn = app.db.lock().unwrap();
    let n: i64 = conn
        .query_row("SELECT count(*) FROM members", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
    drop(conn);
    srv.stop();
}

/// D-157: a vault with files makes big rows (4 MiB pieces); a pull answer stops at PULL_BYTES,
/// the change stream resuming from its number and a space asked whole from its cursor, until
/// every row has come, each once.
#[test]
fn big_pulls_come_in_parts() {
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let srv = Server::start(dir.clone());
    let mut lea = join(&srv.addr, &code, "Lea Martin", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let org = KeyPair::generate().unwrap();
    let org_secret = SymmetricKey::from_bytes(*org.secret_bytes());
    let _: PushReply = lea
        .client
        .call(
            "/v1/admin-keys",
            &AdminKeys {
                org_public: Some(org.public().0.to_vec()),
                wraps: vec![Wrap {
                    space: SpaceId(uuid::Uuid::nil()),
                    member: lea.member,
                    wrapped: wrap_key(&lea.account.public(), &org_secret, b"cleis/org-key")
                        .unwrap(),
                    key: None,
                }],
            },
        )
        .unwrap();
    let space = SpaceId::new();
    let k = SymmetricKey::generate().unwrap();
    let _: PushReply = lea
        .client
        .call(
            "/v1/spaces",
            &NewSpace {
                id: space,
                sealed: seal(&k, b"space", b"Files").unwrap(),
                mode: SpaceMode::Standard,
                reserved: false,
                wrapped: wrap_key(&lea.account.public(), &k, space.0.as_bytes()).unwrap(),
                org_wrapped: Some(wrap_key(&org.public(), &k, space.0.as_bytes()).unwrap()),
                recovery_wrapped: None,
                only: None,
            },
        )
        .unwrap();
    // 14 pieces of 4 MiB (56 MiB) and a small entry, pushed 3 at a time like the app.
    let piece = |n: u32| Row {
        kind: "blob".into(),
        id: format!("file.{n}"),
        space,
        sealed: vec![n as u8; 4 << 20],
        rev: 1,
        updated: 0,
        deleted: None,
        changed: 1000 + i64::from(n),
        key_gen: 1,
    };
    let mut all: Vec<Row> = (0..14).map(piece).collect();
    all.push(row(space, &k, "a", "Figma", 900, 1));
    for chunk in all.chunks(3) {
        let r: PushReply = lea
            .client
            .call(
                "/v1/push",
                &Changes {
                    rows: chunk.to_vec(),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(r.refused.is_empty(), "{:?}", r.refused);
    }
    let mut want: Vec<String> = all.iter().map(|r| format!("{}/{}", r.kind, r.id)).collect();
    want.sort();

    // The change stream: several answers, none over the bound (one row past it at most).
    let mut got = vec![];
    let mut since = 0;
    let mut answers = 0;
    loop {
        let ch: Changes = lea
            .client
            .call(
                "/v1/pull",
                &Pull {
                    since,
                    full: vec![],
                    full_after: None,
                    ..Default::default()
                },
            )
            .unwrap();
        if ch.rows.is_empty() {
            break;
        }
        answers += 1;
        let bytes: usize = ch.rows.iter().map(|r| r.sealed.len()).sum();
        assert!(bytes <= PULL_BYTES + (4 << 20), "{bytes}");
        got.extend(ch.rows.iter().map(|r| format!("{}/{}", r.kind, r.id)));
        assert!(ch.seq > since);
        since = ch.seq;
    }
    got.sort();
    assert_eq!(got, want);
    assert!(answers >= 3, "{answers}");

    // The space asked whole: resumed from its cursor, every row once.
    let mut got = vec![];
    let (mut full, mut after) = (vec![space], None);
    for _ in 0..20 {
        let ch: Changes = lea
            .client
            .call(
                "/v1/pull",
                &Pull {
                    since,
                    full: std::mem::take(&mut full),
                    full_after: after.take(),
                    ..Default::default()
                },
            )
            .unwrap();
        got.extend(ch.rows.iter().map(|r| format!("{}/{}", r.kind, r.id)));
        if ch.full_rest.is_empty() {
            assert!(ch.full_after.is_none());
            break;
        }
        assert_eq!(ch.full_rest, vec![space]);
        full = ch.full_rest;
        after = ch.full_after;
        assert!(after.is_some());
    }
    got.sort();
    assert_eq!(got, want);

    // 0.5.4: pieces without their bytes, then asked by id (a file opened in the app).
    let ch: Changes = lea
        .client
        .call(
            "/v1/pull",
            &Pull {
                since: 0,
                lazy_blobs: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(ch.rows.len(), all.len());
    assert!(
        ch.rows
            .iter()
            .filter(|r| r.kind == "blob")
            .all(|r| r.sealed.is_empty())
    );
    assert!(
        ch.rows
            .iter()
            .any(|r| r.kind != "blob" && !r.sealed.is_empty())
    );
    let ids: Vec<String> = (0..14).map(|n| format!("file.{n}")).collect();
    let mut got: Vec<Row> = vec![];
    while got.len() < ids.len() {
        let rest: Vec<String> = ids[got.len()..].to_vec();
        let part: Vec<Row> = lea
            .client
            .call("/v1/pieces", &Pieces { ids: rest })
            .unwrap();
        assert!(!part.is_empty());
        got.extend(part);
    }
    assert!(
        got.iter()
            .enumerate()
            .all(|(n, r)| r.sealed == vec![n as u8; 4 << 20])
    );
    // Another's space gives nothing.
    let none: Vec<Row> = lea
        .client
        .call(
            "/v1/pieces",
            &Pieces {
                ids: vec!["nothing".into()],
            },
        )
        .unwrap();
    assert!(none.is_empty());
    srv.stop();
}

/// 0.5.4 (Cleis mockup 91): the server keeps the backups: Back up now, listed with who made
/// it, downloaded, put back, deleted; a copy to a place that does not answer is refused.
#[test]
fn backups_kept_by_the_server() {
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let srv = Server::start(dir.clone());
    let mut lea = join(&srv.addr, &code, "Lea Martin", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let st: Storage = lea.client.get("/v1/storage").unwrap();
    assert_eq!(st.data_dir, dir.display().to_string());
    assert!(st.data_bytes > 0);
    assert!(st.backups.is_empty());
    let st: Storage = lea.client.call("/v1/storage/backup", &()).unwrap();
    assert_eq!(st.backups.len(), 1);
    let b = st.backups[0].clone();
    assert_eq!(b.by.as_deref(), Some("Lea Martin"));
    assert!(b.copy.is_none() && b.bytes > 0 && b.at > 0);
    let bytes = lea
        .client
        .send("GET", &format!("/v1/storage/file?name={}", b.name), None)
        .unwrap();
    assert_eq!(bytes.status, 200);
    assert_eq!(bytes.body.len() as u64, b.bytes);
    let r = lea
        .client
        .send("GET", "/v1/storage/file?name=../server.db", None)
        .unwrap();
    assert_eq!(r.status, 400);
    let _: PushReply = lea
        .client
        .call(
            "/v1/storage/restore",
            &BackupName {
                name: b.name.clone(),
            },
        )
        .unwrap();
    // A copy elsewhere that cannot be reached: refused, nothing kept.
    let r = lea.client.call::<_, Storage>(
        "/v1/storage/copies",
        &CopyChange {
            spec: Some(CopySpec {
                kind: "webdav".into(),
                host: "https://127.0.0.1:1/Backups".into(),
                user: "backup".into(),
                password: "x".into(),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    assert!(r.is_err());
    let st: Storage = lea.client.get("/v1/storage").unwrap();
    assert!(st.copies.is_empty());
    let st: Storage = lea
        .client
        .call("/v1/storage/delete", &BackupName { name: b.name })
        .unwrap();
    assert!(st.backups.is_empty());
    srv.stop();
}

/// 0.5.6 (Cleis D-303, S-15): the organization's Stack written by an app, changed on the
/// server's machine, taken back once, then removed.
#[test]
fn stack_kept_by_the_server() {
    use seamline_proto::org::{StackEntry, StackFile, StackGet, StackIndex, StackPut, StackRemove};
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let srv = Server::start(dir.clone());
    let mut lea = join(&srv.addr, &code, "Lea Martin", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let put = StackPut {
        path: "Projets/Brief.md".into(),
        data: b"# Brief".to_vec(),
    };
    let e: StackEntry = lea.client.call("/v1/stack/put", &put).unwrap();
    let file = dir.join("Stack").join("Projets").join("Brief.md");
    assert_eq!(std::fs::read(&file).unwrap(), b"# Brief");
    let bad = StackPut {
        path: "../server.db".into(),
        data: vec![],
    };
    assert!(
        lea.client
            .call::<_, StackEntry>("/v1/stack/put", &bad)
            .is_err()
    );
    std::fs::write(&file, "# Brief, changed here").unwrap();
    let i: StackIndex = lea.client.get("/v1/stack/index").unwrap();
    assert_eq!(i.files.len(), 1);
    assert_eq!(i.files[0].written.as_deref(), Some(e.hash.as_str()));
    assert_ne!(i.files[0].hash, e.hash);
    let q = StackGet {
        path: "Projets/Brief.md".into(),
        take: true,
    };
    let f: StackFile = lea.client.call("/v1/stack/get", &q).unwrap();
    assert!(f.taken);
    assert_eq!(f.data, b"# Brief, changed here");
    let again: StackFile = lea.client.call("/v1/stack/get", &q).unwrap();
    assert!(!again.taken);
    let gone: bool = lea
        .client
        .call(
            "/v1/stack/remove",
            &StackRemove {
                path: "Projets/Brief.md".into(),
                hash: f.hash,
            },
        )
        .unwrap();
    assert!(gone);
    assert!(!file.exists());
    srv.stop();
}

/// 0.5.5 (Cleis D-300): the move noted by the new place, the machine's folders, the data
/// folder moved on the same machine, and the copies of the local network only.
#[test]
fn data_folder_moved_and_local_copies() {
    use seamline_proto::org::{FolderChange, Folders, MovedIn, Relocate};
    seamline_server::relocate::hold_restart();
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let srv = Server::start(dir.clone());
    let mut lea = join(&srv.addr, &code, "Lea Martin", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    // The move, kept here: given back to a Super Admin with the state.
    let m = MovedIn {
        from: "192.168.5.20:8443".into(),
        at: 1_797_500_000,
        until: 20_810,
    };
    let _: MovedIn = lea.client.call("/v1/moved-in", &m).unwrap();
    let st: seamline_proto::org::State = lea.client.get("/v1/state").unwrap();
    assert_eq!(st.moved_in, Some(m));
    // Since when this place holds the organization: the file's date, now or a moment ago.
    let since = st.here_since.expect("here_since");
    assert!((seamline_proto::now() - since).abs() < 600, "{since}");
    // The machine's folders: a folder made, renamed, removed.
    let other = tempdir();
    let f: Folders = lea
        .client
        .get(&format!(
            "/v1/storage/folders?at={}",
            other.display().to_string().replace(' ', "%20")
        ))
        .unwrap();
    assert!(f.folders.is_empty());
    let made = other.join("Cleis data");
    let f: Folders = lea
        .client
        .call(
            "/v1/storage/folders",
            &FolderChange {
                path: made.display().to_string(),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(f.folders.len(), 1);
    assert!(f.folders[0].empty);
    let f: Folders = lea
        .client
        .call(
            "/v1/storage/folders",
            &FolderChange {
                path: made.display().to_string(),
                rename_to: Some("Data".into()),
                remove: false,
            },
        )
        .unwrap();
    assert_eq!(f.folders[0].name, "Data");
    // Not inside the data folder, not a folder that holds things.
    for to in [dir.join("inside"), dir.parent().unwrap().to_path_buf()] {
        let r = lea.client.call::<_, Storage>(
            "/v1/storage/relocate",
            &Relocate {
                to: to.display().to_string(),
            },
        );
        assert!(r.is_err(), "{}", to.display());
    }
    let new = other.join("Data");
    let st: Storage = lea
        .client
        .call(
            "/v1/storage/relocate",
            &Relocate {
                to: new.display().to_string(),
            },
        )
        .unwrap();
    assert!(st.relocating.is_some());
    for _ in 0..100 {
        let st: Storage = lea.client.get("/v1/storage").unwrap();
        if st.relocating.is_none() {
            assert_eq!(st.relocate_error, None);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(new.join(seamline_server::DB_FILE).exists());
    assert_eq!(seamline_server::relocate::follow(&dir), new);
    // The copy opens as a server of its own, with the organization in it.
    let app = App::open(&new).unwrap();
    assert!(
        app.db
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM members", [], |r| r.get::<_, i64>(0))
            .unwrap()
            >= 1
    );
    // Copies: plain HTTP and network shares only on the local network.
    for spec in [
        CopySpec {
            kind: "webdav".into(),
            host: "http://nas.example-studio.com/Backups".into(),
            user: "backup".into(),
            password: "x".into(),
            ..Default::default()
        },
        CopySpec {
            kind: "smb".into(),
            host: "files.example-studio.com".into(),
            path: "Backups/Cleis".into(),
            user: "backup".into(),
            password: "x".into(),
            ..Default::default()
        },
        CopySpec {
            kind: "smb".into(),
            host: "127.0.0.1".into(),
            path: "".into(),
            ..Default::default()
        },
        CopySpec {
            kind: "webdav".into(),
            host: "http://127.0.0.1:1/Backups".into(),
            ..Default::default()
        },
    ] {
        let r = lea.client.call::<_, Storage>(
            "/v1/storage/copies",
            &CopyChange {
                spec: Some(spec.clone()),
                ..Default::default()
            },
        );
        assert!(r.is_err(), "{spec:?}");
    }
    let st: Storage = lea.client.get("/v1/storage").unwrap();
    assert!(st.copies.is_empty());
    srv.stop();
}

/// D-163: my calendar published as a link, read without a session by its token only; another
/// token, or none published, reads nothing.
#[test]
fn published_calendar() {
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let srv = Server::start(dir);
    let mut lea = join(&srv.addr, &code, "Lea", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let token = "abcdefghijklmnopqrstuvwxyz";
    let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n";
    let _: serde_json::Value = lea
        .client
        .call(
            "/v1/me/calendar",
            &PublishCalendar {
                token: token.into(),
                ics: Some(ics.into()),
            },
        )
        .unwrap();
    let mut anyone = lea.client.clone();
    anyone.token = None;
    let r = anyone
        .send("GET", &format!("/cal/{token}.ics"), None)
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.body, ics.as_bytes());
    let r = anyone
        .send("GET", "/cal/zzzzzzzzzzzzzzzzzzzzzzzz.ics", None)
        .unwrap();
    assert_eq!(r.status, 404);
    // A short token or something that is not a calendar is refused.
    let bad: Result<serde_json::Value, NetError> = lea.client.call(
        "/v1/me/calendar",
        &PublishCalendar {
            token: "short".into(),
            ics: Some(ics.into()),
        },
    );
    assert_eq!(bad.unwrap_err().code(), Some("bad_request"));
    // Stopped: the link reads nothing.
    let _: serde_json::Value = lea
        .client
        .call(
            "/v1/me/calendar",
            &PublishCalendar {
                token: token.into(),
                ics: None,
            },
        )
        .unwrap();
    let r = anyone
        .send("GET", &format!("/cal/{token}.ics"), None)
        .unwrap();
    assert_eq!(r.status, 404);
    srv.stop();
}

/// D-181: moved, a place only says where the organization went.
#[test]
fn organization_moves() {
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let app = App::open(&dir).unwrap();
    let srv = Server::start_app(app.clone(), dir);
    let mut lea = join(&srv.addr, &code, "Lea", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let before = lea.client.send("GET", "/v1/moved", None).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&before.body).unwrap();
    assert!(v["to"].is_null());
    let r = lea
        .client
        .send(
            "POST",
            "/v1/move-out",
            Some(br#"{"to":"nas.example-studio.com:8443"}"#),
        )
        .unwrap();
    assert_eq!(r.status, 200);
    let e = lea.client.send("GET", "/v1/state", None).unwrap();
    assert_eq!(e.status, 410);
    let v: serde_json::Value = serde_json::from_slice(&e.body).unwrap();
    assert_eq!(v["error"], "moved");
    let after = lea.client.send("GET", "/v1/moved", None).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&after.body).unwrap();
    assert_eq!(v["to"], "nas.example-studio.com:8443");
    // Kept when the server starts again.
    let dir = srv.stop();
    let app = App::open(&dir).unwrap();
    assert_eq!(
        app.moved.lock().unwrap().as_deref(),
        Some("nas.example-studio.com:8443")
    );
}

/// Scenario (mockup 57, D-187): a Super Admin sets SMS and Google sign-in from the app; the
/// server keeps them in its file, applies them at once, never sends a secret back, keeps a
/// secret left out, and sends a test. E-mail is refused (retired, D-195).
#[test]
fn sending_set_from_the_app() {
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let app = App::open(&dir).unwrap();
    app.capture_codes();
    let srv = Server::start_app(app.clone(), dir);
    let mut lea = join(&srv.addr, &code, "Lea", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let post = |c: &mut seamline_net::Client, path: &str, body: serde_json::Value| {
        let r = c
            .send("POST", path, Some(body.to_string().as_bytes()))
            .unwrap();
        let v = serde_json::from_slice::<serde_json::Value>(&r.body)
            .unwrap_or_else(|_| panic!("{} {}", r.status, String::from_utf8_lossy(&r.body)));
        (r.status, v)
    };
    let smtp = serde_json::json!({"section": "smtp", "smtp": {
        "host": "smtp.example-studio.com", "port": 465, "security": "tls",
        "username": "cleis@example-studio.com", "password": "s3cret-pass",
        "from": "Cleis <cleis@example-studio.com>"}});
    let (st, _) = post(&mut lea.client, "/v1/sending", smtp);
    assert_eq!(st, 400, "e-mail retired");
    // SMS: header values hidden when read back, kept when left hidden.
    let sms = serde_json::json!({"section": "sms", "sms": {
        "url": "https://sms.example-gateway.com/send", "method": "post",
        "headers": ["Authorization: Bearer tok-123"], "body": "{text}"}});
    let (_, v) = post(&mut lea.client, "/v1/sending", sms);
    assert_eq!(v["sms"]["headers"][0], format!("Authorization: {HIDDEN}"));
    assert!(v.get("smtp").is_none());
    // Written in the file, applied at once: SMS is now a sign-in method.
    let file = std::fs::read_to_string(app.dir.join("seamline-server.toml")).unwrap();
    assert!(file.contains("tok-123") && file.starts_with("# Seamline server"));
    assert!(app.config().methods().contains(&Method::Sms));
    let sms = serde_json::json!({"section": "sms", "sms": {
        "url": "https://sms.example-gateway.com/send", "method": "POST",
        "headers": [format!("Authorization: {HIDDEN}")], "body": "{text} ({to})"}});
    post(&mut lea.client, "/v1/sending", sms);
    assert_eq!(
        app.config().sms.unwrap().headers,
        vec!["Authorization: Bearer tok-123".to_owned()]
    );
    // Google sign-in.
    let g = serde_json::json!({"section": "google", "oidc": {"name": "google",
        "issuer": "https://accounts.google.com", "client_id": "123.apps.googleusercontent.com",
        "client_secret": "GOCSPX-x", "domains": ["@Example-Studio.com"]}});
    let (st, v) = post(&mut lea.client, "/v1/sending", g);
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["oidc"][0]["domains"][0], "example-studio.com");
    assert!(app.config().methods().contains(&Method::Google));
    // A test SMS goes to the number typed; e-mail has none.
    let (st, _) = post(
        &mut lea.client,
        "/v1/sending/test",
        serde_json::json!({"method": "email"}),
    );
    assert_eq!(st, 400);
    let (st, _) = post(
        &mut lea.client,
        "/v1/sending/test",
        serde_json::json!({"method": "sms", "to": "+33 6 99 00 00 12"}),
    );
    assert_eq!(st, 200);
    assert!(app.sent_codes().iter().any(|c| c.code == "test"));
    // Turned off.
    let (_, v) = post(
        &mut lea.client,
        "/v1/sending",
        serde_json::json!({"section": "sms"}),
    );
    assert!(v["sms"].is_null());
    // Kept when the server starts again.
    let dir = srv.stop();
    let app = App::open(&dir).unwrap();
    assert!(app.config().sms.is_none() && !app.config().oidc.is_empty());
}

/// D-192: `/v1/wait` answers at once when a write passed what the app saw, and when the next
/// write comes while it waits; a read wakes no one.
#[test]
fn waiting_for_changes() {
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let srv = Server::start(dir);
    let mut lea = join(&srv.addr, &code, "Lea", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    // First call (unknown run): the count at once.
    let first: Live = lea.client.get("/v1/wait?since=0&run=0").unwrap();
    // A read (the state) does not count.
    let _ = lea.state();
    // Waiting from there: a write by the same member, from another thread, wakes it.
    let waiter = lea.client.clone();
    let path = format!("/v1/wait?since={}&run={}", first.seq, first.run);
    let started = std::time::Instant::now();
    let t = std::thread::spawn(move || waiter.get::<Live>(&path).unwrap());
    std::thread::sleep(std::time::Duration::from_millis(400));
    let _: serde_json::Value = lea
        .client
        .call(
            "/v1/me/calendar",
            &PublishCalendar {
                token: "abcdefghijklmnopqrstuvwxyz".into(),
                ics: Some("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n".into()),
            },
        )
        .unwrap();
    let woke = t.join().unwrap();
    assert!(woke.seq > first.seq);
    assert_eq!(woke.run, first.run);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "woken, not timed out"
    );
    // Already behind: answers at once.
    let now: Live = lea
        .client
        .get(&format!("/v1/wait?since={}&run={}", first.seq, first.run))
        .unwrap();
    assert_eq!(now.seq, woke.seq);
    srv.stop();
}

/// D-193 (mockups 58): a code that never expires; another computer of a member, with its own
/// keys, its own copy of the space key, signing in as the same member; the member's groups
/// made by admins only; the computer gone with the member.
#[test]
fn another_computer_of_a_member() {
    let dir = tempdir().join("data");
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let srv = Server::start(dir.clone());
    let mut lea = join(&srv.addr, &code, "Lea Martin", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let general = SpaceId::new();
    let k1 = SymmetricKey::generate().unwrap();
    let org = KeyPair::generate().unwrap();
    let _: PushReply = lea
        .client
        .call(
            "/v1/spaces",
            &NewSpace {
                id: general,
                sealed: seal(&k1, b"space", b"General").unwrap(),
                mode: SpaceMode::EndToEnd,
                reserved: false,
                wrapped: wrap_key(&lea.account.public(), &k1, general.0.as_bytes()).unwrap(),
                org_wrapped: None,
                recovery_wrapped: None,
                only: None,
            },
        )
        .unwrap();
    let _ = org;
    // A code that never expires, for a Member, with a group to join.
    let group = seamline_proto::GroupId::new();
    let inv: InviteReply = lea
        .client
        .call(
            "/v1/invites",
            &NewInvite {
                name: "Hugo Bernard".into(),
                email: "hugo@example-studio.com".into(),
                role: "member".into(),
                spaces: vec![general],
                forever: true,
                groups: vec![group],
                ..Default::default()
            },
        )
        .unwrap();
    let st = lea.state();
    assert_eq!(st.invites[0].expires, NO_EXPIRY);
    let mut hugo = join(&srv.addr, &inv.code, "", "").unwrap();
    hugo.sign_in(None).unwrap();
    // The group waits for an admin's app; Hugo does not see it.
    let st = lea.state();
    let hv = st.members.iter().find(|m| m.id == hugo.member).unwrap();
    assert_eq!(hv.join_groups, vec![group]);
    assert!(
        hugo.state()
            .members
            .iter()
            .all(|m| m.join_groups.is_empty())
    );
    let _: PushReply = lea
        .client
        .call("/v1/members/groups-done", &IdOnly { id: hugo.member.0 })
        .unwrap();
    assert!(lea.state().members.iter().all(|m| m.join_groups.is_empty()));
    // Lea wraps General for Hugo.
    let grant = |who: &Person, p: &Pending, k: &SymmetricKey| {
        let _: PushReply = who
            .client
            .call(
                "/v1/grants",
                &Grants {
                    wraps: vec![Wrap {
                        space: p.space,
                        member: p.member,
                        wrapped: wrap_key(
                            &seamline_crypto::PublicKey(p.account_public),
                            k,
                            p.space.0.as_bytes(),
                        )
                        .unwrap(),
                        key: Some(p.account_public.to_vec()),
                    }],
                },
            )
            .unwrap();
    };
    let st = lea.state();
    grant(&lea, &st.pending[0], &k1);

    // Hugo adds his laptop (a Member may); a Read only member may not.
    let dev: InviteReply = hugo
        .client
        .call(
            "/v1/invites/device",
            &DeviceInvite {
                member: hugo.member,
                days: Some(1),
                forever: false,
                address: String::new(),
            },
        )
        .unwrap();
    assert!(
        lea.state().invites.is_empty(),
        "not listed as an invitation"
    );
    // S-19: such a code waiting does not keep the roles from being changed.
    let roles = lea.state().roles;
    let _: Vec<Role> = lea.client.call("/v1/roles", &roles).unwrap();
    let mut laptop = join(&srv.addr, &dev.code, "", "").unwrap();
    assert_eq!(laptop.member, hugo.member, "the same member");
    assert!(join(&srv.addr, &dev.code, "", "").is_err(), "once");
    laptop.sign_in(None).unwrap();
    let st = laptop.state();
    assert_eq!(st.me.id, hugo.member);
    assert_eq!(st.me.devices, 1);
    assert!(st.spaces[0].wrapped.is_none(), "no copy for the laptop yet");
    // Hugo's first computer wraps the key to the laptop.
    let st = hugo.state();
    let p = st
        .pending
        .iter()
        .find(|p| p.account_public == laptop.account.public().0)
        .expect("the laptop's key is pending");
    grant(&hugo, p, &k1);
    let st = laptop.state();
    let lk = unwrap_key(
        &laptop.account,
        st.spaces[0].wrapped.as_ref().unwrap(),
        general.0.as_bytes(),
    )
    .unwrap();
    assert_eq!(lk, k1);
    // Hugo's own copy is still his first key's.
    let hk = unwrap_key(
        &hugo.account,
        hugo.state().spaces[0].wrapped.as_ref().unwrap(),
        general.0.as_bytes(),
    )
    .unwrap();
    assert_eq!(hk, k1);
    // A row pushed from the laptop is Hugo's.
    let r: PushReply = laptop
        .client
        .call(
            "/v1/push",
            &Changes {
                rows: vec![row(general, &k1, "b", "Slack", 2000, 1)],
                purged: vec![],
                seq: 0,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(r.refused.is_empty());

    // Groups: an admin's only.
    let g = Row {
        kind: "group".into(),
        ..row(general, &k1, "g1", "Studio", 3000, 1)
    };
    let r: PushReply = hugo
        .client
        .call(
            "/v1/push",
            &Changes {
                rows: vec![g.clone()],
                purged: vec![],
                seq: 0,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(r.refused.len(), 1, "a Member does not write groups");
    assert_eq!(r.refused_why, vec!["groups are made by admins".to_owned()]);

    // Removed: the laptop cannot sign in any more.
    let _: PushReply = lea
        .client
        .call("/v1/members/revoke", &IdOnly { id: hugo.member.0 })
        .unwrap();
    assert!(laptop.sign_in(None).is_err());
}

/// 21/12/2026: a removed member's vault joins again (a new member), and a removed member is
/// erased from the server by `member-purge`; a member still in is never erased.
#[test]
fn removed_member_joins_again_and_is_purged() {
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let app = App::open(&dir).unwrap();
    let srv = Server::start_app(app.clone(), dir);
    let mut lea = join(&srv.addr, &code, "Lea", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let (a_sec, s_sec) = (
        *KeyPair::generate().unwrap().secret_bytes(),
        *SigningKeyPair::generate().unwrap().secret_bytes(),
    );
    let keys = || {
        (
            KeyPair::from_secret_bytes(a_sec),
            SigningKeyPair::from_secret_bytes(s_sec),
        )
    };
    let inv = app
        .invite("Sam", "sam@example-studio.com", "member")
        .unwrap();
    let (a, s) = keys();
    let sam = join_with(&srv.addr, &inv, "Sam", "sam@example-studio.com", a, s).unwrap();
    let _: PushReply = lea
        .client
        .call("/v1/members/revoke", &IdOnly { id: sam.member.0 })
        .unwrap();
    // S-20: the invitations a removed admin made go with them; the others stay.
    {
        let code = app
            .invite("Ana", "ana@example-studio.com", SUPER_ADMIN)
            .unwrap();
        let (a, s) = keys();
        let mut ana = join_with(&srv.addr, &code, "Ana", "ana@example-studio.com", a, s).unwrap();
        ana.sign_in(None).unwrap();
        let made = |by: &Person, name: &str| -> String {
            by.client
                .call::<_, InviteReply>(
                    "/v1/invites",
                    &NewInvite {
                        name: name.into(),
                        email: format!("{name}@example-studio.com"),
                        role: "member".into(),
                        ..Default::default()
                    },
                )
                .unwrap()
                .code
        };
        let hers = made(&ana, "tom");
        let mine = made(&lea, "eva");
        let _: PushReply = lea
            .client
            .call("/v1/members/revoke", &IdOnly { id: ana.member.0 })
            .unwrap();
        let invites = lea.state().invites;
        assert_eq!(invites.len(), 1, "{invites:?}");
        assert_eq!(invites[0].name, "eva");
        let (a, s) = keys();
        assert!(join_with(&srv.addr, &hers, "Tom", "tom@example-studio.com", a, s).is_err());
        let (a, s) = keys();
        let eva = join_with(&srv.addr, &mine, "Eva", "eva@example-studio.com", a, s).unwrap();
        let _: PushReply = lea
            .client
            .call("/v1/members/revoke", &IdOnly { id: eva.member.0 })
            .unwrap();
    }
    // The same vault again: a new member.
    let again = app
        .invite("Sam", "sam@example-studio.com", "member")
        .unwrap();
    let (a, s) = keys();
    let sam2 = join_with(&srv.addr, &again, "Sam", "sam@example-studio.com", a, s).unwrap();
    assert_ne!(sam2.member, sam.member);
    // Purged: the removed line only.
    assert_eq!(app.purge_member("SAM@example-studio.com").unwrap(), (1, 1));
    let st = lea.state();
    assert_eq!(
        st.members
            .iter()
            .filter(|m| m.email == "sam@example-studio.com")
            .count(),
        1
    );
    assert_eq!(app.purge_member("sam@example-studio.com").unwrap(), (0, 1));
    // 0.5.8: the server's log, for admins only.
    let logs: seamline_proto::org::ServerLogs = lea.client.get("/v1/logs").unwrap();
    let has = |src: &str, m: &str| {
        logs.lines
            .iter()
            .any(|l| l.source == src && l.message.contains(m))
    };
    assert!(has("Server", "Started"));
    assert!(has("Members", "Sam removed"));
    assert!(has("Admin", "member-purge: 1"));
    let mut sam2 = sam2;
    sam2.sign_in(None).unwrap();
    assert!(
        sam2.client
            .get::<seamline_proto::org::ServerLogs>("/v1/logs")
            .is_err()
    );
}

/// Mockup 62 (D-200): the server gives its addresses in `/v1/hello`; an admin switches a card
/// off and adds a name, kept in `seamline-server.toml`.
#[test]
fn addresses_given_and_chosen() {
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let app = App::open(&dir).unwrap();
    let srv = Server::start_app(app.clone(), dir);
    let mut lea = join(&srv.addr, &code, "Lea", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let port: u16 = srv.addr.rsplit_once(':').unwrap().1.parse().unwrap();
    let v: ServerAddresses = lea.client.get("/v1/addresses").unwrap();
    assert_eq!(v.port, port);
    let cards: Vec<String> = v.list.iter().map(|a| a.address.clone()).collect();
    let body = serde_json::json!({"off": cards.first().cloned().into_iter().collect::<Vec<_>>(),
        "added": ["vault.example-studio.lan"]});
    let r = lea
        .client
        .send("POST", "/v1/addresses", Some(body.to_string().as_bytes()))
        .unwrap();
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let hello: Hello = lea.client.get("/v1/hello").unwrap();
    assert!(
        hello
            .addresses
            .contains(&format!("vault.example-studio.lan:{port}"))
    );
    if let Some(c) = cards.first() {
        assert!(!hello.addresses.contains(&format!("{c}:{port}")));
    }
    for c in cards.iter().skip(1) {
        assert!(hello.addresses.contains(&format!("{c}:{port}")));
    }
    // A bad address is refused.
    let r = lea
        .client
        .send(
            "POST",
            "/v1/addresses",
            Some(br#"{"off":[],"added":["https://x y"]}"#),
        )
        .unwrap();
    assert_eq!(r.status, 400);
    let dir = srv.stop();
    let app = App::open(&dir).unwrap();
    assert_eq!(
        app.config().addresses.added,
        vec!["vault.example-studio.lan"]
    );
}

/// D-207: a reserved space belongs to the Super Admin who made it. Another Super Admin neither
/// adds themselves nor changes its members; the owner gives it to whoever they want, other
/// Super Admins included. Once the owner leaves it, every Super Admin has the rights back and
/// opens it through its copy for the Super Admin key. An Admin never changes a Super Admin.
#[test]
fn reserved_space_owner() {
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let srv = Server::start(dir);
    let mut lea = join(&srv.addr, &code, "Lea", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let inv = |p: &Person, email: &str, role: &str| -> InviteReply {
        p.client
            .call(
                "/v1/invites",
                &NewInvite {
                    name: "X".into(),
                    email: email.into(),
                    role: role.into(),
                    spaces: vec![],
                    address: String::new(),
                    secret: None,
                    ..Default::default()
                },
            )
            .unwrap()
    };
    let c = inv(&lea, "noa@example-studio.com", SUPER_ADMIN);
    let mut noa = join(&srv.addr, &c.code, "Noa", "noa@example-studio.com").unwrap();
    noa.sign_in(None).unwrap();
    let c = inv(&lea, "tom@example-studio.com", ADMIN);
    let mut tom = join(&srv.addr, &c.code, "Tom", "tom@example-studio.com").unwrap();
    tom.sign_in(None).unwrap();
    // The Super Admin key (the test holds it for every Super Admin).
    let sk = KeyPair::generate().unwrap();
    let _: PushReply = lea
        .client
        .call(
            "/v1/super-keys",
            &SuperKeys {
                wraps: vec![],
                super_public: Some(sk.public().0.to_vec()),
            },
        )
        .unwrap();

    let acc = SpaceId::new();
    let k_acc = SymmetricKey::generate().unwrap();
    let _: PushReply = lea
        .client
        .call(
            "/v1/spaces",
            &NewSpace {
                id: acc,
                sealed: seal(&k_acc, b"space", b"Accounting").unwrap(),
                mode: SpaceMode::EndToEnd,
                reserved: true,
                wrapped: wrap_key(&lea.account.public(), &k_acc, acc.0.as_bytes()).unwrap(),
                org_wrapped: None,
                recovery_wrapped: None,
                only: None,
            },
        )
        .unwrap();
    let view = |p: &Person| p.state().spaces.into_iter().find(|s| s.id == acc).unwrap();
    assert_eq!(view(&lea).owner, Some(lea.member));
    assert_eq!(
        view(&noa).owner,
        Some(lea.member),
        "seen by the other Super Admin"
    );
    let spaces = |p: &Person, who: MemberId, list: Vec<SpaceId>| {
        p.client.call::<_, MemberView>(
            "/v1/members",
            &MemberChange {
                member: who,
                spaces: Some(list),
                ..Default::default()
            },
        )
    };
    // Noa cannot add herself, nor give it to Tom.
    for who in [noa.member, tom.member] {
        let e = spaces(&noa, who, vec![acc]).unwrap_err();
        assert_eq!(e.code(), Some("forbidden"));
    }
    // Nor free it, rename it or delete it.
    for (path, body) in [
        ("/v1/spaces/delete", serde_json::json!({ "id": acc.0 })),
        (
            "/v1/spaces/reserve",
            serde_json::json!({ "id": acc.0, "reserved": false }),
        ),
    ] {
        let e = noa.client.call::<_, PushReply>(path, &body).unwrap_err();
        assert_eq!(e.code(), Some("forbidden"), "{path}");
    }
    // Its copy for the Super Admin key is kept, but not given while Lea owns it.
    let w = wrap_key(&sk.public(), &k_acc, &escrow_context(acc)).unwrap();
    let e = noa
        .client
        .call::<_, PushReply>(
            "/v1/spaces/escrow",
            &Escrow {
                space: acc,
                key_gen: 1,
                wrapped: w.clone(),
            },
        )
        .unwrap_err();
    assert_eq!(e.code(), Some("forbidden"), "only a holder of the key");
    let _: PushReply = lea
        .client
        .call(
            "/v1/spaces/escrow",
            &Escrow {
                space: acc,
                key_gen: 1,
                wrapped: w,
            },
        )
        .unwrap();
    let v = view(&noa);
    assert!(v.escrowed && v.escrow.is_none());
    // Lea gives it to Noa, then takes it back: hers to decide.
    spaces(&lea, noa.member, vec![acc]).unwrap();
    assert!(view(&noa).members.contains(&noa.member));
    spaces(&lea, noa.member, vec![]).unwrap();
    assert!(!view(&noa).members.contains(&noa.member));
    // S-07: Lea hands it to another Super Admin already in it; not to an Admin, not by another.
    let owner = |p: &Person, to: MemberId| {
        p.client.call::<_, PushReply>(
            "/v1/spaces/owner",
            &seamline_proto::org::SetOwner {
                space: acc,
                owner: to,
            },
        )
    };
    let e = owner(&lea, noa.member).unwrap_err();
    assert_eq!(e.code(), Some("bad_request"), "Noa not in it yet");
    spaces(&lea, noa.member, vec![acc]).unwrap();
    let e = owner(&noa, noa.member).unwrap_err();
    assert_eq!(e.code(), Some("forbidden"), "only its owner hands it");
    let e = owner(&lea, tom.member).unwrap_err();
    assert_eq!(e.code(), Some("bad_request"), "an Admin cannot own it");
    owner(&lea, noa.member).unwrap();
    assert_eq!(view(&lea).owner, Some(noa.member));
    let e = spaces(&lea, tom.member, vec![acc]).unwrap_err();
    assert_eq!(e.code(), Some("forbidden"), "Noa's to decide now");
    owner(&noa, lea.member).unwrap();
    assert_eq!(view(&noa).owner, Some(lea.member));
    spaces(&lea, noa.member, vec![]).unwrap();

    // An Admin does not change a Super Admin's spaces.
    let general = SpaceId::new();
    let k_gen = SymmetricKey::generate().unwrap();
    let _: PushReply = tom
        .client
        .call(
            "/v1/spaces",
            &NewSpace {
                id: general,
                sealed: seal(&k_gen, b"space", b"General").unwrap(),
                mode: SpaceMode::EndToEnd,
                reserved: false,
                wrapped: wrap_key(&tom.account.public(), &k_gen, general.0.as_bytes()).unwrap(),
                org_wrapped: None,
                recovery_wrapped: None,
                only: None,
            },
        )
        .unwrap();
    let e = spaces(&tom, noa.member, vec![general]).unwrap_err();
    assert_eq!(e.code(), Some("forbidden"), "the hierarchy holds");
    // A Super Admin keeps the rights over the space an Admin made.
    spaces(&noa, noa.member, vec![general]).unwrap();
    spaces(&noa, tom.member, vec![]).unwrap();

    // Lea leaves the space: every Super Admin has the rights back and the copy.
    spaces(&lea, lea.member, vec![]).unwrap();
    let v = view(&noa);
    assert_eq!(v.owner, None);
    let opened = unwrap_key(&sk, v.escrow.as_ref().unwrap(), &escrow_context(acc)).unwrap();
    assert_eq!(opened.as_bytes(), k_acc.as_bytes());
    spaces(&noa, noa.member, vec![general, acc]).unwrap();
    let p = noa
        .state()
        .pending
        .into_iter()
        .find(|p| p.space == acc && p.member == noa.member)
        .unwrap();
    let _: PushReply = noa
        .client
        .call(
            "/v1/grants",
            &Grants {
                wraps: vec![Wrap {
                    space: acc,
                    member: noa.member,
                    wrapped: wrap_key(
                        &seamline_crypto::PublicKey(p.account_public),
                        &opened,
                        acc.0.as_bytes(),
                    )
                    .unwrap(),
                    key: None,
                }],
            },
        )
        .unwrap();
    assert!(view(&noa).wrapped.is_some(), "Noa opens it");
    // Not an owner (made before her rights came back): Lea, a Super Admin, may give herself it
    // back too.
    spaces(&lea, lea.member, vec![acc]).unwrap();

    // Reserved again by Noa: hers; losing the Super Admin role leaves it to the others.
    let _: PushReply = noa
        .client
        .call(
            "/v1/spaces/reserve",
            &Reserve {
                id: acc,
                reserved: true,
            },
        )
        .unwrap();
    assert_eq!(view(&lea).owner, Some(noa.member));
    assert!(view(&lea).escrow.is_none());
    let _: MemberView = lea
        .client
        .call(
            "/v1/members",
            &MemberChange {
                member: noa.member,
                role: Some(ADMIN.into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(view(&lea).owner, None);
    // 07/12/2026: an administrator gives a member a photo; an Admin may not change a Super
    // Admin's (Noa is an Admin now, Lea still a Super Admin); a Super Admin may.
    let photo = "data:image/jpeg;base64,/9j/AAAA".to_owned();
    let set = |p: &Person, m: MemberId, photo: &str| {
        p.client.call::<_, MemberView>(
            "/v1/members",
            &MemberChange {
                member: m,
                photo: Some(photo.into()),
                ..Default::default()
            },
        )
    };
    let e = set(&noa, lea.member, &photo).unwrap_err();
    assert_eq!(e.code(), Some("forbidden"));
    let v = set(&lea, tom.member, &photo).unwrap();
    assert_eq!(v.photo.as_deref(), Some(photo.as_str()));
    let shown = |p: &Person, m: MemberId| {
        p.state()
            .members
            .iter()
            .find(|x| x.id == m)
            .and_then(|x| x.photo.clone())
    };
    assert_eq!(shown(&tom, tom.member), Some(photo.clone()));
    set(&lea, tom.member, "").unwrap();
    assert_eq!(shown(&lea, tom.member), None);
    srv.stop();
}

/// D-251: a counter kept by the server gives each number once, never under its floor; a bad
/// name is refused.
#[test]
fn counters_never_repeat() {
    use seamline_proto::org::{NextNumber, NumberReply};
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let srv = Server::start(dir);
    let mut lea = join(&srv.addr, &code, "Lea", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let next = |lea: &Person, name: &str, floor: i64| -> Result<i64, NetError> {
        lea.client
            .call::<_, NumberReply>(
                "/v1/counter",
                &NextNumber {
                    name: name.into(),
                    floor,
                    key: None,
                },
            )
            .map(|r| r.value)
    };
    assert_eq!(next(&lea, "r.quote-2026", 0).unwrap(), 1);
    assert_eq!(next(&lea, "r.quote-2026", 0).unwrap(), 2);
    // Carried on from another tool: never under the floor, then on from there.
    assert_eq!(next(&lea, "r.project", 5753).unwrap(), 5753);
    assert_eq!(next(&lea, "r.project", 5753).unwrap(), 5754);
    assert_eq!(next(&lea, "r.project", 0).unwrap(), 5755);
    assert_eq!(
        next(&lea, "r.quote-2026", 0).unwrap(),
        3,
        "each counter its own"
    );
    let bad = next(&lea, "Bad Name", 0);
    assert_eq!(bad.unwrap_err().code(), Some("bad_request"));
    // S-06: a key gives back the number given for it (a lost reply asked again), without
    // moving the counter; another key takes the next one.
    let keyed = |key: &str| -> Result<NumberReply, NetError> {
        lea.client.call(
            "/v1/counter",
            &NextNumber {
                name: "r.invoice-2027".into(),
                floor: 0,
                key: Some(key.into()),
            },
        )
    };
    let a = keyed("invoice/0193a").unwrap();
    assert_eq!((a.value, a.again), (1, false));
    let again = keyed("invoice/0193a").unwrap();
    assert_eq!((again.value, again.again), (1, true));
    assert_eq!(keyed("invoice/0193b").unwrap().value, 2);
    assert_eq!(keyed("invoice/0193a").unwrap().value, 1);
    assert_eq!(
        next(&lea, "r.invoice-2027", 0).unwrap(),
        3,
        "no key: the next one"
    );
    for bad in ["", "with space", &"x".repeat(129)] {
        let e = keyed(bad).unwrap_err();
        assert_eq!(e.code(), Some("bad_request"), "{bad:?}");
    }
    // Asked again with a key the counter does not know under that name: a number of its own.
    let other: NumberReply = lea
        .client
        .call(
            "/v1/counter",
            &NextNumber {
                name: "r.quote-2026".into(),
                floor: 0,
                key: Some("invoice/0193a".into()),
            },
        )
        .unwrap();
    assert_eq!(other.value, 4);
    // S-06: every member reads how far each series went.
    let list: seamline_proto::org::CountersReply = lea
        .client
        .call("/v1/counters", &serde_json::json!({}))
        .unwrap();
    let got: Vec<(String, i64)> = list
        .counters
        .into_iter()
        .map(|c| (c.name, c.value))
        .collect();
    assert_eq!(
        got,
        vec![
            ("r.invoice-2027".into(), 3),
            ("r.project".into(), 5755),
            ("r.quote-2026".into(), 4),
        ]
    );
    srv.stop();
}

/// S-08: a server hosts a second organization under `/o/<name>`, with its own certificate
/// shared: members, invitations, counters and names stay apart; its addresses carry the path.
#[test]
fn hosted_organizations() {
    let dir = tempdir().join("data");
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let essai = App::add_org(&dir, "essai", "Bac à sable").unwrap();
    assert!(App::add_org(&dir, "essai", "Again").is_err(), "taken");
    assert!(App::add_org(&dir, "Bad Name", "Bad").is_err(), "bad name");
    let srv = Server::start(dir.clone());
    let mut lea = join(&srv.addr, &code, "Lea", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let hosted = format!("{}/o/essai", srv.addr);
    let mut sam = join(&hosted, &essai, "Sam", "sam@example-studio.com").unwrap();
    sam.sign_in(None).unwrap();
    let hello = |c: &Client| -> Hello { c.get("/v1/hello").unwrap() };
    assert_eq!(hello(&lea.client).name, "Example Studio");
    assert_eq!(hello(&sam.client).name, "Bac à sable");
    assert!(
        hello(&sam.client)
            .addresses
            .iter()
            .all(|a| a.ends_with("/o/essai"))
    );
    // Each its own members.
    let names =
        |p: &Person| -> Vec<String> { p.state().members.into_iter().map(|m| m.name).collect() };
    assert_eq!(names(&lea), vec!["Lea".to_owned()]);
    assert_eq!(names(&sam), vec!["Sam".to_owned()]);
    // An invitation of one is unknown to the other.
    let app = App::open(&dir.join(seamline_server::ORGS_DIR).join("essai")).unwrap();
    let other = app.invite("Tom", "tom@example-studio.com", ADMIN).unwrap();
    drop(app);
    assert!(join(&srv.addr, &other, "Tom", "tom@example-studio.com").is_err());
    // Counters apart.
    let next = |p: &Person| -> i64 {
        p.client
            .call::<_, NumberReply>(
                "/v1/counter",
                &NextNumber {
                    name: "dossier".into(),
                    floor: 6000,
                    key: None,
                },
            )
            .unwrap()
            .value
    };
    assert_eq!((next(&lea), next(&lea), next(&sam)), (6000, 6001, 6000));
    // A session of one opens nothing in the other.
    let mut stray = Client::new(&srv.addr, sam.client.trust.clone());
    stray.token = sam.client.token.clone();
    assert!(stray.get::<State>("/v1/state").is_err());
    // An organization not hosted: nothing answers.
    let none = Client::new(&format!("{}/o/none", srv.addr), sam.client.trust.clone());
    assert!(none.get::<Hello>("/v1/hello").is_err());
    srv.stop();
}

/// S-18 (0.5.10): a row erased then written again later is taken, an older copy is not, nor a
/// mailbox; a use of which the organization has one is held by one space, never deleted when
/// everything shared is in it.
#[test]
fn erased_rows_put_back_and_only_spaces() {
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let app = App::open(&dir).unwrap();
    let srv = Server::start_app(app, dir);
    let mut lea = join(&srv.addr, &code, "Lea", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let k = SymmetricKey::generate().unwrap();
    let make = |lea: &Person, only: Option<&str>| {
        let id = SpaceId::new();
        lea.client
            .call::<_, PushReply>(
                "/v1/spaces",
                &NewSpace {
                    id,
                    sealed: vec![1],
                    mode: SpaceMode::EndToEnd,
                    reserved: false,
                    wrapped: wrap_key(&lea.account.public(), &k, id.0.as_bytes()).unwrap(),
                    org_wrapped: None,
                    recovery_wrapped: None,
                    only: only.map(str::to_owned),
                },
            )
            .map(|_| id)
    };
    let cal = make(&lea, Some("calendar")).unwrap();
    assert_eq!(lea.state().only["calendar"], cal);
    // Another computer making it at the same time is told so.
    let e = make(&lea, Some("calendar")).unwrap_err();
    assert_eq!(e.code(), Some("only_one"));
    assert!(make(&lea, Some("Not a use")).is_err());
    // One made before 0.5.10 is named; the first named keeps it.
    let (a, b) = (make(&lea, None).unwrap(), make(&lea, None).unwrap());
    for (asked, kept) in [(a, a), (b, a)] {
        let r: OnlySpace = lea
            .client
            .call(
                "/v1/spaces/only",
                &OnlySpace {
                    only: "unfiled".into(),
                    space: asked,
                },
            )
            .unwrap();
        assert_eq!(r.space, kept);
    }
    // The shared one stays; the other may go, its use free again.
    let del = |id: SpaceId| {
        lea.client
            .call::<_, PushReply>("/v1/spaces/delete", &IdOnly { id: id.0 })
    };
    assert!(del(cal).is_err());
    del(a).unwrap();
    assert!(!lea.state().only.contains_key("unfiled"));

    let mbox = |changed| {
        let mut r = row(cal, &k, "m", "mailbox", changed, 1);
        r.kind = "mbox".into();
        r
    };
    let id = |kind: &str, id: &str| (kind.to_owned(), id.to_owned());
    let push = |rows: Vec<Row>, purged, again| -> PushReply {
        lea.client
            .call(
                "/v1/push",
                &Changes {
                    rows,
                    purged,
                    again,
                    ..Default::default()
                },
            )
            .unwrap()
    };
    let r = push(vec![row(cal, &k, "e", "v1", 5, 1), mbox(5)], vec![], vec![]);
    assert!(r.refused.is_empty());
    push(vec![], vec![id("entry", "e"), id("mbox", "m")], vec![]);
    // From a computer that did not know (even changed later): refused.
    let r = push(vec![row(cal, &k, "e", "v1", 9, 1)], vec![], vec![]);
    assert_eq!(r.refused_why, vec!["erased on the server"]);
    // Ctrl+Z: taken, and the others get it, not its erasure.
    let r = push(
        vec![row(cal, &k, "e", "v1", 9, 1), mbox(9)],
        vec![],
        vec![id("entry", "e"), id("mbox", "m")],
    );
    assert_eq!(r.refused, vec![id("mbox", "m")]);
    let ch: Changes = lea.client.call("/v1/pull", &Pull::default()).unwrap();
    assert!(ch.rows.iter().any(|r| r.id == "e"));
    assert_eq!(ch.purged, vec![id("mbox", "m")]);
}

/// S-19 (audit of 22/12/2026): a space re-encrypted in parts (it holds files), refused when a
/// row changed meanwhile; a backup put back gives every app its rows again and takes back what
/// was written since; an event undone with its change leaves the log whole.
#[test]
fn rekeyed_in_parts_and_restored_for_every_app() {
    let dir = tempdir();
    let code = App::init(&dir, "Example Studio", &[]).unwrap();
    let app = App::open(&dir).unwrap();
    let srv = Server::start_app(app.clone(), dir);
    let mut lea = join(&srv.addr, &code, "Lea", "lea@example-studio.com").unwrap();
    lea.sign_in(None).unwrap();
    let (k, k2) = (
        SymmetricKey::generate().unwrap(),
        SymmetricKey::generate().unwrap(),
    );
    let s = SpaceId::new();
    let wrapped = |k: &SymmetricKey| wrap_key(&lea.account.public(), k, s.0.as_bytes()).unwrap();
    let _: PushReply = lea
        .client
        .call(
            "/v1/spaces",
            &NewSpace {
                id: s,
                sealed: vec![1],
                mode: SpaceMode::EndToEnd,
                reserved: false,
                wrapped: wrapped(&k),
                org_wrapped: None,
                recovery_wrapped: None,
                only: None,
            },
        )
        .unwrap();
    let push = |rows: Vec<Row>| -> PushReply {
        lea.client
            .call(
                "/v1/push",
                &Changes {
                    rows,
                    ..Default::default()
                },
            )
            .unwrap()
    };
    let blob = |k: &SymmetricKey, changed, gen_| Row {
        kind: "blob".into(),
        ..row(s, k, "f.0", "bytes", changed, gen_)
    };
    push(vec![
        row(s, &k, "a", "v1", 5, 1),
        row(s, &k, "b", "v1", 5, 1),
        blob(&k, 5, 1),
    ]);
    let backup = lea.client.send("GET", "/v1/backup", None).unwrap().body;
    assert!(backup.starts_with(b"SQLite format 3"));

    let part = |first, rows: Vec<Row>| {
        lea.client.call::<_, PushReply>(
            "/v1/spaces/rekey-rows",
            &RekeyRows {
                space: s,
                key_gen: 2,
                first,
                rows,
            },
        )
    };
    let finish = |rows: Vec<Row>| {
        lea.client.call::<_, PushReply>(
            "/v1/spaces/rekey",
            &Rekey {
                space: s,
                key_gen: 2,
                sealed: vec![2],
                mode: SpaceMode::EndToEnd,
                wraps: vec![Wrap {
                    space: s,
                    member: lea.member,
                    wrapped: wrapped(&k2),
                    key: None,
                }],
                org_wrapped: None,
                recovery_wrapped: None,
                rows,
                staged: true,
            },
        )
    };
    // A part from an attempt given up is dropped by the next first part.
    part(true, vec![row(s, &k2, "gone", "x", 5, 2)]).unwrap();
    part(true, vec![blob(&k2, 5, 2)]).unwrap();
    // One is missing, then one was changed since it was read: nothing is touched.
    assert!(finish(vec![row(s, &k2, "a", "v1", 5, 2)]).is_err());
    push(vec![row(s, &k, "b", "v2", 9, 1)]);
    part(false, vec![row(s, &k2, "a", "v1", 5, 2)]).unwrap();
    assert!(finish(vec![row(s, &k2, "b", "v1", 5, 2)]).is_err());
    finish(vec![row(s, &k2, "b", "v2", 9, 2)]).unwrap();
    let pull = |since| -> Changes {
        lea.client
            .call(
                "/v1/pull",
                &Pull {
                    since,
                    ..Default::default()
                },
            )
            .unwrap()
    };
    let ch = pull(0);
    assert_eq!(ch.rows.len(), 3);
    for r in &ch.rows {
        assert_eq!(r.key_gen, 2);
        let aad = format!("cleis/entry/{}/{s}", r.id);
        assert!(seamline_crypto::open(&k2, aad.as_bytes(), &r.sealed).is_ok());
    }
    // A file's pieces left out when asked so.
    let lazy: Changes = lea
        .client
        .call(
            "/v1/pull",
            &Pull {
                lazy_blobs: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(
        lazy.rows
            .iter()
            .all(|r| r.sealed.is_empty() == (r.kind == "blob"))
    );

    // Written since the backup, then the backup put back: an app that had read everything gets
    // the backup's rows again, and is told the later one is gone.
    push(vec![row(s, &k2, "later", "x", 10, 2)]);
    let read = pull(0).seq;
    let r = lea
        .client
        .send("POST", "/v1/restore", Some(&backup))
        .unwrap();
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let ch = pull(read);
    let mut ids: Vec<&str> = ch.rows.iter().map(|r| r.id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, ["a", "b", "f.0"]);
    assert!(ch.rows.iter().all(|r| r.key_gen == 1));
    assert_eq!(ch.purged, vec![("entry".to_owned(), "later".to_owned())]);
    assert!(pull(ch.seq).rows.is_empty());
    let r = push(vec![row(s, &k, "a", "v3", 20, 1)]);
    assert!(r.refused.is_empty());
    assert_eq!(pull(ch.seq).rows.len(), 1);

    // The log: a change undone after its event was written.
    {
        let conn = app.db.lock().unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        app.record(
            &conn,
            Event {
                seq: 0,
                at: seamline_proto::now(),
                member: None,
                device: String::new(),
                action: Action::Edited,
                space: None,
                item: None,
                detail: None,
                note: String::new(),
            },
        )
        .unwrap();
        tx.rollback().unwrap();
    }
    push(vec![row(s, &k, "a", "v4", 30, 1)]);
    let i: Integrity = lea.client.call("/v1/log/verify", &()).unwrap();
    assert!(i.intact, "{:?}", i.problem);
}
