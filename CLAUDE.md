# Seamline — mémoire du dépôt

Cœur de l'environnement d'applis Seamline (Cleis, Reelin, et celles à venir) : serveur commun et
formats qu'elles échangent avec lui et entre elles. Ne pas nommer l'organisation GitHub dans le
README ni la description (demande du 15/12/2026). Rust. Dépôt `matv-studio/Seamline`, sorti de Cleis le 14/12/2026 avec son historique
(Cleis D-257).

## Reprise
1. Lire `docs/ETAT.md` puis `docs/DECISIONS.md` (S-01…) ; `docs/API.md` dit aux applis ce que
   chaque version change pour elles (à tenir à jour à chaque ajout de route ou de champ). Les décisions du temps de Cleis gardent
   leur numéro de Cleis (`matv-studio/Cleis`, `docs/DECISIONS.md` : D-32, D-59, D-63, D-78,
   D-185, D-192, D-193, D-200, D-207, D-255…).
2. Outils : Rust stable (`rust-toolchain.toml`), `cargo test --workspace`,
   `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --all --check`. Exporter
   `CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only
   CARGO_PROFILE_TEST_DEBUG=line-tables-only` (disque du conteneur).
3. Serveur : `cargo run -p seamline-server -- init --data DIR --org NOM` puis
   `run --data DIR --listen 127.0.0.1:8443` ; `install [--print]`, `backup`, `restore`,
   `invite`, `status` ; guide `deploy/README.md`.
4. Une appli dépend d'une étiquette : changer le serveur, puis une version de Seamline, puis
   l'étiquette dans l'appli (S-03). Tout changement de `seamline-proto` est un changement de
   protocole : ajout seulement (`#[serde(default)]`), jamais de renommage.

## Règles
- Auteur des commits : `Claude <noreply@anthropic.com>` ; aucun nom ni adresse personnelle dans
  l'historique. Messages en anglais, à l'impératif, préfixés par la zone (`server: …`,
  `proto: …`, `crypto: …`, `net: …`, `ci: …`, `docs: …`), terminés par `Co-Authored-By` et
  `Claude-Session`.
- Une seule branche : `main`, verte (CI à chaque poussée). Pas de PR.
- Version : `version` du `Cargo.toml` de l'espace de travail ; **chaque mise à jour monte de
  0.0.1** (0.5.0 → 0.5.1 → 0.5.2…, demande du 16/12/2026), quel que soit le contenu ; notes en anglais dans
  `docs/notes/vX.Y.Z.md` ; **quand l'utilisateur valide**, `gh api -X POST
  repos/matv-studio/Seamline/actions/workflows/tag.yml/dispatches -f ref=main -f
  'inputs[version]=vX.Y.Z' -f 'inputs[commit]=<sha>' -F 'inputs[build]=false'` (étiquette
  seule), puis **tout se construit sur le PC et l'iMac** (demande du 17/12/2026, S-12) :
  `tools/local/release.ps1 -Version vX.Y.Z` sur le PC (Windows, Linux et QNAP dans WSL, les deux
  Mac sur l'iMac en même temps, archive, `SHA256SUMS`, brouillon), lancé par la machine
  virtuelle du PC comme pour Cleis (doc projet `claude/build-ci-versions.md`). Le Build de
  GitHub (`inputs[build]=true`) reste le secours quand une machine manque.
  L'utilisateur publie. Dossiers des builds sur le PC : `C:\MATV_LOCAL\_Interne\Seamline\ci\`
  (`depot\`, `versions\vX.Y.Z\`, `checks\`, `scripts\`, `_obso\`), rangés par `tools/local/tidy.ps1`
  de Cleis (`-App Seamline`). Une version construite sur GitHub (Build de `tag.yml`) : ses
  fichiers aussi téléchargés dans `versions\vX.Y.Z\dist\` du PC (demande du 17/12/2026).
- Chiffrement : aucune primitive écrite à la main ; tout passe par `seamline-crypto` (octet de
  version en tête) ; toute combinaison nouvelle reçoit un essai avec un vecteur officiel.
- Chaînes de protocole (`cleis/log/v1`, `cleis/sign-in/v1`, `cleis/escrow/`…) : jamais
  changées (S-02).
- Données d'essai fictives (`example-*.com`, numéros en `99 00`). Pas de dépense sans accord.
- Code repris d'un projet tiers : mention dans le fichier et dans `THIRD_PARTY.md`.

## Serveur du NAS : mise à jour à la main
Paquet copié par l'utilisateur dans le dossier personnel du compte SSH du NAS (adresse, compte et
chemins : doc projet `claude/nas-seamline.md` ; jamais dans ce dépôt public), `sudo`
obligatoire. Commande, en SSH sur le NAS :
`sudo sh <dossier>/SeamlineServer_X.Y.Z_x86_64.qpkg; sudo /etc/init.d/SeamlineServer.sh start`
La première fois, le paquet arrête et éteint `CleisServer` et garde son dossier de données
(`/share/CACHEDEV1_DATA/.cleis-server`) ; `CleisServer` se retire ensuite d'App Center.

## Carte du code
- `crates/seamline-crypto` — Argon2id, AES-256-GCM, X25519 (enveloppe de clés), Ed25519,
  empreintes, RS256 (`rs256`, `ring`).
- `crates/seamline-proto` — `org` (types de l'API, rôles, politique, accès, invitations,
  adresses, compteurs), `journal` (journal chaîné et signé), `ids`, `totp`, `text::fold`,
  `RECORD_KINDS` / `is_record_kind` (sortes `r.…` de Reelin), `project` (numéro de projet
  commun, S-05).
- `crates/seamline-net` — client HTTPS des applis (rustls, certificat épinglé, HTTP/1.1) ;
  `Client::endpoint` sépare `hôte:port` du chemin d'une organisation hébergée (S-08).
- `crates/seamline-server` — `api.rs` (requêtes), `db.rs` (schéma, journal), `tls.rs`,
  `config.rs` (`seamline-server.toml`), `delivery.rs` (SMS), `oidc.rs`, `addresses.rs`,
  `selfupdate.rs` (mise à jour par l'archive de la version), `local.rs` (l'API rejouée dans une
  appli pour un dossier partagé), `main.rs` (ligne de commande, services) ; essais
  `tests/flow.rs`, `tests/local.rs`.
- `packaging/qnap` (paquet `SeamlineServer`, QDK hors dépôt), `deploy` (Docker, guide),
  `tools/local` (version sur le PC et l'iMac), `tools/licenses.py`.

## Pièges
- Organisations hébergées (S-08) : `<data>/orgs/<nom>`, servies sous `/o/<nom>` par
  `serve_with` ; leur certificat est recopié de celui du serveur à chaque `open_hosted`. Toute
  nouvelle route vaut pour toutes ; un chemin écrit en dur côté serveur (adresses données aux
  applis) ajoute `App::prefix`.
- Paquet QNAP : `.qpkg` construit avec le QDK (GPL, hors dépôt) ; il termine par le code 10
  qu'il soit installé ou non : vérifier `/etc/init.d/SeamlineServer.sh`. Serveur Linux
  statique : `musl-tools` + `--target x86_64-unknown-linux-musl` (arm64 : `cargo zigbuild`).
- Organisation déplacée (D-185) : l'ancien serveur garde `meta moved_to` et répond `410 moved`
  à tout sauf `/v1/hello` et `/v1/moved` ; `restore` efface `moved_to`.
- Mises à jour en direct (D-192) : `App::changes` levé après chaque POST d'écriture ; une route
  de lecture nouvelle va dans `reads_only`.
- Autres ordinateurs d'un membre (D-193) : clé de chaque ordinateur dans `member_keys`, copies
  dans `key_access` / `key_admin` / `key_super` ; toute requête qui donne ou retire une clé
  pense aux autres ordinateurs.
- Rejeu d'un dossier partagé : une règle d'acceptation nouvelle vaut `replaying().is_none()`
  (toutes les copies répondent pareil, S-19).
- Copie du fichier : `App::copy_into` (connexion à elle), jamais `VACUUM INTO` sous `App::db`.
- Espaces réservés (D-207) : `owner_of`, `guard_reserved` ; tout chemin qui retire un Super
  Admin remet `spaces.owner` à NULL.
- Envoi (D-187) : `App::config()` (copie) et `App::set_sending` (réécrit le fichier) ; jamais
  `App::settings` en écriture ailleurs.
- Build sur GitHub : relancer les jobs échoués (`gh run rerun --failed`) crée un second brouillon
  au lieu de compléter le premier ; la session ne peut ni supprimer un brouillon ni une étiquette
  (l'utilisateur le fait).
- Mise à jour (D-255) : l'archive `Seamline-Server-<version>-<sha>.zip` et `SHA256SUMS` d'une
  version publiée ; `selfupdate::named_in_zip` donne le paquet du journal.
- Essai SFTP / réseau : jamais un vrai service depuis un essai.
