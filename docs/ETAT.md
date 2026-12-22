# Seamline — état

## 22/12/2026 — 0.5.10 en préparation (S-18, S-19 et S-20 : audit)
0.5.9 est publiée et installée sur le serveur du bureau. 0.5.10 : espaces uniques tenus par le
serveur, élément effacé puis remis, droits Windows par SID. Pas d'étiquette ni de build avant
l'accord de l'utilisateur (audit de Cleis et Seamline d'abord). Cleis suit (D-310), pris par
`rev` en attendant l'étiquette.

## 18/12/2026 — 0.5.5 en préparation (S-14)
Retours de Cleis 0.5.3 : déplacement gardé par la nouvelle place (`/v1/moved-in`), dossier des
données changé sur la même machine (`/v1/storage/relocate`, pointeur, dossiers de la machine),
copies vers un NAS local (SMB, WebDAV `http://` privé). Essayé contre un vrai Samba et un vrai
WebDAV (essais `#[ignore]`). Étiquette à poser quand l'utilisateur valide ; Cleis suit.
CI du 18/12 : `vendor/sspi` (S-14, RUSTSEC-2023-0071) ; dossier visé comparé à l'ancien même
s'il n'existe pas encore (Windows, `\\?\`). Cleis : `[patch.crates-io] sspi` vers ce dépôt.
Ensuite : Stack de l'organisation écrit et relu par le serveur.

## 17/12/2026 — 0.5.4 en préparation (S-13)
L'organisation sur son serveur seulement (Cleis maquette 91, option A) : `Pull.lazy_blobs` et
`/v1/pieces`, `/v1/storage*` (dossier et taille des données, sauvegardes du serveur, Back up
now, Download, Restore, Delete, copies SFTP / WebDAV faites par le serveur, `storage.rs`).
Essais : `big_pulls_come_in_parts` (fin), `backups_kept_by_the_server`. Pas encore étiquetée :
Cleis doit suivre (stockage en mémoire, passage à 0.5.3).

## 17/12/2026 — 0.5.3
S-10 : `POST /v1/server-update/archive`, l'archive apportée par l'appli quand le serveur ne joint
pas GitHub (« GitHub: timeout: connect » vu sur un serveur du bureau). 0.5.2 publiée complète
(Build de GitHub, `macos-arm64` compris ; `ci: make no archive when a macOS server is missing`
après l'étiquette). Le NAS passe à 0.5.3 à la main (paquet QNAP, `CLAUDE.md`) ; ensuite Cleis
apporte l'archive lui-même si besoin.

## 17/12/2026 — 0.5.2
La 0.5.1 publiée est le brouillon incomplet (archive sans `macos-arm64`) ; le complet a été
supprimé. 0.5.2 = le même code, construit entier sur le PC et l'iMac (`tools/local/release.ps1`),
le Build de GitHub lancé par `tag.yml` annulé aussitôt (sinon deux brouillons). Cleis 0.5.2 la
prend. Adresse et compte du NAS sortis de `CLAUDE.md` (doc projet `claude/nas-seamline.md`).

## 16/12/2026 — 0.5.1 (besoins de Reelin)
Fait : S-06 (clé de reprise du compteur, `/v1/counters`), S-07 (transfert de propriété d'un
espace réservé), S-08 (organisations hébergées sous `/o/<nom>`, `org-add`, client réseau), module
`project` (S-05). Changements visibles par les applis : `docs/API.md`. Cleis n'a rien à changer
pour suivre : tout est ajouté, rien n'est renommé ; il en profite en passant à l'étiquette
`v0.5.1` (seul `NextNumber` reçoit un champ `key`, à mettre à `None` s'il le construit).
- Version : étiquette `v0.5.1` sur `b3fdfce` (Tag), Build sur GitHub. Premier passage : le Mac
  Apple silicon de GitHub n'est pas venu (job annulé) et l'archive est partie sans lui ; relance
  des jobs échoués : complète, mais dans un **second brouillon**. À faire par l'utilisateur :
  supprimer le premier brouillon (incomplet, sans `macos-arm64`), publier le second
  (`SHA256SUMS` vérifié), retirer l'étiquette `v0.6.0` posée par erreur (S-09). Serveur
  Apple silicon aussi construit sur l'iMac en secours (même commit), non utilisé.
- Sur le NAS : installer `SeamlineServer_0.5.1_x86_64.qpkg` à la main (CLAUDE.md) ; l'entreprise
  d'essai de Reelin se crée ensuite par `org-add` (S-08).

## 14/12/2026 — création (0.5.0 en cours)
Dépôt créé par l'utilisateur ; le serveur, le chiffrement, le client réseau et les formats
partagés sortent de Cleis avec leur historique (Cleis D-257, choix de 17:05 : tout d'un coup,
historique filtré, noms `seamline-*`).
- Fait : extraction (`git filter-repo`, adresse personnelle d'un commit de fusion remplacée par
  l'adresse noreply de matv-studio), renommage, compatibilité avec un serveur installé par Cleis
  (S-02), CI, Build (S-04), tag.
- v0.5.0 étiquetée sur `42ed515`, brouillon fait par Build ; le job macOS Apple silicon a été
  annulé faute de machine GitHub et l'archive est partie sans lui : serveur construit sur l'iMac
  (`--target aarch64-apple-darwin`, signé ad hoc), ajouté à l'archive et `SHA256SUMS` renvoyés par
  le `gh` du PC (`--clobber`). Build corrigé ensuite (`49e441c`) : plus d'archive quand un serveur
  manque. Cleis 0.4.7 en dépend.
- Sur le NAS : installer `SeamlineServer_0.5.0_x86_64.qpkg` à la main (CLAUDE.md).
- En suspens : dépôt public ou privé (S-04) ; formats de Cleis partagés avec Reelin (contacts,
  facturation) restés dans `cleis-core` (Cleis D-257).
