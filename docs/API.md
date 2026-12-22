# Seamline — changements visibles par les applis

Ce que chaque version change pour Cleis, Reelin et les applis à venir : routes, champs, comportements.
Règle (S-03) : ajout seulement, `#[serde(default)]`, jamais de renommage ; une appli suit en changeant
son étiquette. Détails et raisons : `docs/DECISIONS.md`.

## v0.5.10 (non publiée)

| Quoi | Changement | Ce que l'appli fait |
| --- | --- | --- |
| `POST /v1/push` | `Changes.again` : `Vec<(sorte, id)>`, les lignes de `rows` réécrites par une appli qui savait qu'elles étaient effacées (Ctrl+Z après une suppression) : le serveur les reprend et oublie l'effacement (S-18). Sans `again`, une ligne effacée reste refusée (« erased on the server »). `mbox` jamais repris. | `Changes` reçoit un champ : ajouter `again` (ou `..Default::default()`) aux constructions. |
| `NewSpace.only` | `Option<String>` : l'usage d'un espace unique (`calendar`, `unfiled`, `admins`… : 1 à 32 lettres minuscules, chiffres ou points) ; refusé `409 only_one` quand un autre espace le tient déjà | Le donner à la création ; sur `only_one`, prendre l'espace de `State.only`. Ajouter `only: None` aux constructions. |
| `State.only` | `BTreeMap<String, SpaceId>` : quel espace tient chaque usage | Toujours employer cet espace pour l'usage. |
| `POST /v1/spaces/only` | Nouvelle écriture (droit `Manage`, clé de l'espace) `OnlySpace {only, space}` → `OnlySpace` : nomme l'espace d'un usage pour une organisation d'avant 0.5.10 ; le premier nommé reste, la réponse dit lequel | Une fois par usage absent de `State.only`. |
| `POST /v1/spaces/rekey-rows` | Nouvelle écriture (droit `Manage`, clé de l'espace) `RekeyRows {space, key_gen, first, rows}` : une partie des lignes d'un espace, scellées avec sa prochaine clé, gardées de côté (S-19) ; `first` retire ce qu'un essai précédent a laissé. Pas dans un dossier partagé. | Envoyer un espace qui tient des fichiers par parties de 16 Mio au plus, puis `/v1/spaces/rekey` avec `staged: true` et le reste. `404` / `405` : serveur plus ancien, tout dans une requête. |
| `Rekey.staged` | Les autres lignes ont été envoyées avant | Ajouter `staged: false` aux constructions. |
| `POST /v1/spaces/rekey` | Refusé (« The space changed meanwhile ») aussi quand une ligne du serveur est plus récente que celle envoyée | Synchroniser, puis recommencer. |
| `POST /v1/restore` | Les lignes reviennent avec de nouveaux numéros de changement, celles écrites depuis la sauvegarde partent dans `Changes.purged` | Rien : la synchronisation suivante donne l'état restauré. |
| `POST /v1/restore`, `GET /v1/backup`, `GET /v1/storage/file` | Plus de limite de taille : envoyés et reçus au fil de l'eau (S-20 ; 256 Mio au plus avant). Longueur toujours donnée | `Client::upload` et `Client::download` (fichier à fichier) ; `Client::send` garde sa limite de 256 Mio pour une réponse. |
| `POST /v1/members/revoke` | Annule aussi les invitations faites par le membre retiré (S-20) ; pas dans un dossier partagé | Rien : elles sortent de `State.invites`. |
| `POST /v1/server-update`, `/v1/server-update/archive` | Refusés (`forbidden`) à une organisation hébergée (`/o/<nom>`) | Rien. |
| `POST /v1/spaces/delete` | Refusé (`forbidden`) pour l'espace `calendar` et l'espace `admins` (`KEPT_SPACES`) : ils tiennent ce que toute l'organisation partage | Ne pas proposer Supprimer pour eux. |

## v0.5.9 (21/12/2026)

Same API as 0.5.8 (0.5.8 was never built: its `Cargo.lock` was out of date).

## v0.5.8 (21/12/2026)

| Quoi | Changement | Ce que l'appli fait |
| --- | --- | --- |
| `GET /v1/logs` | Nouvelle lecture (admins) : `ServerLogs {lines: [ServerLogLine {at, level, source, message, detail, member}]}`, le plus récent d'abord, 30 jours gardés (S-17) | Cleis 0.5.6 : Réglages › Logs › Server. |
| `PushReply.refused_why` | `Vec<String>`, dans l'ordre de `refused` : pourquoi chaque ligne a été refusée (« old key generation (sent 3, server 4) », « older than the server's copy »…) | Le journal du poste le montre. |

## v0.5.7 (21/12/2026)

| Quoi | Changement | Ce que l'appli fait |
| --- | --- | --- |
| `POST /v1/join` | Le coffre d'un membre retiré peut rejoindre de nouveau : un nouveau membre (S-16) ; « This vault already belongs to the organization » seulement pour un membre encore là | Rien : une invitation ordinaire suffit. |
| `members.account_public` d'un membre retiré | Remplacé par une clé à lui (jamais celle d'un coffre) au retrait ou à la nouvelle adhésion | Rien : la connexion d'un membre retiré passe par son id et répond toujours `revoked`. |
| `seamline-server member-purge --data DIR --email EMAIL` | Ligne de commande : efface du serveur les membres retirés à cette adresse (clés, accès, codes, sessions) ; le journal garde leurs événements ; un membre encore là n'est jamais effacé | Rien. |

## v0.5.6 (18/12/2026)

Comme v0.5.5, qui n'a jamais été publiée (son étiquette est sur `35cf73d`, avant `Storage.stack`) ; les applis prennent l'étiquette v0.5.6.

| Quoi | Changement | Ce que l'appli fait |
| --- | --- | --- |
| `GET /v1/stack/index` | Nouvelle lecture (droit `Fill`) : `{files: [{path, hash, size, written}]}`, chaque fichier du dossier `Stack` du serveur ; `written` : le SHA-256 qu'une appli y a écrit (absent : posé à la main) ; `hash != written` : changé sur la machine du serveur (S-15) | Cleis 0.5.4 : tour du Stack de l'organisation. |
| `POST /v1/stack/put` | Nouvelle écriture (droit `Edit`) `{path, data}` (corps de 160 Mio au plus, `data` en base64) : fichier écrit (chemin en `/`, sans `..` ni nom caché) ; refusé quand le fichier a changé sur la machine du serveur sans avoir été repris | Écrire les dossiers Readable. |
| `POST /v1/stack/get` | `{path, take}` → `{path, hash, data, taken}` ; `take` : la modification est prise par cette appli seule (`taken` faux si une autre l'a prise) | Reprendre une page, un tableau ou un fichier changé sur le serveur. |
| `POST /v1/stack/remove` | `{path, hash}` → vrai si retiré ; refusé (faux) si le fichier a changé depuis | Retirer ce qui n'est plus dans le Stack. |

## v0.5.5 (18/12/2026)

| Quoi | Changement | Ce que l'appli fait |
| --- | --- | --- |
| `POST /v1/moved-in` | Nouvelle écriture (Super Admin) `MovedIn {from, at, until}` : le déplacement gardé par la nouvelle place (S-14) | Après `/v1/move-out` sur l'ancienne place, l'envoyer à la nouvelle. |
| `State.moved_in` | `Option<MovedIn>`, donné aux Super Admins | Carte « Move in progress » tirée du serveur ; `State` reçoit un champ : ajouter `moved_in: None` aux constructions. |
| `Storage.stack` | `Option<StackPlace {dir, files, bytes}>` : le Stack de l'organisation en fichiers dans le dossier des données (`<data>/Stack`), dès que le serveur le tient | Ligne Stack de Sync & backups et page Stack de l'organisation (maquette 93) ; rien tant que `None`. |
| `State.here_since` | `Option<i64>`, donné aux Admins : depuis quand cette place tient l'organisation (`restore` l'écrit ; sinon la date du fichier) | Date d'un déplacement fait avant 0.5.5 (aucun `moved_in`) : l'appli d'un Admin qui retrouve l'ancienne place (`/v1/moved` vers l'adresse actuelle) envoie `/v1/moved-in` avec cette date et `until` à 0. `here_since: None` aux constructions. |
| `POST /v1/storage/relocate` | Nouvelle écriture (Super Admin) `Relocate {to}` : le dossier des données copié vers `to` sur la même machine, puis le serveur redémarre depuis lui ; les écritures répondent `503 relocating` pendant la copie | « Move… » d'Organization's data. Suivre `GET /v1/storage` : `relocating` puis, après le redémarrage, `data_dir` nouveau ; `relocate_error` si la copie a échoué. |
| `GET` / `POST /v1/storage/folders` | Disques et dossiers de la machine du serveur (`Folders`, `DiskView`, `FolderEntry`), faire / renommer / retirer un dossier vide (`FolderChange`), Super Admin | Dialogue des disques et dossiers (maquette 61). |
| `Storage` | `relocating`, `relocate_error` ; `data_dir` et `backups_dir` sans préfixe `\\?\` | `Storage` reçoit deux champs : `..Default::default()` dans les constructions. |
| `CopySpec` | `kind` `smb` (hôte, `path` = partage puis dossiers, compte du NAS) ; WebDAV en `http://` pour une adresse privée seulement | Copies vers un NAS du réseau local. Refus `bad_request` hors du réseau local. |
| `seamline-net` | `is_private_host`, `Client::request_plain` (HTTP simple, adresses privées seulement) | Place NAS de l'appli en `http://` local. |

## v0.5.4 (17/12/2026)

| Quoi | Changement | Ce que l'appli fait |
| --- | --- | --- |
| `POST /v1/pull` | `Pull.lazy_blobs` (défaut faux) : les morceaux de fichiers (`blob`) arrivent sans leurs octets (S-13) | Une appli qui ne garde rien de l'organisation le met à vrai et demande les octets à l'ouverture d'un fichier. `Pull` dérive `Default` : ajouter `..Default::default()` aux constructions. |
| `POST /v1/pieces` | Nouvelle lecture `{ids}` → les lignes `blob` de ces ids dans les espaces du membre (au plus `PULL_BYTES` par réponse) | Redemander le reste tant que la réponse n'est pas vide et qu'il en manque. |
| `GET /v1/storage` | Nouvelle lecture (permission Backups) : dossier des données, taille, dossier des sauvegardes, `backups` (serveur et copies, la plus récente d'abord, `by` pour Back up now), `copies` (sans secret) | Settings › Sync & backups de l'organisation (maquette 91 de Cleis). |
| `POST /v1/storage/backup` | Back up now : sauvegarde du serveur, copiée ensuite à chaque copie ; rend `Storage` | Bouton Back up now. |
| `GET /v1/storage/file?name=` | Octets d'une sauvegarde du serveur (scellés comme `/v1/backup`) | Download. |
| `POST /v1/storage/restore`, `/v1/storage/delete` | `{name}` : une sauvegarde du serveur remise (comme `/v1/restore`) ou effacée | Restore…, Delete. |
| `POST /v1/storage/copies` | `CopyChange {spec, id, remove}` : ajout, Move… (`id` + `spec`, secret gardé s'il n'est pas redonné), Disconnect (`remove`). SFTP (clé de la machine gardée au premier contact) ou WebDAV `https://` (certificat épinglé au premier contact) ; secrets gardés dans `seamline-server.toml` | Add a copy, Move…, Disconnect. Une place injoignable est refusée (`bad_request`). |
| `AccessRule` | `again_secs: Option<u32>` (30 s à un jour) ; `again()` rend le délai en secondes (`again_secs`, sinon `again_hours` × 3600) ; le serveur s'en sert pour `pin_ok` | Choix Lock again de la maquette 92 de Cleis ; écrire aussi `again_hours` (arrondi) pour les applis d'avant. |
| `LockParts` | `mail`, `billing` (défaut faux) ; `KEYS` a six entrées | Onglets qui se ferment au verrouillage. |

## v0.5.3 (17/12/2026)

| Quoi | Changement | Ce que l'appli fait |
| --- | --- | --- |
| `POST /v1/server-update/archive?version=&name=&sum=` | Nouvelle écriture (Super Admin) : le corps est l'archive `Seamline-Server-<v>-<sha>.zip` lue sur GitHub par l'appli, `sum` sa ligne de `SHA256SUMS` (hex, 64 caractères). Le serveur vérifie la somme puis s'installe comme avec `POST /v1/server-update` ; même suivi par `GET /v1/server-update` (S-10) | Facultatif : quand la mise à jour échoue parce que le serveur ne joint pas GitHub (`GitHub: …` dans l'erreur), l'appli télécharge l'archive et l'envoie. Un serveur d'avant 0.5.3 répond 404. |

## v0.5.1 (16/12/2026)

| Quoi | Changement | Ce que l'appli fait |
| --- | --- | --- |
| `POST /v1/counter` | `NextNumber.key` facultative (1 à 128 caractères ASCII visibles) ; `NumberReply.again` vrai quand le numéro avait déjà été donné pour cette clé (S-06) | Rien si elle ne s'en sert pas. Si elle construit `NextNumber`, ajouter `key: None`. Pour une suite sans trou (factures), envoyer l'identifiant de la pièce comme clé et redemander après une coupure. |
| `POST /v1/counters` | Nouvelle lecture : `{counters: [{name, value}]}`, tout membre (S-06) | Facultatif : montrer le prochain numéro, exporter les séries. |
| `POST /v1/spaces/owner` | Nouvelle écriture `{space, owner}` : le propriétaire d'un espace réservé le passe à un Super Admin déjà membre (S-07) | Facultatif : bouton « Transférer » dans la gestion d'un espace réservé. Refus : `forbidden` (pas le propriétaire), `bad_request` (pas Super Admin, pas membre, espace non réservé). |
| Organisations hébergées | Un serveur sert d'autres organisations sous `/o/<nom>` (S-08) | `seamline-net` 0.5.1 accepte une adresse `hôte:port/o/<nom>` et place le chemin devant chaque requête (`Client::endpoint()` le donne). `org::server_address` garde le chemin `/o/<nom>` de ce qui est saisi (`org::hosted_name_ok`). Une appli qui découpe elle-même l'adresse (hôte, port) doit passer par `endpoint()`. Les adresses de `/v1/hello` portent le chemin. |
| `seamline_proto::project` | Nouveau module : `COUNTER` (« dossier »), `normalize`, `same`, `value` (S-05) | Comparer les numéros de projet entre applis par `same`, tirer un numéro par le compteur `COUNTER`. |

## v0.5.0 (14/12/2026)

Sortie de Cleis : protocole et données de Cleis Server 0.4.6. Sortes `r.…` de Reelin acceptées
(`is_record_kind`), `SpaceInfo::app`, `POST /v1/counter` (D-251 de Cleis).
