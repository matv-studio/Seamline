# Seamline — décisions

Les décisions du serveur prises quand il faisait partie de Cleis gardent leur numéro de Cleis
(D-32, D-59, D-63, D-78, D-185, D-192, D-193, D-200, D-207, D-255…) : elles restent dans
`docs/DECISIONS.md` de Cleis. Celles de Seamline sont numérotées S-01, S-02…

- **S-01 (14/12/2026) — Numéros de version.** Seamline reprend après la dernière version du
  serveur dans Cleis (0.4.6) : première version 0.5.0, pour qu'aucune comparaison de versions
  (mise à jour du serveur, appli) ne la prenne pour plus ancienne. Ses versions sont les
  siennes ; une appli dépend d'une étiquette précise.
- **S-02 (14/12/2026) — Noms changés, installations existantes gardées.** Binaire
  `seamline-server`, service `seamline-server` (systemd), `studio.matv.seamline-server`
  (launchd), `SeamlineServer` (Windows, QNAP), fichier `seamline-server.toml`, variable
  `SEAMLINE_DATA`. Un serveur installé du temps de Cleis continue : `CLEIS_DATA` lu,
  dossier de données ancien pris quand le nouveau n'a pas de `server.db`, `cleis-server.toml`
  lu quand il est seul, ancien service arrêté et retiré par `install` ; le paquet QNAP
  `SeamlineServer` arrête et éteint `CleisServer` et garde son dossier (`Data` de
  `CleisServer`, sinon `<volume>/.cleis-server`). Les chaînes de protocole (domaines de
  signature `cleis/…`) ne changent pas : les changer casserait les organisations existantes.
  - En suspens : retirer `CleisServer` d'App Center reste à faire à la main.
- **S-03 (14/12/2026) — Dépendance des applis.** Cleis et Reelin dépendent de Seamline par une
  étiquette git (`tag = "vX.Y.Z"`), changée volontairement ; l'API reste `/v1`, ses ajouts
  compatibles. Les builds des applis prennent les serveurs à livrer avec elles (NAS, serveur
  hébergé sur l'ordinateur) dans l'archive de la version de Seamline qu'elles visent.
- **S-04 (14/12/2026) — Builds.** CI : Linux (format, analyse, essais, audit) ; Windows seulement
  si le dépôt est public (minutes gratuites). Version : workflow Build (Linux musl x86_64 et
  arm64, paquets QNAP, archive, brouillon) ; Windows et macOS sur GitHub seulement si public,
  sinon construits sur le PC et l'iMac (comme Cleis, D-188).
- **S-05 (15/12/2026, demande de 11:40) — Seamline, cœur des applis ; projets communs.**
  Seamline est présenté comme le cœur de l'environnement d'applis Seamline (Cleis, Reelin, et
  celles à venir), sans nommer l'organisation GitHub (README, description). À prévoir : le
  numéro de dossier d'un projet est une clé partagée entre applis. Dans Cleis, les tableaux de
  projets d'une même organisation qui portent le même numéro forment un seul projet (ses
  tâches s'ajoutent dans chacun) ; le même numéro relie ce projet au projet de Reelin. Format
  commun dans `seamline-proto` (ajout seulement : un module `project` avec le numéro normalisé
  et une fonction de comparaison), décidé quand Reelin s'y branche.
  - Fait en 0.5.1 (16/12/2026) : `seamline_proto::project` : `COUNTER` (« dossier », le compteur
    commun des numéros de projet), `normalize` (espaces retirés, capitales, zéros de tête retirés
    d'un numéro tout en chiffres), `same`, `value`.
- **S-06 (16/12/2026, besoin de Reelin) — Compteur : clé de reprise, lecture.** La loi demande
  aux factures une suite chronologique et continue, sans trou (CGI, ann. II, art. 242 nonies A).
  `POST /v1/counter` avançait d'un pas à chaque appel : une réponse perdue, redemandée, laissait un
  trou. `NextNumber.key` (facultative, 1 à 128 caractères ASCII visibles) nomme ce que le numéro
  numérote (l'identifiant d'une facture) ; redemandé avec le même compteur et la même clé, le
  serveur redonne le même numéro (`NumberReply.again`), sans avancer. Table `counter_keys`
  (compteur, clé, numéro, date). `POST /v1/counters` (lecture, tout membre) : chaque compteur et
  son dernier numéro, pour montrer le prochain numéro ou exporter une organisation avec ses
  séries. Ajout seulement : un client sans clé garde l'ancien comportement.
- **S-07 (16/12/2026, besoin de Reelin, D-29 de Reelin) — Transfert de propriété d'un espace
  réservé.** D-207 de Cleis ne permettait pas de passer un espace réservé d'un Super Admin à un
  autre : quand le propriétaire en sortait, il revenait à tous les Super Admins. `POST
  /v1/spaces/owner` `{space, owner}` : par le propriétaire (ou tout Super Admin quand l'espace
  n'en a plus), vers un Super Admin déjà membre de l'espace. Les clés ne changent pas ; la copie
  pour la clé des Super Admins reste valable. Noté au journal (« Owner changed »).
- **S-08 (16/12/2026, besoin de Reelin, D-46 et D-55 de Reelin) — Plusieurs organisations sur
  un serveur.** Une entreprise d'essai doit tourner sur le serveur du bureau à côté de la vraie,
  sans rien partager avec elle. Un serveur garde son organisation et peut en héberger d'autres,
  chacune dans son dossier de données `<data>/orgs/<nom>` (même schéma, même code : une base
  par organisation, donc aucun mélange possible), servie sous `/o/<nom>` avec le certificat du
  serveur (copié à chaque démarrage : une rotation les suit). `seamline-server org-add --data
  DIR --id NOM --org TITRE` la crée et donne le code d'invitation de son premier administrateur ;
  ses autres commandes prennent `--data DIR/orgs/NOM`. Sauvegardes automatiques dans
  `<sauvegardes>/orgs/<nom>`. Les applis l'atteignent à `hôte:port/o/<nom>` : `seamline-net`
  place ce chemin devant chaque requête (`Client::endpoint`) ; `org::server_address` le garde dans
  l'adresse saisie ; `/v1/hello` donne ses adresses avec ce chemin. L'organisation du serveur ne change pas : un serveur sans `orgs/` se comporte
  comme avant, et une appli construite sur 0.5.0 continue de l'atteindre ; seule une appli
  construite sur 0.5.1 peut rejoindre une organisation hébergée.
  - Écarté : une base commune avec une colonne d'organisation dans chaque table (toutes les
    requêtes à revoir, risque de fuite entre organisations).
  - En suspens : créer une organisation depuis une appli (aujourd'hui en ligne de commande, sur
    la machine du serveur) ; la retirer.
- **Prévu, non fait (16/12/2026, besoins futurs de Reelin)** : règles d'écriture par sorte
  `r.…` réglables par les administrateurs d'une appli et vérifiées par le serveur (D-28 de
  Reelin, une fois ses rôles définis) ; filtrage des lectures par sorte ; un compte « robot »
  sans fenêtre (aujourd'hui un membre ordinaire suffit).
- **S-09 (16/12/2026, demande de l'utilisateur) — Numéros de version.** Chaque mise à jour de
  Seamline monte de 0.0.1 (0.5.0, 0.5.1, 0.5.2…), quel que soit son contenu. Une étiquette v0.6.0
  posée par erreur sur `929a719` le même jour (construction annulée, rien publié) est à retirer
  par l'utilisateur : la session ne peut pas supprimer d'étiquette ; les mêmes changements sont
  v0.5.1.
- **S-10 (17/12/2026, demande de l'utilisateur) — L'archive apportée par l'appli.** Un serveur
  du bureau ne joignait pas GitHub (« GitHub: timeout: connect » après « read on GitHub ») alors
  que Cleis, sur le poste, le lisait sans peine : la mise à jour depuis l'appli échouait. `POST
  /v1/server-update/archive?version=&name=&sum=` reçoit l'archive lue par l'appli et sa ligne de
  `SHA256SUMS` ; le serveur vérifie la somme et s'installe comme s'il l'avait téléchargée (même
  journal, même suivi). La somme vient de GitHub par l'appli d'un Super Admin connecté : même
  confiance que la version qu'elle demande aujourd'hui.
  - En suspens : signer les archives (le serveur vérifierait alors l'éditeur, pas seulement la
    somme).


## S-11 — Serveur Windows sans runtime Visual C++ (17/12/2026)
- Constat : `seamline-server.exe` 0.5.2 importe `VCRUNTIME140.dll` ; sur un Windows sans le
  runtime (serveur neuf), il s'arrête sans un mot (0xC0000135) : déplacement vers un serveur
  Windows en échec, « Step 1 failed » sans détail.
- Décision : `.cargo/config.toml` lie le runtime en statique (`+crt-static`, cibles MSVC) ;
  `release.yml` et `release.ps1` refusent un exe qui nomme encore `VCRUNTIME140.dll`. Même
  garde pour les autres systèmes : Linux et QNAP (musl) refusés s'ils demandent une
  bibliothèque partagée (`readelf`, aussi dans `linux-build.sh`), macOS s'il demande une
  bibliothèque hors de `/usr/lib` et `/System/Library` (`otool -L`). Cleis note le vrai code de
  sortie du script d'installation et nomme ce cas.
- Piège : une variable `RUSTFLAGS` remplace les `rustflags` du fichier (la CI, `-D warnings`,
  ne construit pas l'exe livré).

## S-12 — Versions construites sur le PC et l'iMac (17/12/2026)
- Constat : le Mac Apple silicon gratuit de GitHub manque souvent (0.5.0, 0.5.1, 0.5.3 : job
  annulé faute de machine, archive absente, relance).
- Décision (demande de l'utilisateur) : chaque version se construit sur le PC (Windows, Linux et
  QNAP dans WSL) et l'iMac (Intel et Apple silicon en croisé, `aarch64-apple-darwin`),
  `tools/local/release.ps1` ; `tag.yml` reçoit `build` (faux : étiquette seule). Le Build de
  GitHub reste le secours.
- Vérifié le 17/12 : l'iMac a les cibles `aarch64-apple-darwin` et `x86_64-apple-darwin`, les
  Command Line Tools et 17 Go libres ; le PC 96 Go.

## S-13 — L'organisation sur son serveur seulement (17/12/2026, Cleis maquette 91)

Demande de l'utilisateur (21:45, 22:00) : les membres ne gardent rien de l'organisation sur leurs
ordinateurs (option A : lu sur le serveur, gardé en mémoire pendant que l'appli est ouverte).
Le serveur prend ce que faisaient les applis : il dit où sont ses données et leur taille, fait
ses sauvegardes (Back up now, liste, Download, Restore, Delete) et les copie lui-même en SFTP ou
en WebDAV avec les identifiants donnés à « Add a copy », gardés dans `seamline-server.toml` comme
ceux de l'envoi (D-187) ; jamais renvoyés. Les fichiers : `Pull.lazy_blobs` et `/v1/pieces`
(octets lus à l'ouverture). OneDrive et Google Drive restent faits par une appli de Super Admin
(ancienne façon). Historique d'une copie : ce qu'elle tenait à son dernier passage (en mémoire).
En suspens : copies de OneDrive / Google faites sans rien garder sur l'ordinateur (côté appli).

## S-14 — Données déplacées sur la même machine, copies du réseau local, déplacement gardé (18/12/2026, Cleis D-300)

Retours de l'utilisateur sur Cleis 0.5.3 (serveur Windows, organisation venue du NAS) :
- **Déplacement gardé par le nouveau serveur** : `POST /v1/moved-in {from, at, until}` (Super
  Admin), gardé dans `meta moved_in`, rendu aux Super Admins dans `State.moved_in`. Pourquoi :
  la carte « qui a suivi » (maquette 90 de Cleis) ne vivait que dans le coffre du Super Admin
  qui avait basculé, et seulement depuis Cleis 0.5.3.
- **Dossier des données changé sur la même machine** : `POST /v1/storage/relocate {to}` (Super
  Admin, organisation propre du serveur seulement, pas d'organisation hébergée) : le serveur
  vérifie (chemin complet, vide, ni dedans ni au-dessus), refuse toute écriture pendant la copie
  (`503 relocating`), copie tout (la base par `VACUUM INTO`), laisse un pointeur
  `seamline-data-moved.json` dans l'ancien dossier puis redémarre (Unix : `exec` ; Windows :
  le service). Le service nomme toujours l'ancien dossier : `--data` suit le pointeur (`relocate::follow`),
  et ce qui a été copié est effacé de l'ancien dossier au premier démarrage depuis le nouveau
  (`relocate::tidy`). Pourquoi pas réécrire le service : un seul mécanisme pour Windows,
  systemd, launchd, le QNAP et Docker. Échec : la copie partielle est retirée, l'erreur rendue
  par `Storage.relocate_error`. Dossiers de la machine pour le dialogue de l'appli (maquette 61
  de Cleis) : `GET /v1/storage/folders?at=`, `POST /v1/storage/folders` (faire, renommer, retirer
  un dossier vide). Chemin affiché sans le préfixe `\\?\` de Windows (`relocate::shown`).
- **Copies vers un NAS du réseau local**, les trois voies choisies par l'utilisateur :
  `smb` (partage réseau par le client Rust `smb`, sans monter le partage : même chose sous
  Windows, Linux, le QNAP et le Mac ; écrit sous un nom `.part` puis renommé ; essayé contre un
  vrai Samba), WebDAV en `http://` pour une adresse privée seulement
  (`seamline_net::is_private_host`, `Client::request_plain` ; essayé contre un vrai serveur
  WebDAV), WebDAV en `https://` avec le certificat épinglé à la première connexion (déjà là).
  Un partage SMB ou une adresse `http://` hors du réseau local est refusé.
- `smb` 0.13 fixe `sspi =0.23.1`, qui fixe `rsa =0.10.0-rc.18` (RUSTSEC-2023-0071, attaque
  Marvin) et faisait redescendre `russh` à 0.65.1 : `sspi` 0.23.1 est copié dans `vendor/sspi`
  (seul son `Cargo.toml` change : `rsa` 0.10, `picky` 7.0.1) et pris par `[patch.crates-io]`.
  Une appli qui dépend de `seamline-server` (Cleis) pose le même `[patch]` vers ce dossier de
  l'étiquette (un `[patch]` ne suit pas les dépendances). À retirer quand `smb` prendra `sspi`
  0.24.
- Essais : `data_folder_moved_and_local_copies` (flow), `relocate::tests`, et deux essais
  `#[ignore]` contre un serveur de la machine (`SEAMLINE_SMB_TEST`, `SEAMLINE_DAV_TEST`).
- En suspens : arbre lisible du Stack de l'organisation écrit et relu par le serveur (étape 3
  de D-296 de Cleis, choix de l'utilisateur : le serveur, dossiers Readable non chiffrés de bout
  en bout).

## S-15 — Le Stack de l'organisation tenu en fichiers par le serveur (18/12/2026, Cleis D-303)

- Demande : l'étape 3 de D-296 / D-300 de Cleis (« le serveur, espaces lisibles ») n'était pas
  faite ; Cleis avait déjà retiré le dossier de l'organisation des ordinateurs (D-300), les
  dossiers Readable n'existaient plus en fichiers nulle part.
- Acté : le dossier `Stack` du dossier de données tient l'arbre lisible. Les applis des membres
  l'écrivent (`/v1/stack/put`, en clair dans TLS : les dossiers Readable ne sont plus chiffrés de
  bout en bout, choix de l'utilisateur) et reprennent ce qui a été changé sur la machine du
  serveur (`/v1/stack/index`, `/v1/stack/get` avec `take` : une seule appli prend une
  modification, sinon deux applis la fusionneraient deux fois dans la page). `.seamline/
  written.json` garde le SHA-256 écrit par une appli ; un fichier qui en diffère a changé sur
  le serveur. Les dossiers Encrypted n'y vont jamais.
- Pourquoi pas la clé des espaces donnée au serveur : le serveur aurait lu aussi les éléments
  Encrypted des mêmes espaces (la protection est par élément, pas par espace), et la lecture
  des pages (Loro, Markdown, CSV) aurait dû sortir de Cleis. Ce qui change pour l'utilisateur :
  une modification faite dans le dossier du serveur entre dans les pages dès qu'une appli d'un
  membre est ouverte (pas avant).
- En suspens : un fichier posé à la main dans le dossier du serveur (sans page) n'est pas encore
  pris dans la Library.

## S-16 — Un membre retiré peut revenir ; purge en ligne de commande (21/12/2026)

- Constat : un membre retiré gardait dans sa ligne la clé publique de son coffre (colonne
  unique, vérifiée à l'adhésion sans regarder `revoked`) : ce coffre ne pouvait plus jamais
  rejoindre l'organisation (« This vault already belongs to the organization »), cas d'un membre
  retiré deux fois puis réinvité.
- Acté (voies B et C choisies par l'utilisateur) : au retrait, et à l'adhésion pour les lignes
  retirées d'avant, la clé du coffre est rendue (`free_revoked_key` : la ligne prend une clé à
  elle, empreinte de son id) ; la ligne reste pour l'historique, la nouvelle adhésion crée un
  nouveau membre. `member-purge --email` efface les lignes retirées à cette adresse (clés,
  accès, codes, sessions, invitations d'ordinateur, propriété d'espace) ; le journal garde leurs
  événements (chaîne signée, jamais réécrite) ; un membre encore là n'est jamais effacé.
- Pourquoi pas réactiver la même ligne (voie A) : rejetée par l'utilisateur.
- En suspens : aucun.

## S-17 — Le journal du serveur (21/12/2026, Cleis maquette 97)

- Demande : lire depuis Cleis les erreurs et événements du serveur, avec leurs détails, pour les
  comprendre et les transmettre (Réglages › Logs).
- Acté : table `server_log` dans le fichier du serveur (30 jours), écrite par le serveur
  (`serverlog::note`) : démarrage et version, mise à jour demandée, sauvegarde automatique faite
  ou échouée, copie échouée, adhésion refusée, connexion d'un membre retiré, membre retiré,
  lignes refusées avec leur raison, `member-purge`. Lue par `GET /v1/logs` (admins).
  `PushReply.refused_why` donne la raison de chaque refus à l'appli.
- Jamais de secret ni de contenu d'enregistrement dans ce journal (sortes et identifiants
  seulement). Il n'est pas le journal d'activité chaîné et signé, qui reste tel quel.


## S-18 — Ce qui appartient à l'organisation est tenu par le serveur (22/12/2026)

- Demande : « tout ce qui peut être détenu par Seamline lié au serveur doit l'être », après les
  couleurs des étiquettes perdues avec un dossier supprimé, un second « Uncategorized » né sur
  un autre ordinateur, et des éléments remis après suppression puis refusés sans fin.
- Acté :
  1. Espaces uniques : le serveur sait quel espace tient un usage dont l'organisation n'a qu'un
     (`State.only`, `NewSpace.only`, `/v1/spaces/only`). Deux ordinateurs ne peuvent plus en
     créer deux ; le premier nommé reste. Le serveur n'apprend que le nom de l'usage : le
     contenu, le nom et l'icône de l'espace restent scellés.
  2. L'espace commun (`calendar`) et celui des admins ne se suppriment pas : l'appli y range ce
     que toute l'organisation partage (couleurs des étiquettes et métiers, colonnes, choix du
     Stack ; Cleis D-310).
  3. Élément effacé puis remis : `Changes.again`, dit par l'appli qui savait l'effacement.
- Pourquoi pas la date (reprendre toute ligne changée après l'effacement) : un ordinateur qui ne
  savait pas encore aurait ramené des éléments supprimés (doublons fusionnés), et l'heure des
  ordinateurs n'est pas sûre.
- Aussi : dossier des données sous Windows, droits donnés au compte par son SID (`whoami /user`) ;
  le nom tiré de USERDOMAIN est inconnu dans une session SSH et `icacls` ne changeait alors rien.
- En suspens : aucun.

## S-19 — Audit du 22/12/2026 : rechiffrement, sauvegarde remise, sauvegardes sans arrêt

- Demande : « on va lancer un nouvel audit pour cleis et seamline ». Constats lus dans le code,
  chacun couvert par un essai quand il change une réponse du serveur.
- Acté :
  1. Rechiffrer un espace qui tient des fichiers était impossible (corps de 32 Mio, et l'appli
     n'a plus les octets, S-13) : lignes envoyées par parties (`/v1/spaces/rekey-rows`), mises en
     place d'un coup. Une ligne changée par un autre membre entre-temps n'est plus écrasée.
  2. Sauvegarde remise : le compteur des changements revenait en arrière, les applis déjà passées
     ne voyaient plus rien d'écrit ensuite. `db::restamp` : numéros nouveaux, ce qui a été
     écrit depuis la sauvegarde est dit effacé. `restore` en ligne de commande : un million de
     plus (l'ancien fichier peut être sur une autre machine). Les clés des autres ordinateurs
     d'un membre retiré partent aussi.
  3. Copie du fichier (sauvegarde automatique, à la main, `/v1/backup`) par une connexion à elle :
     les requêtes continuent pendant ce temps.
  4. Journal d'activité : la chaîne reprise du fichier quand un changement est défait après son
     événement (disque plein) ; élagué chaque jour, plus seulement au démarrage ; lu page par
     page, déchiffré hors du verrou.
  5. Rôles : un code pour un autre ordinateur (sans rôle) ou un code périmé empêchait tout
     changement des rôles.
  6. Droits : effacer un groupe demande `Manage` (le changer le demandait déjà) ; une session
     ouverte seulement pour régler la seconde étape ne déplace ni n'efface l'organisation ;
     l'admin d'une organisation hébergée ne remplace pas le programme du serveur ;
     l'organisation effacée emporte son dossier Stack et la copie d'avant restauration.
  7. Pull : les lignes lues une à une jusqu'à 24 Mio (un Go en mémoire possible avant) ; sans les
     octets des fichiers, ils ne sont même plus lus (index `records_pieces` : dans SQLite, lire
     un nombre placé après 4 Mio d'octets les parcourt ; tout le Stack était lu sur le disque à
     chaque démarrage de chaque appli, mesuré 0,25 s par Go même en mémoire).
- Dossier partagé (rejeu) : les règles nouvelles d'acceptation n'y valent pas (chaque copie doit
  répondre pareil, quelle que soit sa version).
- Tranché par l'utilisateur le 22/12/2026 : archive de mise à jour apportée par une appli (S-10),
  laissée telle quelle (pas de signature des versions) ; invitations d'un admin retiré : S-20.

## S-20 — Sauvegardes sans limite de taille, invitations d'un membre retiré (22/12/2026)

- Demande : réponses de l'utilisateur aux points 5 et 7 de l'audit (Cleis D-312).
- Acté :
  1. La limite de 256 Mio venait de ce que la sauvegarde était tenue entière en mémoire, sur le
     serveur et dans l'appli, pour la lire comme pour la remettre. Elle passe maintenant du
     disque au réseau par morceaux dans les deux sens ; le droit de restaurer est vérifié avant
     d'écrire quoi que ce soit. Seule borne : la place libre sur le disque du serveur.
  2. Retirer un membre annule les invitations qu'il avait faites et les codes pour un autre
     ordinateur, faits par lui ou pour lui ; ceux des membres déjà retirés partent au nettoyage
     du jour. Le journal du serveur dit combien. Un dossier partagé garde l'ancienne règle
     (toutes les copies rejouent pareil).
- En suspens : aucun.
