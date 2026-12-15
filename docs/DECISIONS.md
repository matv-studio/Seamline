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
