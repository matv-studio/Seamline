# Seamline — état

## 16/12/2026 — 0.6.0 (besoins de Reelin)
Fait : S-06 (clé de reprise du compteur, `/v1/counters`), S-07 (transfert de propriété d'un
espace réservé), S-08 (organisations hébergées sous `/o/<nom>`, `org-add`, client réseau), module
`project` (S-05). Changements visibles par les applis : `docs/API.md`. Cleis n'a rien à changer
pour suivre : tout est ajouté, rien n'est renommé ; il en profite en passant à l'étiquette
`v0.6.0` (seul `NextNumber` reçoit un champ `key`, à mettre à `None` s'il le construit).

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
