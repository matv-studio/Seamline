# Seamline — état

## 14/12/2026 — création (0.5.0 en cours)
Dépôt créé par l'utilisateur ; le serveur, le chiffrement, le client réseau et les formats
partagés sortent de Cleis avec leur historique (Cleis D-257, choix de 17:05 : tout d'un coup,
historique filtré, noms `seamline-*`).
- Fait : extraction (`git filter-repo`, adresse personnelle d'un commit de fusion remplacée par
  l'adresse noreply de matv-studio), renommage, compatibilité avec un serveur installé par Cleis
  (S-02), CI, Build (S-04), tag.
- Prochaines étapes : première version v0.5.0 (paquet QNAP `SeamlineServer` qui reprend les
  données de `CleisServer` sur le NAS) ; Cleis passe à la dépendance git sur l'étiquette.
- En suspens : dépôt public ou privé (S-04) ; formats de Cleis partagés avec Reelin (contacts,
  facturation) restés dans `cleis-core` (Cleis D-257).
