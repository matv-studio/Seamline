# Seamline — changements visibles par les applis

Ce que chaque version change pour Cleis, Reelin et les applis à venir : routes, champs, comportements.
Règle (S-03) : ajout seulement, `#[serde(default)]`, jamais de renommage ; une appli suit en changeant
son étiquette. Détails et raisons : `docs/DECISIONS.md`.

## v0.6.0 (16/12/2026)

| Quoi | Changement | Ce que l'appli fait |
| --- | --- | --- |
| `POST /v1/counter` | `NextNumber.key` facultative (1 à 128 caractères ASCII visibles) ; `NumberReply.again` vrai quand le numéro avait déjà été donné pour cette clé (S-06) | Rien si elle ne s'en sert pas. Si elle construit `NextNumber`, ajouter `key: None`. Pour une suite sans trou (factures), envoyer l'identifiant de la pièce comme clé et redemander après une coupure. |
| `POST /v1/counters` | Nouvelle lecture : `{counters: [{name, value}]}`, tout membre (S-06) | Facultatif : montrer le prochain numéro, exporter les séries. |
| `POST /v1/spaces/owner` | Nouvelle écriture `{space, owner}` : le propriétaire d'un espace réservé le passe à un Super Admin déjà membre (S-07) | Facultatif : bouton « Transférer » dans la gestion d'un espace réservé. Refus : `forbidden` (pas le propriétaire), `bad_request` (pas Super Admin, pas membre, espace non réservé). |
| Organisations hébergées | Un serveur sert d'autres organisations sous `/o/<nom>` (S-08) | `seamline-net` 0.6.0 accepte une adresse `hôte:port/o/<nom>` et place le chemin devant chaque requête (`Client::endpoint()` le donne). `org::server_address` garde le chemin `/o/<nom>` de ce qui est saisi (`org::hosted_name_ok`). Une appli qui découpe elle-même l'adresse (hôte, port) doit passer par `endpoint()`. Les adresses de `/v1/hello` portent le chemin. |
| `seamline_proto::project` | Nouveau module : `COUNTER` (« dossier »), `normalize`, `same`, `value` (S-05) | Comparer les numéros de projet entre applis par `same`, tirer un numéro par le compteur `COUNTER`. |

## v0.5.0 (14/12/2026)

Sortie de Cleis : protocole et données de Cleis Server 0.4.6. Sortes `r.…` de Reelin acceptées
(`is_record_kind`), `SpaceInfo::app`, `POST /v1/counter` (D-251 de Cleis).
