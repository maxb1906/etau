# Étau

**Application du durcissement Aplomb sous garde-fou — suite [Établi](https://github.com/maxb1906/etabli) (intervention).**

Nom provisoire (autres propositions : Serre-joint). Cadrage : `docs/cadrages/etau.md` de l'espace des pistes.

Aplomb (suite Géomètre) audite un poste et génère un script PowerShell commenté. Étau lit le **rapport JSON d'Aplomb**
et applique lui-même les corrections sûres et réversibles, avec le garde-fou commun : simulation → récapitulatif →
confirmation (`--apply`) → point de restauration → état antérieur relevé et export `.reg` → journal → **annulation**
(`etau undo`). Le script d'Aplomb n'est jamais exécuté.

| Règle Aplomb | Correction | Redémarrage |
|---|---|---|
| SYS-001 | UAC (EnableLUA=1, ConsentPromptBehaviorAdmin=5) | oui |
| SYS-002 | suppression d'AlwaysInstallElevated (HKLM, HKCU) | |
| SYS-003 | NLA pour le Bureau à distance | |
| SYS-006 | WDigest UseLogonCredential=0 | |
| SYS-007 | LSA RunAsPPL=1 | oui |
| SMB-003 / SMB-005 / SMB-006 | SMBv1 serveur désactivé / signature exigée / invité non sécurisé interdit | oui / oui / |
| FW-001 / FW-002 | pare-feu du profil activé / entrant bloqué (stratégie locale) | |
| DEF-001 / DEF-005 / DEF-006 | Defender : temps réel / cloud (MAPS) / PUA | |
| SVC-005 | spouleur arrêté et désactivé | |
| ACC-006 | compte Administrateur intégré désactivé | |

Constats imposés par GPO : jamais appliqués (à corriger dans la GPO). Autres règles : correction manuelle (script Aplomb).
Le rapport doit concerner le poste courant (nom identique).

```bat
etau catalog
etau plan  D:\aplomb\2026-12-03_1000.json
etau apply D:\aplomb\2026-12-03_1000.json --only SYS-006,FW-001 --apply
etau undo  rapports\etau_PC-ACCUEIL_20261203-101500 --apply
```

Codes : 0, 1, 2 (une correction a échoué, déjà défaite pour cette règle), 3, 6 (point de restauration impossible),
8 (redémarrage requis). Profil console : `simulation` (paramètre `rapport`). Licence GPL-3.0.
