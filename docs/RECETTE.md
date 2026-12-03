# Recette Étau (VM Windows 10/11 avec snapshot ; Aplomb 2.x)

| # | Cas | Attendu |
|---|---|---|
| 1 | Audit Aplomb sur une VM « sale » (WDigest=1, pare-feu Public désactivé, SMBv1, spouleur) puis `etau plan` | corrections automatiques et manuelles listées |
| 2 | `etau apply … --apply` | point de restauration, `avant.reg`, `etat-avant.json` ; nouvel audit Aplomb : règles corrigées en « pass » |
| 3 | Pare-feu via la clé `FirewallPolicy` (stratégie locale) | vérifier que le service applique le changement sans redémarrage (`Get-NetFirewallProfile`) ; sinon passer par `INetFwPolicy2` |
| 4 | Defender avec protection contre les falsifications | échec DEF-* signalé, rien d'autre de défait |
| 5 | `MSFT_MpPreference.Set` (méthode statique, paramètres uint8/bool) | valeurs appliquées (`Get-MpPreference`) |
| 6 | ACC-006 : `NetUserSetInfo` niveau 1008 | compte RID 500 désactivé, puis réactivé par `undo` |
| 7 | `etau undo <dossier> --apply` | état antérieur exact (valeurs absentes retirées, service redémarré) |
| 8 | Constat GPO (poste du domaine) | jamais appliqué |
| 9 | Rapport d'un autre poste | refus (code 3) |
| 10 | Protection du système désactivée | refus (code 6) sauf `--no-restore-point` |
