// Étau — applique les corrections d'un rapport Aplomb sous garde-fou :
// simulation, point de restauration, état antérieur relevé, export .reg,
// journal, annulation. Seules des actions typées et réversibles sont
// appliquées ; le script PowerShell d'Aplomb n'est jamais exécuté.
package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/maxb1906/etau/internal/aplomb"
	"github.com/maxb1906/etau/internal/fix"
	"github.com/maxb1906/etau/internal/sys"
	"github.com/maxb1906/socle/v2/cli"
	i18n "github.com/maxb1906/socle/v2/i18n/named"
	"github.com/maxb1906/socle/v2/safety"
	"github.com/maxb1906/socle/v2/safety/filet"
	"github.com/maxb1906/socle/v2/suite"
	"github.com/maxb1906/socle/v2/winutil"
)

var version = "dev"

//go:embed locales/*.json
var locales embed.FS

// Points d'injection pour les tests.
var (
	system       = sys.Real
	restorePoint = filet.CreateRestorePoint
)

const stateFile = "etat-avant.json"

func t3(fr, nl, en string) suite.Text { return suite.T3(fr, nl, en) }

var onlyFlag = cli.FlagSpec{Name: "only", Kind: "string", Desc: t3("règles à traiter (SYS-001,FW-001…)", "te verwerken regels (SYS-001,FW-001…)", "rules to process (SYS-001,FW-001…)")}

func newTool() *cli.Tool {
	t := &cli.Tool{
		Name: "etau", Title: t3("Étau", "Étau", "Étau"), Version: version, Schema: "etau/1", Writes: true,
		Bundle: cli.NewBundle(i18n.Sub(locales, "locales")),
		Suite: &cli.SuiteSpec{Domain: "durcissement", Scope: suite.ScopeMachine, Profiles: []cli.SuiteProfile{{
			Profile: suite.Profile{ID: "simulation", Label: t3("Durcissement Aplomb : simulation", "Aplomb-hardening: simulatie", "Aplomb hardening: simulation"),
				Admin: suite.AdminRecommended, DurationS: 10, Params: map[string]any{"rapport": ""},
				Footprint: t3("Lecture seule : rapport d'Aplomb et état actuel des réglages.", "Alleen lezen: Aplomb-rapport en huidige instellingen.", "Read-only: Aplomb report and current settings.")},
			Command: "plan",
			Args:    func(r *suite.Request) []string { return []string{r.Param("rapport", "")} },
		}}},
	}
	t.Commands = []*cli.Command{
		{Name: "catalog", Risk: cli.RiskNone, Admin: suite.AdminNo, Run: runCatalog,
			Desc: t3("Règles d'Aplomb corrigées automatiquement", "Automatisch gecorrigeerde Aplomb-regels", "Aplomb rules fixed automatically")},
		{Name: "plan", Args: "<rapport-aplomb.json>", Output: true, Risk: cli.RiskNone, Admin: suite.AdminRecommended, Flags: []cli.FlagSpec{onlyFlag}, Run: runPlan,
			Desc: t3("Corrections possibles pour les constats d'un rapport Aplomb", "Mogelijke correcties voor de bevindingen van een Aplomb-rapport", "Possible fixes for an Aplomb report's findings")},
		{Name: "apply", Args: "<rapport-aplomb.json>", Output: true, Writes: true, Risk: cli.RiskMedium, Admin: suite.AdminRequired, Run: runApply,
			Flags: []cli.FlagSpec{onlyFlag, {Name: "no-restore-point", Kind: "bool", Desc: t3("continuer sans point de restauration", "doorgaan zonder herstelpunt", "continue without a restore point")}},
			Desc:  t3("Applique les corrections (simulation sans --apply)", "Past de correcties toe (simulatie zonder --apply)", "Applies the fixes (simulation without --apply)")},
		{Name: "undo", Args: "<dossier d'une exécution apply>", Output: true, Writes: true, Risk: cli.RiskMedium, Admin: suite.AdminRequired, Run: runUndo,
			Desc: t3("Remet l'état antérieur relevé par apply (simulation sans --apply)", "Herstelt de door apply vastgelegde toestand (simulatie zonder --apply)", "Restores the state recorded by apply (simulation without --apply)")},
	}
	return t
}

func runCatalog(c *cli.Context) (*cli.Outcome, error) {
	var b strings.Builder
	for _, r := range fix.Rules() {
		fmt.Fprintf(&b, "%-8s %s\n", r, fix.Title(r).In(c.Lang))
	}
	return &cli.Outcome{Text: b.String(), Data: fix.Rules()}, nil
}

func loadFixes(c *cli.Context) (*aplomb.Report, []fix.Fix, error) {
	if len(c.Opts.Args) != 1 || c.Opts.Args[0] == "" {
		return nil, nil, errors.New("rapport JSON d'Aplomb attendu (AAAA-MM-JJ_HHMM.json)")
	}
	r, err := aplomb.Load(c.Opts.Args[0])
	if err != nil {
		return nil, nil, err
	}
	if !strings.EqualFold(r.Host.Name, c.Host.Name) {
		return nil, nil, fmt.Errorf("le rapport concerne %s, pas ce poste (%s)", r.Host.Name, c.Host.Name)
	}
	only := map[string]bool{}
	for _, s := range strings.Split(c.Opts.String("only"), ",") {
		if s = strings.TrimSpace(strings.ToUpper(s)); s != "" {
			only[s] = true
		}
	}
	var fixes []fix.Fix
	for _, it := range r.Failed() {
		if len(only) > 0 && !only[it.Rule] {
			continue
		}
		fixes = append(fixes, fix.For(it))
	}
	return r, fixes, nil
}

func counts(fixes []fix.Fix) (auto, manual int) {
	for _, f := range fixes {
		if f.Manual == "" {
			auto++
		} else {
			manual++
		}
	}
	return
}

func manualFindings(fixes []fix.Fix) []suite.Finding {
	var out []suite.Finding
	for _, f := range fixes {
		if f.Manual != "" {
			out = append(out, suite.Finding{ID: "manuel." + f.ID(), Severity: suite.SevLow,
				Title: t3(f.ID()+" : "+f.Manual, f.ID()+": handmatige correctie ("+f.Manual+")", f.ID()+": manual fix ("+f.Manual+")")})
		}
	}
	return out
}

// siblingReport cherche, dans les dossiers voisins de --out (étapes
// précédentes d'un même poste dans la console), le rapport d'Aplomb le plus
// récent.
func siblingReport(c *cli.Context) string {
	if c.Out == nil {
		return ""
	}
	parent := filepath.Dir(c.Out.Root)
	var best string
	var bestTime time.Time
	for _, pat := range []string{"*/*.json", "*/*/*.json"} {
		m, _ := filepath.Glob(filepath.Join(parent, pat))
		for _, f := range m {
			if strings.HasPrefix(f, c.Out.Root+string(filepath.Separator)) || filepath.Base(f) == "result.json" {
				continue
			}
			fi, err := os.Stat(f)
			if err != nil || fi.Size() > 64<<20 {
				continue
			}
			if _, err := aplomb.Load(f); err == nil && fi.ModTime().After(bestTime) {
				best, bestTime = f, fi.ModTime()
			}
		}
	}
	return best
}

func runPlan(c *cli.Context) (*cli.Outcome, error) {
	if len(c.Opts.Args) == 0 || c.Opts.Args[0] == "" {
		if f := siblingReport(c); f != "" {
			c.Logf("rapport d'Aplomb de l'étape précédente : %s", f)
			c.Opts.Args = []string{f}
		}
	}
	if len(c.Opts.Args) == 0 || c.Opts.Args[0] == "" {
		return &cli.Outcome{Profile: "plan", Status: suite.StatusWarn,
			Gaps:    []suite.Gap{{Reason: suite.GapSkipped, Impact: t3("Aucun rapport d'Aplomb fourni (paramètre « rapport ») : rien à planifier.", "Geen Aplomb-rapport opgegeven (parameter „rapport”): niets te plannen.", "No Aplomb report given (\"rapport\" parameter): nothing to plan.")}},
			Summary: []suite.Text{t3("Aucun rapport d'Aplomb.", "Geen Aplomb-rapport.", "No Aplomb report.")}}, nil
	}
	_, fixes, err := loadFixes(c)
	if err != nil {
		return nil, err
	}
	auto, manual := counts(fixes)
	oc := &cli.Outcome{Profile: "plan", Data: fixes, Findings: manualFindings(fixes), Report: planDoc(fixes, nil, c.Lang),
		Summary: []suite.Text{t3(fmt.Sprintf("%d correction(s) automatique(s), %d manuelle(s).", auto, manual), fmt.Sprintf("%d automatische correctie(s), %d handmatige.", auto, manual), fmt.Sprintf("%d automatic fix(es), %d manual.", auto, manual))}}
	for _, f := range fixes {
		if f.Manual == "" && f.Warning.FR != "" {
			oc.Findings = append(oc.Findings, suite.Finding{ID: "attention." + f.ID(), Severity: suite.SevInfo, Title: f.Warning})
		}
	}
	return oc, nil
}

// saveState écrit l'état antérieur (après chaque correction, pour pouvoir
// annuler même après une interruption).
func saveState(c *cli.Context, applied []fix.Applied) error {
	p, err := c.Out.Artefact(stateFile)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(applied, "", "  ")
	return os.WriteFile(p, b, 0o600)
}

func regKeys(reg winutil.Registry, fixes []fix.Fix) []filet.KeyRef {
	seen := map[string]bool{}
	var out []filet.KeyRef
	for _, f := range fixes {
		for _, ch := range f.Changes {
			// Clés absentes : rien à sauvegarder (l'annulation retire la valeur créée).
			if strings.HasPrefix(ch.Kind, "reg-") && reg.Exists(ch.Root, ch.Path) {
				k := filet.KeyRef{Root: ch.Root, Path: ch.Path}
				if !seen[k.String()] {
					seen[k.String()] = true
					out = append(out, k)
				}
			}
		}
	}
	return out
}

func runApply(c *cli.Context) (*cli.Outcome, error) {
	_, fixes, err := loadFixes(c)
	if err != nil {
		return nil, err
	}
	s := system()
	oc := &cli.Outcome{Profile: "apply", Findings: manualFindings(fixes)}
	var todo []fix.Fix
	for _, f := range fixes {
		if f.Manual == "" {
			todo = append(todo, f)
		}
	}
	if len(todo) == 0 {
		oc.Summary = []suite.Text{t3("Aucune correction automatique à appliquer.", "Geen automatische correctie toe te passen.", "No automatic fix to apply.")}
		oc.Report = planDoc(fixes, nil, c.Lang)
		return oc, nil
	}
	if c.Apply() {
		if rp := restorePoint("Etau durcissement"); !rp.OK() && !c.Opts.Bool("no-restore-point") {
			oc.Status = suite.StatusRefused
			oc.Findings = append(oc.Findings, suite.Finding{ID: "restorepoint.failed", Severity: suite.SevHigh,
				Title: t3("Point de restauration impossible ("+rp.Error+") : rien n'a été modifié.", "Herstelpunt onmogelijk ("+rp.Error+"): er is niets gewijzigd.", "Restore point failed ("+rp.Error+"): nothing was changed.")})
			oc.Report = planDoc(fixes, nil, c.Lang)
			return oc, nil
		}
		if keys := regKeys(s.Registry(), todo); len(keys) > 0 {
			if b, err := filet.ExportRegKeys(s.Registry(), keys...); err == nil {
				if p, err := c.Out.Artefact("avant.reg"); err == nil {
					os.WriteFile(p, b, 0o600)
				}
			}
		}
	}
	var applied []fix.Applied
	status := map[string]string{}
	plan := safety.New("etau", "Durcissement Aplomb")
	plan.StopOnError = false
	for _, f := range todo {
		f := f
		var priors []fix.Prior
		desc := make([]string, 0, len(f.Changes))
		for _, ch := range f.Changes {
			desc = append(desc, ch.Describe())
		}
		plan.Add(safety.Action{ID: f.ID(), Description: f.Title.In(c.Lang), Target: strings.Join(desc, " ; "), NeedsAdmin: true,
			Simulate: func(context.Context) ([]string, error) {
				var eff []string
				for _, ch := range f.Changes {
					p, err := fix.Snapshot(s, ch)
					if err != nil {
						return eff, err
					}
					eff = append(eff, ch.Describe()+" (avant : "+priorText(p)+")")
				}
				return eff, nil
			},
			Backup: func(context.Context) ([]string, error) {
				priors = priors[:0]
				for _, ch := range f.Changes {
					p, err := fix.Snapshot(s, ch)
					if err != nil {
						return nil, err
					}
					priors = append(priors, p)
				}
				return []string{filepath.Join("artefacts", stateFile)}, nil
			},
			Run: func(context.Context) error {
				for i, ch := range f.Changes {
					if err := fix.Apply(s, ch, priors[i]); err != nil {
						for j := i - 1; j >= 0; j-- { // correction partielle : retour arrière
							fix.Revert(s, fix.Applied{Change: f.Changes[j], Prior: priors[j]})
						}
						status[f.ID()] = "échec : " + err.Error()
						return err
					}
				}
				for i, ch := range f.Changes {
					applied = append(applied, fix.Applied{Fix: f.ID(), Change: ch, Prior: priors[i]})
				}
				status[f.ID()] = "appliqué"
				if f.Reboot {
					oc.Reboot = true
				}
				return saveState(c, applied)
			}})
	}
	confirm := safety.ConfirmFunc(func(context.Context, safety.Summary) (bool, error) { return c.Apply(), nil })
	res, runErr := safety.Execute(c, plan, confirm, nil)
	oc.Journal = res.Entries
	oc.Data = map[string]any{"fixes": fixes, "status": status}
	oc.Report = planDoc(fixes, status, c.Lang)
	if errors.Is(runErr, safety.ErrRefused) {
		oc.Text = res.Summary.Text()
		oc.Summary = []suite.Text{t3(fmt.Sprintf("Simulation : %d correction(s) seraient appliquées (relancer avec --apply).", len(todo)), fmt.Sprintf("Simulatie: %d correctie(s) zouden worden toegepast (opnieuw met --apply).", len(todo)), fmt.Sprintf("Simulation: %d fix(es) would be applied (run again with --apply).", len(todo)))}
		return oc, nil
	}
	for id, st := range status {
		if strings.HasPrefix(st, "échec") {
			oc.Findings = append(oc.Findings, suite.Finding{ID: "echec." + id, Severity: suite.SevHigh, Title: t3(id+" : "+st, id+": mislukt", id+": failed")})
		}
	}
	if res.Failed > 0 {
		oc.Status = suite.StatusFail
	}
	oc.Summary = []suite.Text{t3(fmt.Sprintf("%d correction(s) appliquée(s), %d échec(s). Annulation : etau undo <ce dossier> --apply.", res.Done, res.Failed),
		fmt.Sprintf("%d correctie(s) toegepast, %d mislukt. Ongedaan maken: etau undo <deze map> --apply.", res.Done, res.Failed),
		fmt.Sprintf("%d fix(es) applied, %d failed. Undo: etau undo <this folder> --apply.", res.Done, res.Failed))}
	return oc, nil
}

func priorText(p fix.Prior) string {
	switch {
	case p.Absent:
		return "absent"
	case p.Value != nil:
		return p.Value.String()
	case p.Service != nil:
		return fmt.Sprintf("démarrage %d, actif %v", p.Service.StartType, p.Service.Running)
	case p.Pref != nil:
		return fmt.Sprint(p.Pref)
	case p.User != "":
		return fmt.Sprintf("%s désactivé=%v", p.User, p.WasOff)
	}
	return "?"
}

func runUndo(c *cli.Context) (*cli.Outcome, error) {
	if len(c.Opts.Args) != 1 {
		return nil, errors.New("dossier d'une exécution « etau apply » attendu")
	}
	b, err := os.ReadFile(filepath.Join(c.Opts.Args[0], "artefacts", stateFile))
	if err != nil {
		return nil, fmt.Errorf("état antérieur introuvable : %w", err)
	}
	var applied []fix.Applied
	if err := json.Unmarshal(b, &applied); err != nil {
		return nil, err
	}
	s := system()
	plan := safety.New("etau", "Annulation du durcissement")
	plan.StopOnError = false
	for i := len(applied) - 1; i >= 0; i-- {
		a := applied[i]
		plan.Add(safety.Action{ID: "undo." + a.Fix, Description: "Rétablir : " + a.Change.Describe(), Target: priorText(a.Prior), NeedsAdmin: true,
			Run: func(context.Context) error { return fix.Revert(s, a) }})
	}
	confirm := safety.ConfirmFunc(func(context.Context, safety.Summary) (bool, error) { return c.Apply(), nil })
	res, runErr := safety.Execute(c, plan, confirm, nil)
	oc := &cli.Outcome{Profile: "undo", Journal: res.Entries, Text: res.Summary.Text()}
	if errors.Is(runErr, safety.ErrRefused) {
		oc.Summary = []suite.Text{t3(fmt.Sprintf("Simulation : %d réglage(s) seraient rétablis.", len(applied)), fmt.Sprintf("Simulatie: %d instelling(en) zouden worden hersteld.", len(applied)), fmt.Sprintf("Simulation: %d setting(s) would be restored.", len(applied)))}
		return oc, nil
	}
	if res.Failed > 0 {
		oc.Status = suite.StatusFail
	}
	oc.Reboot = res.Done > 0
	oc.Summary = []suite.Text{t3(fmt.Sprintf("%d réglage(s) rétabli(s), %d échec(s).", res.Done, res.Failed), fmt.Sprintf("%d instelling(en) hersteld, %d mislukt.", res.Done, res.Failed), fmt.Sprintf("%d setting(s) restored, %d failed.", res.Done, res.Failed))}
	return oc, nil
}

func main() { os.Exit(newTool().Main(os.Args[1:])) }
