// Package fix est le catalogue d'Étau : pour chaque règle d'Aplomb à
// correction sûre et réversible, les changements typés à appliquer. L'état
// antérieur exact est relevé avant chaque changement pour l'annulation.
// Le script PowerShell d'Aplomb n'est jamais exécuté.
package fix

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/maxb1906/etau/internal/aplomb"
	"github.com/maxb1906/etau/internal/sys"
	"github.com/maxb1906/socle/v2/safety/filet"
	"github.com/maxb1906/socle/v2/suite"
	"github.com/maxb1906/socle/v2/winutil"
)

// Change est un changement élémentaire.
type Change struct {
	Kind string `json:"kind"` // reg-set | reg-delete | service | mppref | user-disable
	// Registre.
	Root  winutil.Root `json:"root,omitempty"`
	Path  string       `json:"path,omitempty"`
	Name  string       `json:"name,omitempty"`
	DWORD uint32       `json:"dword,omitempty"`
	// Service.
	Service   string `json:"service,omitempty"`
	StartType uint32 `json:"start_type,omitempty"`
	Stop      bool   `json:"stop,omitempty"`
	// Defender.
	Pref map[string]int64 `json:"pref,omitempty"`
}

// Describe rend le changement lisible.
func (c Change) Describe() string {
	switch c.Kind {
	case "reg-set":
		return fmt.Sprintf(`%s\%s : %s = %d (DWORD)`, c.Root, c.Path, c.Name, c.DWORD)
	case "reg-delete":
		return fmt.Sprintf(`%s\%s : suppression de %s`, c.Root, c.Path, c.Name)
	case "service":
		s := fmt.Sprintf("service %s : démarrage %s", c.Service, startName(c.StartType))
		if c.Stop {
			s += ", arrêt"
		}
		return s
	case "mppref":
		keys := make([]string, 0, len(c.Pref))
		for k, v := range c.Pref {
			keys = append(keys, fmt.Sprintf("%s=%d", k, v))
		}
		sort.Strings(keys)
		return "Defender : " + strings.Join(keys, ", ")
	case "user-disable":
		return "compte Administrateur intégré (RID 500) désactivé"
	}
	return c.Kind
}

func startName(t uint32) string {
	return map[uint32]string{2: "automatique", 3: "manuel", 4: "désactivé"}[t]
}

// Fix est la correction d'un constat.
type Fix struct {
	Rule    string     `json:"rule"`
	Object  string     `json:"object,omitempty"`
	Title   suite.Text `json:"title"`
	Risk    filet.Risk `json:"risk"`
	Reboot  bool       `json:"reboot"`
	Warning suite.Text `json:"warning,omitzero"`
	Changes []Change   `json:"changes"`
	Manual  string     `json:"manual,omitempty"` // raison d'une correction manuelle
}

// ID identifie la correction dans le plan.
func (f Fix) ID() string {
	if f.Object == "" {
		return f.Rule
	}
	return f.Rule + ":" + f.Object
}

func reg(path, name string, v uint32) Change {
	return Change{Kind: "reg-set", Root: winutil.HKLM, Path: path, Name: name, DWORD: v}
}

type entry struct {
	title   suite.Text
	risk    filet.Risk
	reboot  bool
	warning suite.Text
	build   func(it aplomb.Item) ([]Change, error)
}

func static(c ...Change) func(aplomb.Item) ([]Change, error) {
	return func(aplomb.Item) ([]Change, error) { return c, nil }
}

const (
	polSystem = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	lanServer = `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`
	fwPolicy  = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`
)

// fwKey : nom du profil Aplomb (Domain, Private, Public) → sous-clé.
func fwKey(it aplomb.Item) (string, error) {
	p := it.Params["profile"]
	if p == "" {
		p = it.Object
	}
	k, ok := map[string]string{"Domain": "DomainProfile", "Private": "StandardProfile", "Public": "PublicProfile"}[p]
	if !ok {
		return "", fmt.Errorf("profil de pare-feu inconnu : %q", p)
	}
	return fwPolicy + k, nil
}

var catalog = map[string]entry{
	"SYS-001": {title: suite.T3("Activer le contrôle de compte d'utilisateur (UAC)", "Gebruikersaccountbeheer (UAC) inschakelen", "Enable User Account Control (UAC)"), risk: filet.RiskMedium, reboot: true,
		build: static(reg(polSystem, "EnableLUA", 1), reg(polSystem, "ConsentPromptBehaviorAdmin", 5))},
	"SYS-002": {title: suite.T3("Supprimer AlwaysInstallElevated", "AlwaysInstallElevated verwijderen", "Remove AlwaysInstallElevated"), risk: filet.RiskLow,
		build: static(Change{Kind: "reg-delete", Root: winutil.HKLM, Path: `SOFTWARE\Policies\Microsoft\Windows\Installer`, Name: "AlwaysInstallElevated"},
			Change{Kind: "reg-delete", Root: winutil.HKCU, Path: `SOFTWARE\Policies\Microsoft\Windows\Installer`, Name: "AlwaysInstallElevated"})},
	"SYS-003": {title: suite.T3("Exiger l'authentification au niveau du réseau (RDP)", "Verificatie op netwerkniveau vereisen (RDP)", "Require Network Level Authentication (RDP)"), risk: filet.RiskLow,
		warning: suite.T3("Les clients RDP très anciens ne pourront plus se connecter.", "Zeer oude RDP-clients kunnen niet meer verbinden.", "Very old RDP clients will no longer connect."),
		build:   static(reg(`SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication", 1))},
	"SYS-006": {title: suite.T3("Désactiver le stockage en clair WDigest", "WDigest-opslag in platte tekst uitschakelen", "Disable WDigest clear-text storage"), risk: filet.RiskLow,
		build: static(reg(`SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential", 0))},
	"SYS-007": {title: suite.T3("Protéger LSA (RunAsPPL)", "LSA beschermen (RunAsPPL)", "Protect LSA (RunAsPPL)"), risk: filet.RiskMedium, reboot: true,
		warning: suite.T3("Des modules LSA non signés (anciens logiciels d'authentification) ne se chargeront plus.", "Niet-ondertekende LSA-modules worden niet meer geladen.", "Unsigned LSA modules (old authentication software) will no longer load."),
		build:   static(reg(`SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL", 1))},
	"SMB-003": {title: suite.T3("Désactiver SMBv1 côté serveur", "SMBv1 aan serverzijde uitschakelen", "Disable server-side SMBv1"), risk: filet.RiskMedium, reboot: true,
		warning: suite.T3("Les vieux copieurs et NAS qui numérisent vers un partage en SMBv1 ne fonctionneront plus.", "Oude kopieerapparaten en NAS die naar een SMBv1-share scannen werken niet meer.", "Old copiers and NAS scanning to an SMBv1 share will stop working."),
		build:   static(reg(lanServer, "SMB1", 0))},
	"SMB-005": {title: suite.T3("Exiger la signature SMB (serveur)", "SMB-ondertekening vereisen (server)", "Require SMB signing (server)"), risk: filet.RiskMedium, reboot: true,
		build: static(reg(lanServer, "RequireSecuritySignature", 1), reg(lanServer, "EnableSecuritySignature", 1))},
	"SMB-006": {title: suite.T3("Interdire les connexions invité non sécurisées", "Onveilige gastverbindingen verbieden", "Block insecure guest logons"), risk: filet.RiskLow,
		build: static(reg(`SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`, "AllowInsecureGuestAuth", 0))},
	"FW-001": {title: suite.T3("Activer le pare-feu du profil", "Firewall van het profiel inschakelen", "Enable the profile firewall"), risk: filet.RiskMedium,
		warning: suite.T3("Des applications qui reçoivent des connexions peuvent être bloquées.", "Toepassingen die verbindingen ontvangen kunnen worden geblokkeerd.", "Applications receiving connections may be blocked."),
		build: func(it aplomb.Item) ([]Change, error) {
			k, err := fwKey(it)
			return []Change{reg(k, "EnableFirewall", 1)}, err
		}},
	"FW-002": {title: suite.T3("Bloquer les connexions entrantes par défaut", "Inkomende verbindingen standaard blokkeren", "Block inbound connections by default"), risk: filet.RiskMedium,
		build: func(it aplomb.Item) ([]Change, error) {
			k, err := fwKey(it)
			return []Change{reg(k, "DefaultInboundAction", 1)}, err
		}},
	"DEF-001": {title: suite.T3("Réactiver la protection en temps réel de Defender", "Realtimebeveiliging van Defender opnieuw inschakelen", "Re-enable Defender real-time protection"), risk: filet.RiskLow,
		build: static(Change{Kind: "mppref", Pref: map[string]int64{"DisableRealtimeMonitoring": 0}})},
	"DEF-005": {title: suite.T3("Activer la protection cloud de Defender", "Cloudbeveiliging van Defender inschakelen", "Enable Defender cloud protection"), risk: filet.RiskLow,
		build: static(Change{Kind: "mppref", Pref: map[string]int64{"MAPSReporting": 2, "SubmitSamplesConsent": 1}})},
	"DEF-006": {title: suite.T3("Bloquer les applications potentiellement indésirables", "Mogelijk ongewenste toepassingen blokkeren", "Block potentially unwanted applications"), risk: filet.RiskLow,
		build: static(Change{Kind: "mppref", Pref: map[string]int64{"PUAProtection": 1}})},
	"SVC-005": {title: suite.T3("Arrêter et désactiver le spouleur d'impression", "Afdrukspooler stoppen en uitschakelen", "Stop and disable the print spooler"), risk: filet.RiskMedium,
		warning: suite.T3("Plus aucune impression possible depuis ce poste ou serveur.", "Afdrukken vanaf deze computer is niet meer mogelijk.", "Printing from this machine will no longer be possible."),
		build:   static(Change{Kind: "service", Service: "Spooler", StartType: 4, Stop: true})},
	"ACC-006": {title: suite.T3("Désactiver le compte Administrateur intégré", "Ingebouwd Administrator-account uitschakelen", "Disable the built-in Administrator account"), risk: filet.RiskMedium,
		warning: suite.T3("S'assurer qu'un autre compte administrateur fonctionne avant d'appliquer.", "Zorg eerst dat een ander beheerdersaccount werkt.", "Make sure another administrator account works before applying."),
		build:   static(Change{Kind: "user-disable"})},
}

// Rules renvoie les règles prises en charge, triées.
func Rules() []string {
	out := make([]string, 0, len(catalog))
	for r := range catalog {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// Title renvoie le titre d'une règle du catalogue.
func Title(rule string) suite.Text { return catalog[rule].title }

// ErrManual : pas de correction typée.
var ErrManual = errors.New("correction manuelle")

// For construit la correction d'un constat d'Aplomb.
func For(it aplomb.Item) Fix {
	f := Fix{Rule: it.Rule, Object: it.Object}
	e, ok := catalog[it.Rule]
	switch {
	case it.GPO:
		f.Manual = "paramètre imposé par une stratégie de groupe : corriger dans la GPO"
	case !ok:
		f.Manual = "pas de correction automatique : voir le script de remédiation d'Aplomb"
	default:
		f.Title, f.Risk, f.Reboot, f.Warning = e.title, e.risk, e.reboot, e.warning
		ch, err := e.build(it)
		if err != nil {
			f.Manual = err.Error()
		}
		f.Changes = ch
	}
	if f.Title.IsZero() {
		f.Title = suite.T3(it.Rule, it.Rule, it.Rule)
	}
	return f
}

// Prior est l'état antérieur d'un changement (pour l'annulation).
type Prior struct {
	Absent  bool             `json:"absent,omitempty"`
	Value   *winutil.Value   `json:"value,omitempty"`
	Service *sys.Service     `json:"service,omitempty"`
	Pref    map[string]int64 `json:"pref,omitempty"`
	User    string           `json:"user,omitempty"`
	WasOff  bool             `json:"was_disabled,omitempty"`
}

// Applied est un changement appliqué avec son état antérieur.
type Applied struct {
	Fix    string `json:"fix"`
	Change Change `json:"change"`
	Prior  Prior  `json:"prior"`
}

// Snapshot relève l'état antérieur d'un changement.
func Snapshot(s sys.System, c Change) (Prior, error) {
	switch c.Kind {
	case "reg-set", "reg-delete":
		v, err := s.Registry().Get(c.Root, c.Path, c.Name)
		if err != nil {
			return Prior{Absent: true}, nil
		}
		return Prior{Value: &v}, nil
	case "service":
		st, err := s.Service(c.Service)
		return Prior{Service: &st}, err
	case "mppref":
		names := make([]string, 0, len(c.Pref))
		for k := range c.Pref {
			names = append(names, k)
		}
		p, err := s.MpPref(names)
		return Prior{Pref: p}, err
	case "user-disable":
		n, off, err := s.BuiltinAdmin()
		return Prior{User: n, WasOff: off}, err
	}
	return Prior{}, fmt.Errorf("changement inconnu : %s", c.Kind)
}

// Apply applique un changement.
func Apply(s sys.System, c Change, p Prior) error {
	switch c.Kind {
	case "reg-set":
		if err := s.Registry().CreateKey(c.Root, c.Path); err != nil {
			return err
		}
		return s.Registry().Set(c.Root, c.Path, winutil.DWORD(c.Name, c.DWORD))
	case "reg-delete":
		if p.Absent {
			return nil
		}
		return s.Registry().DeleteValue(c.Root, c.Path, c.Name)
	case "service":
		return s.SetService(c.Service, sys.Service{StartType: c.StartType, Running: !c.Stop && p.Service != nil && p.Service.Running})
	case "mppref":
		return s.SetMpPref(c.Pref)
	case "user-disable":
		if p.User == "" {
			return errors.New("compte Administrateur intégré introuvable")
		}
		return s.SetUserDisabled(p.User, true)
	}
	return fmt.Errorf("changement inconnu : %s", c.Kind)
}

// Revert remet l'état antérieur.
func Revert(s sys.System, a Applied) error {
	c, p := a.Change, a.Prior
	switch c.Kind {
	case "reg-set", "reg-delete":
		if p.Absent {
			if c.Kind == "reg-delete" {
				return nil
			}
			return s.Registry().DeleteValue(c.Root, c.Path, c.Name)
		}
		if p.Value == nil {
			return errors.New("état antérieur manquant")
		}
		if err := s.Registry().CreateKey(c.Root, c.Path); err != nil {
			return err
		}
		return s.Registry().Set(c.Root, c.Path, *p.Value)
	case "service":
		if p.Service == nil {
			return errors.New("état antérieur manquant")
		}
		return s.SetService(c.Service, *p.Service)
	case "mppref":
		return s.SetMpPref(p.Pref)
	case "user-disable":
		if p.User == "" {
			return nil
		}
		return s.SetUserDisabled(p.User, p.WasOff)
	}
	return fmt.Errorf("changement inconnu : %s", c.Kind)
}
