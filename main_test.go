package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maxb1906/etau/internal/sys"
	"github.com/maxb1906/socle/v2/safety/filet"
	"github.com/maxb1906/socle/v2/suite"
	"github.com/maxb1906/socle/v2/winutil"
)

func report(t *testing.T, host string) string {
	r := map[string]any{
		"meta": map[string]any{"tool": "aplomb"},
		"host": map[string]any{"name": host},
		"checks": []any{
			map[string]any{"rule": "SYS-006", "status": "fail", "level": "critical"},
			map[string]any{"rule": "SYS-002", "status": "fail", "level": "critical"},
			map[string]any{"rule": "FW-001", "status": "fail", "findings": []any{
				map[string]any{"object": "Public", "params": map[string]string{"profile": "Public"}},
				map[string]any{"object": "Domain", "params": map[string]string{"profile": "Domain"}, "gpo": true}}},
			map[string]any{"rule": "SVC-005", "status": "fail"},
			map[string]any{"rule": "DEF-006", "status": "fail"},
			map[string]any{"rule": "BDE-001", "status": "fail", "findings": []any{map[string]any{"object": "C:"}}},
			map[string]any{"rule": "SYS-001", "status": "pass"},
		},
	}
	b, _ := json.Marshal(r)
	p := filepath.Join(t.TempDir(), "2026-12-03_1000.json")
	os.WriteFile(p, b, 0o644)
	return p
}

func run(args ...string) (int, string) {
	var o, e bytes.Buffer
	code := newTool().MainIO(args, &o, &e)
	return code, o.String() + e.String()
}

func TestApplyAndUndo(t *testing.T) {
	f := sys.NewFake()
	wd := `SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`
	f.Reg.Set(winutil.HKLM, wd, winutil.DWORD("UseLogonCredential", 1))
	f.Reg.Set(winutil.HKLM, `SOFTWARE\Policies\Microsoft\Windows\Installer`, winutil.DWORD("AlwaysInstallElevated", 1))
	f.Services["Spooler"] = sys.Service{StartType: 2, Running: true}
	system = func() sys.System { return f }
	restorePoint = func(string) filet.RestorePoint { return filet.RestorePoint{Created: true} }
	rep := report(t, winutil.Host().Name)
	dir := t.TempDir()

	if code, out := run("plan", rep, "--out", filepath.Join(dir, "plan")); code != 0 {
		t.Fatalf("plan %d %s", code, out)
	}
	if code, out := run("apply", rep, "--out", filepath.Join(dir, "sim")); code != 0 {
		t.Fatalf("simulation %d %s", code, out)
	}
	if v, _ := f.Reg.Get(winutil.HKLM, wd, "UseLogonCredential"); v.Int != 1 {
		t.Fatal("la simulation a modifié le registre")
	}
	out := filepath.Join(dir, "apply")
	code, msg := run("apply", rep, "--apply", "--out", out)
	if code != 0 {
		t.Fatalf("apply %d %s", code, msg)
	}
	if v, _ := f.Reg.Get(winutil.HKLM, wd, "UseLogonCredential"); v.Int != 0 {
		t.Fatal("WDigest non corrigé")
	}
	if _, err := os.Stat(filepath.Join(out, "artefacts", "avant.reg")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Reg.Get(winutil.HKLM, `SOFTWARE\Policies\Microsoft\Windows\Installer`, "AlwaysInstallElevated"); err == nil {
		t.Fatal("AlwaysInstallElevated non supprimé")
	}
	if v, err := f.Reg.Get(winutil.HKLM, fwPolicyPublic, "EnableFirewall"); err != nil || v.Int != 1 {
		t.Fatal("pare-feu Public non activé")
	}
	if _, err := f.Reg.Get(winutil.HKLM, fwPolicyDomain, "EnableFirewall"); err == nil {
		t.Fatal("constat GPO appliqué")
	}
	if s := f.Services["Spooler"]; s.StartType != 4 || s.Running {
		t.Fatalf("spouleur %+v", s)
	}
	if f.Pref["PUAProtection"] != 1 {
		t.Fatal("PUA")
	}
	var res suite.Result
	b, _ := os.ReadFile(filepath.Join(out, "result.json"))
	json.Unmarshal(b, &res)
	if res.Counts.Low < 2 { // BDE-001 et FW-001 Domain (GPO) : manuels
		t.Fatalf("manuels %+v", res.Counts)
	}
	if code, msg = run("undo", out, "--apply", "--out", filepath.Join(dir, "undo")); code != suite.ExitReboot && code != 0 {
		t.Fatalf("undo %d %s", code, msg)
	}
	if v, _ := f.Reg.Get(winutil.HKLM, wd, "UseLogonCredential"); v.Int != 1 {
		t.Fatal("WDigest non rétabli")
	}
	if v, _ := f.Reg.Get(winutil.HKLM, `SOFTWARE\Policies\Microsoft\Windows\Installer`, "AlwaysInstallElevated"); v.Int != 1 {
		t.Fatal("AlwaysInstallElevated non rétabli")
	}
	if _, err := f.Reg.Get(winutil.HKLM, fwPolicyPublic, "EnableFirewall"); err == nil {
		t.Fatal("valeur créée non retirée")
	}
	if s := f.Services["Spooler"]; s.StartType != 2 || !s.Running {
		t.Fatalf("spouleur non rétabli %+v", s)
	}
}

const (
	fwPolicyPublic = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile`
	fwPolicyDomain = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile`
)

func TestRefusals(t *testing.T) {
	f := sys.NewFake()
	system = func() sys.System { return f }
	restorePoint = func(string) filet.RestorePoint { return filet.RestorePoint{Error: "désactivée"} }
	dir := t.TempDir()
	if code, _ := run("apply", report(t, "AUTRE-PC"), "--apply", "--out", filepath.Join(dir, "a")); code != suite.ExitError {
		t.Fatalf("autre poste accepté : %d", code)
	}
	if code, _ := run("apply", report(t, winutil.Host().Name), "--apply", "--out", filepath.Join(dir, "b")); code != suite.ExitRefused {
		t.Fatalf("sans point de restauration : %d", code)
	}
	if len(f.Pref) != 0 {
		t.Fatal("modifié malgré le refus")
	}
}

func TestPartialRollback(t *testing.T) {
	f := sys.NewFake()
	f.FailPref = true
	system = func() sys.System { return f }
	restorePoint = func(string) filet.RestorePoint { return filet.RestorePoint{Created: true} }
	code, _ := run("apply", report(t, winutil.Host().Name), "--apply", "--only", "DEF-006,SYS-006", "--out", filepath.Join(t.TempDir(), "c"))
	if code != suite.ExitFail {
		t.Fatalf("échec Defender non signalé : %d", code)
	}
}

func TestSiblingReport(t *testing.T) {
	f := sys.NewFake()
	system = func() sys.System { return f }
	run := t.TempDir()
	rep := report(t, winutil.Host().Name)
	os.MkdirAll(filepath.Join(run, "aplomb"), 0o755)
	b, _ := os.ReadFile(rep)
	os.WriteFile(filepath.Join(run, "aplomb", "2026-12-04_0900.json"), b, 0o644)
	code, msg := run2("plan", "--out", filepath.Join(run, "etau"))
	if code == suite.ExitOK && !strings.Contains(msg, "2026-12-04_0900.json") {
		t.Fatalf("rapport voisin non trouvé : %d %s", code, msg)
	}
	var res suite.Result
	rb, _ := os.ReadFile(filepath.Join(run, "etau", "result.json"))
	json.Unmarshal(rb, &res)
	if len(res.Gaps) != 0 || res.Counts.Low < 2 {
		t.Fatalf("%+v %+v", res.Gaps, res.Counts)
	}
}

func run2(args ...string) (int, string) { return run(args...) }
