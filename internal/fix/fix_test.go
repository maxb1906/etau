package fix

import (
	"testing"

	"github.com/maxb1906/etau/internal/aplomb"
)

func TestFor(t *testing.T) {
	if f := For(aplomb.Item{Rule: "SYS-006", GPO: true}); f.Manual == "" || len(f.Changes) != 0 {
		t.Fatal("GPO")
	}
	if f := For(aplomb.Item{Rule: "BDE-001"}); f.Manual == "" {
		t.Fatal("règle hors catalogue")
	}
	if f := For(aplomb.Item{Rule: "FW-001", Params: map[string]string{"profile": "Bizarre"}}); f.Manual == "" {
		t.Fatal("profil inconnu")
	}
	f := For(aplomb.Item{Rule: "FW-002", Object: "Private", Params: map[string]string{"profile": "Private"}})
	if f.Manual != "" || f.Changes[0].Path[len(f.Changes[0].Path)-len("StandardProfile"):] != "StandardProfile" || f.ID() != "FW-002:Private" {
		t.Fatalf("%+v", f)
	}
	if len(Rules()) != 15 {
		t.Fatal(Rules())
	}
}
