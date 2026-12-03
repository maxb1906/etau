package main

import (
	"testing"

	"github.com/maxb1906/socle/v2/suite/conformance"
)

// Profil « simulation » sans rapport : erreur d'exécution propre (code 3).
func TestSuiteConformance(t *testing.T) {
	exe := conformance.Build(t, ".", "")
	conformance.Test(t, conformance.Options{Command: []string{exe}, Tool: "etau", Profiles: []string{"simulation"}})
}
