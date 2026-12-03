// Package aplomb lit le rapport JSON d'Aplomb (AAAA-MM-JJ_HHMM.json) : seuls
// les champs utiles à Étau sont décodés.
package aplomb

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// Finding est un objet en défaut.
type Finding struct {
	Object string            `json:"object"`
	Level  string            `json:"level"`
	Params map[string]string `json:"params"`
	GPO    bool              `json:"gpo"`
}

// Check est le résultat d'une règle.
type Check struct {
	Rule     string    `json:"rule"`
	Category string    `json:"category"`
	Status   string    `json:"status"`
	Level    string    `json:"level"`
	GPO      bool      `json:"gpo"`
	Findings []Finding `json:"findings"`
}

// Report est le rapport d'Aplomb.
type Report struct {
	Meta struct {
		Tool        string `json:"tool"`
		Version     string `json:"version"`
		CollectedAt string `json:"collected_at"`
		Elevated    bool   `json:"elevated"`
	} `json:"meta"`
	Host struct {
		Name string `json:"name"`
	} `json:"host"`
	Checks []Check `json:"checks"`
}

// Load lit et contrôle un rapport d'Aplomb.
func Load(path string) (*Report, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%s : JSON illisible : %w", path, err)
	}
	if r.Meta.Tool != "aplomb" {
		return nil, errors.New(path + " n'est pas un rapport d'Aplomb (meta.tool)")
	}
	if r.Host.Name == "" {
		return nil, errors.New(path + " : nom du poste absent")
	}
	return &r, nil
}

// Failed renvoie les constats en défaut (un par objet ; la machine si aucun).
func (r *Report) Failed() []Item {
	var out []Item
	for _, c := range r.Checks {
		if c.Status != "fail" {
			continue
		}
		if len(c.Findings) == 0 {
			out = append(out, Item{Rule: c.Rule, Level: c.Level, GPO: c.GPO})
		}
		for _, f := range c.Findings {
			lvl := f.Level
			if lvl == "" {
				lvl = c.Level
			}
			out = append(out, Item{Rule: c.Rule, Object: f.Object, Level: lvl, Params: f.Params, GPO: f.GPO || c.GPO})
		}
	}
	return out
}

// Item est un constat en défaut à corriger.
type Item struct {
	Rule   string            `json:"rule"`
	Object string            `json:"object,omitempty"`
	Level  string            `json:"level"`
	Params map[string]string `json:"params,omitempty"`
	GPO    bool              `json:"gpo,omitempty"`
}
