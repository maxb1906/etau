package main

import (
	"strings"

	"github.com/maxb1906/etau/internal/fix"
	"github.com/maxb1906/socle/v2/cli/page"
)

func planDoc(fixes []fix.Fix, status map[string]string, lang string) *page.Document {
	var rows [][]string
	for _, f := range fixes {
		var ch []string
		for _, c := range f.Changes {
			ch = append(ch, c.Describe())
		}
		st := f.Manual
		if f.Manual == "" {
			st = "automatique"
			if s, ok := status[f.ID()]; ok {
				st = s
			}
		}
		rb := ""
		if f.Reboot {
			rb = "oui"
		}
		rows = append(rows, []string{f.ID(), f.Title.In(lang), strings.Join(ch, " ; "), string(f.Risk), rb, f.Warning.In(lang), st})
	}
	return &page.Document{Title: "Durcissement Aplomb", Sections: []page.Section{{ID: "corrections", Title: "Corrections", Blocks: []page.Block{
		{Table: &page.Table{Headers: []string{"Constat", "Correction", "Changements", "Risque", "Redémarrage", "Attention", "État"}, Rows: rows}}}}}}
}
