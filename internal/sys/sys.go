// Package sys abstrait les modifications système d'Étau : registre,
// services, préférences Defender, compte Administrateur intégré.
package sys

import "github.com/maxb1906/socle/v2/winutil"

// Service est l'état d'un service.
type Service struct {
	StartType uint32 `json:"start_type"` // 2 auto, 3 manuel, 4 désactivé
	Running   bool   `json:"running"`
}

// System est l'interface système (réelle sous Windows, fausse en test).
type System interface {
	Registry() winutil.Registry
	Service(name string) (Service, error)
	SetService(name string, s Service) error
	MpPref(names []string) (map[string]int64, error)
	SetMpPref(values map[string]int64) error
	BuiltinAdmin() (name string, disabled bool, err error)
	SetUserDisabled(name string, disabled bool) error
}
