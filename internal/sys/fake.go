package sys

import (
	"errors"

	"github.com/maxb1906/socle/v2/winutil"
)

// Fake est un système en mémoire (tests, démonstration hors Windows).
type Fake struct {
	Reg      *winutil.MemRegistry
	Services map[string]Service
	Pref     map[string]int64
	Admin    string
	AdminOff bool
	FailPref bool
}

// NewFake crée un système factice.
func NewFake() *Fake {
	return &Fake{Reg: winutil.NewMemRegistry(), Services: map[string]Service{}, Pref: map[string]int64{}, Admin: "Administrateur"}
}

func (f *Fake) Registry() winutil.Registry { return f.Reg }

func (f *Fake) Service(name string) (Service, error) {
	s, ok := f.Services[name]
	if !ok {
		return Service{}, errors.New("service inconnu : " + name)
	}
	return s, nil
}

func (f *Fake) SetService(name string, s Service) error { f.Services[name] = s; return nil }

func (f *Fake) MpPref(names []string) (map[string]int64, error) {
	out := map[string]int64{}
	for _, n := range names {
		out[n] = f.Pref[n]
	}
	return out, nil
}

func (f *Fake) SetMpPref(v map[string]int64) error {
	if f.FailPref {
		return errors.New("protection contre les falsifications active")
	}
	for k, x := range v {
		f.Pref[k] = x
	}
	return nil
}

func (f *Fake) BuiltinAdmin() (string, bool, error) { return f.Admin, f.AdminOff, nil }

func (f *Fake) SetUserDisabled(_ string, off bool) error { f.AdminOff = off; return nil }
