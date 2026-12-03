//go:build !windows

package sys

import (
	"errors"

	"github.com/maxb1906/socle/v2/winutil"
)

type other struct{}

var errWin = errors.New("Windows uniquement")

// Real renvoie le système réel (Windows uniquement).
func Real() System { return other{} }

func (other) Registry() winutil.Registry                { return winutil.NewMemRegistry() }
func (other) Service(string) (Service, error)           { return Service{}, errWin }
func (other) SetService(string, Service) error          { return errWin }
func (other) MpPref([]string) (map[string]int64, error) { return nil, errWin }
func (other) SetMpPref(map[string]int64) error          { return errWin }
func (other) BuiltinAdmin() (string, bool, error)       { return "", false, errWin }
func (other) SetUserDisabled(string, bool) error        { return errWin }
