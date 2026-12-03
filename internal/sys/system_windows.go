//go:build windows

package sys

import (
	"errors"
	"fmt"
	"time"
	"unsafe"

	"github.com/maxb1906/socle/v2/winutil"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type real struct{}

// Real renvoie le système Windows.
func Real() System { return real{} }

func (real) Registry() winutil.Registry { return winutil.SystemRegistry() }

func (real) Service(name string) (Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return Service{}, err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return Service{}, err
	}
	defer s.Close()
	cfg, err := s.Config()
	if err != nil {
		return Service{}, err
	}
	st, err := s.Query()
	if err != nil {
		return Service{}, err
	}
	return Service{StartType: cfg.StartType, Running: st.State == svc.Running}, nil
}

func (real) SetService(name string, want Service) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()
	cfg, err := s.Config()
	if err != nil {
		return err
	}
	if cfg.StartType != want.StartType {
		cfg.StartType = want.StartType
		if err := s.UpdateConfig(cfg); err != nil {
			return err
		}
	}
	st, err := s.Query()
	if err != nil {
		return err
	}
	switch {
	case want.Running && st.State != svc.Running:
		return s.Start()
	case !want.Running && st.State == svc.Running:
		if _, err := s.Control(svc.Stop); err != nil {
			return err
		}
		for i := 0; i < 60; i++ {
			if st, err = s.Query(); err == nil && st.State == svc.Stopped {
				return nil
			}
			time.Sleep(500 * time.Millisecond)
		}
		return errors.New("arrêt du service " + name + " : délai dépassé")
	}
	return nil
}

const mpNS = `root\Microsoft\Windows\Defender`

func (real) MpPref(names []string) (map[string]int64, error) {
	var raw []struct {
		DisableRealtimeMonitoring bool
		MAPSReporting             uint8
		SubmitSamplesConsent      uint8
		PUAProtection             uint8
	}
	if err := winutil.WMIQuery(mpNS, "SELECT DisableRealtimeMonitoring, MAPSReporting, SubmitSamplesConsent, PUAProtection FROM MSFT_MpPreference", &raw); err != nil {
		return nil, fmt.Errorf("MSFT_MpPreference : %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("MSFT_MpPreference vide (Defender absent ?)")
	}
	r := raw[0]
	out := map[string]int64{}
	for _, n := range names {
		switch n {
		case "DisableRealtimeMonitoring":
			if r.DisableRealtimeMonitoring {
				out[n] = 1
			} else {
				out[n] = 0
			}
		case "MAPSReporting":
			out[n] = int64(r.MAPSReporting)
		case "SubmitSamplesConsent":
			out[n] = int64(r.SubmitSamplesConsent)
		case "PUAProtection":
			out[n] = int64(r.PUAProtection)
		default:
			return nil, fmt.Errorf("préférence Defender non gérée : %s", n)
		}
	}
	return out, nil
}

func (real) SetMpPref(values map[string]int64) error {
	in := map[string]any{}
	for k, v := range values {
		if k == "DisableRealtimeMonitoring" {
			in[k] = v != 0
		} else {
			in[k] = uint8(v)
		}
	}
	res, err := winutil.WMIExecMethod(mpNS, "MSFT_MpPreference", "Set", in, "ReturnValue")
	if err != nil {
		return fmt.Errorf("MSFT_MpPreference.Set : %w", err)
	}
	if rc := winutil.ReturnCode(res); rc != 0 {
		return fmt.Errorf("MSFT_MpPreference.Set : code %d (protection contre les falsifications ?)", rc)
	}
	return nil
}

func (real) BuiltinAdmin() (string, bool, error) {
	var us []struct {
		Name     string
		SID      string
		Disabled bool
	}
	if err := winutil.WMIQuery("", "SELECT Name, SID, Disabled FROM Win32_UserAccount WHERE LocalAccount = TRUE", &us); err != nil {
		return "", false, err
	}
	for _, u := range us {
		if len(u.SID) > 4 && u.SID[len(u.SID)-4:] == "-500" {
			return u.Name, u.Disabled, nil
		}
	}
	return "", false, errors.New("compte RID 500 introuvable")
}

var (
	netapi           = windows.NewLazySystemDLL("netapi32.dll")
	procNetUserGet   = netapi.NewProc("NetUserGetInfo")
	procNetUserSet   = netapi.NewProc("NetUserSetInfo")
	procNetApiBufFre = netapi.NewProc("NetApiBufferFree")
)

const ufAccountDisable = 0x2

func (real) SetUserDisabled(name string, disabled bool) error {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var buf *byte
	if r, _, _ := procNetUserGet.Call(0, uintptr(unsafe.Pointer(n)), 1, uintptr(unsafe.Pointer(&buf))); r != 0 {
		return fmt.Errorf("NetUserGetInfo : %w", windows.Errno(r))
	}
	// USER_INFO_1 : name, password (pointeurs), password_age, priv (DWORD),
	// home_dir (pointeur), comment (pointeur), flags (DWORD), script_path.
	ptr := unsafe.Sizeof(uintptr(0))
	flagsOff := 2*ptr + 8 + 2*ptr
	flags := *(*uint32)(unsafe.Add(unsafe.Pointer(buf), flagsOff))
	procNetApiBufFre.Call(uintptr(unsafe.Pointer(buf)))
	if disabled {
		flags |= ufAccountDisable
	} else {
		flags &^= ufAccountDisable
	}
	info := flags // USER_INFO_1008 : un seul DWORD
	if r, _, _ := procNetUserSet.Call(0, uintptr(unsafe.Pointer(n)), 1008, uintptr(unsafe.Pointer(&info)), 0); r != 0 {
		return fmt.Errorf("NetUserSetInfo : %w", windows.Errno(r))
	}
	return nil
}
