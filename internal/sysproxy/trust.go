package sysproxy

import (
	"fmt"
	"os"
	"sync"
)

// TrustState describes the CA trust status of a single certificate store.
type TrustState string

const (
	TrustInstalled     TrustState = "installed"
	TrustNotInstalled  TrustState = "not installed"
	TrustUnknown       TrustState = "unknown"
	TrustNotApplicable TrustState = "not applicable"
)

// StoreTrust captures trust status for one certificate store (OS, Chrome/Steam NSS, or Firefox).
type StoreTrust struct {
	Name      string
	Present   bool
	State     TrustState
	Detail    string
	FixHint   string
	SubStores []StoreTrust
}

// TrustReport aggregates CA file existence and per-store trust inspection results.
type TrustReport struct {
	CertPath   string
	CertExists bool
	System     StoreTrust
	Chrome     StoreTrust
	Firefox    StoreTrust
}

// PresentStores returns all stores that exist on this host in display order.
func (r TrustReport) PresentStores() []StoreTrust {
	stores := []StoreTrust{r.System}
	if r.Chrome.Present {
		stores = append(stores, r.Chrome)
	}
	if r.Firefox.Present {
		stores = append(stores, r.Firefox)
	}
	return stores
}

// UntrustedBrowserStores returns present browser NSS stores whose trust state is not installed.
func (r TrustReport) UntrustedBrowserStores() []StoreTrust {
	var untrusted []StoreTrust
	if r.Chrome.Present && r.Chrome.State != TrustInstalled {
		untrusted = append(untrusted, r.Chrome)
	}
	if r.Firefox.Present && r.Firefox.State != TrustInstalled {
		untrusted = append(untrusted, r.Firefox)
	}
	return untrusted
}

// checkCertStatusFn is an internal seam so tests can override OS trust checks.
var checkCertStatusFn = CheckCertStatus

// InspectTrust inspects CA file existence and trust across the OS trust store,
// Linux Chrome/Steam NSS databases, and Firefox-family browsers.
func InspectTrust(certPath string) TrustReport {
	report := TrustReport{
		CertPath: certPath,
		System: StoreTrust{
			Name:    "System",
			Present: true,
			State:   TrustNotInstalled,
			FixHint: "snirect cert install",
		},
		Chrome: StoreTrust{
			Name:  "Chrome NSS",
			State: TrustNotApplicable,
		},
		Firefox: StoreTrust{
			Name:  "Firefox",
			State: TrustNotApplicable,
		},
	}

	_, statErr := os.Stat(certPath)
	certExists := statErr == nil
	report.CertExists = certExists

	var (
		sysTrust     = report.System
		chromeTrust  StoreTrust
		firefoxTrust StoreTrust
	)

	var wg sync.WaitGroup
	if certExists {
		wg.Add(1)
		go func() {
			defer wg.Done()
			installed, err := checkCertStatusFn(certPath)
			switch {
			case err != nil:
				sysTrust.State = TrustUnknown
				sysTrust.Detail = err.Error()
			case installed:
				sysTrust.State = TrustInstalled
				sysTrust.FixHint = ""
			default:
				sysTrust.State = TrustNotInstalled
			}
		}()
	}

	wg.Add(2)
	go func() {
		defer wg.Done()
		chromeTrust = inspectChromeTrust()
	}()
	go func() {
		defer wg.Done()
		firefoxTrust = inspectFirefoxTrust()
	}()

	wg.Wait()

	report.System = sysTrust
	report.Chrome = chromeTrust
	report.Firefox = firefoxTrust

	return report
}

func inspectChromeTrust() StoreTrust {
	st := StoreTrust{
		Name:  "Chrome NSS",
		State: TrustNotApplicable,
	}
	if currentGOOS() != "linux" {
		return st
	}
	trusted, total, subStores, err := inspectLinuxNSSStores()
	if total == 0 {
		return st
	}
	st.Present = true
	st.SubStores = subStores
	if err != nil {
		st.State = TrustUnknown
		st.Detail = err.Error()
		st.FixHint = "snirect cert install"
		return st
	}
	switch trusted {
	case total:
		st.State = TrustInstalled
		if total > 1 {
			st.Detail = fmt.Sprintf("%d/%d stores trusted", trusted, total)
		}
	case 0:
		st.State = TrustNotInstalled
		if total > 1 {
			st.Detail = fmt.Sprintf("0/%d stores trusted", total)
		}
		st.FixHint = "snirect cert install"
	default:
		st.State = TrustNotInstalled
		st.Detail = fmt.Sprintf("%d/%d stores trusted", trusted, total)
		st.FixHint = "snirect cert install"
	}
	return st
}

func inspectFirefoxTrust() StoreTrust {
	st := StoreTrust{
		Name:  "Firefox",
		State: TrustNotApplicable,
	}
	if currentGOOS() == "windows" {
		profiles, err := findFirefoxProfiles()
		if err != nil || len(profiles) == 0 {
			return st
		}
		st.Present = true
		enabled, err := checkWindowsFirefoxPolicy()
		switch {
		case err != nil:
			st.State = TrustUnknown
			st.Detail = err.Error()
			st.FixHint = "snirect cert install --firefox"
		case enabled:
			st.State = TrustInstalled
			if warn := WindowsFirefoxForkWarning(); warn != "" {
				st.Detail = warn
			}
		default:
			st.State = TrustNotInstalled
			st.Detail = "HKCU ImportEnterpriseRoots policy not enabled"
			st.FixHint = "snirect cert install --firefox"
		}
		return st
	}

	trusted, total, err := countTrustedFirefoxProfiles()
	if err != nil {
		if total > 0 {
			st.Present = true
			st.State = TrustUnknown
			st.Detail = err.Error()
			st.FixHint = "snirect cert install --firefox"
		}
		return st
	}
	if total == 0 {
		return st
	}
	st.Present = true
	switch trusted {
	case total:
		st.State = TrustInstalled
	case 0:
		st.State = TrustNotInstalled
		st.FixHint = "snirect cert install --firefox"
	default:
		st.State = TrustNotInstalled
		st.Detail = fmt.Sprintf("%d/%d profiles trusted", trusted, total)
		st.FixHint = "snirect cert install --firefox"
	}
	return st
}
