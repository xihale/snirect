//go:build !windows

package sysproxy

import "errors"

var errWindowsPolicyUnsupported = errors.New("windows Firefox registry policy is only supported on Windows")

func readWindowsFirefoxEnterpriseRootsPlatform() (uint32, bool, error) {
	return 0, false, errWindowsPolicyUnsupported
}

func writeWindowsFirefoxEnterpriseRootsPlatform(uint32) error {
	return errWindowsPolicyUnsupported
}

func deleteWindowsFirefoxEnterpriseRootsPlatform() error {
	return errWindowsPolicyUnsupported
}

func readWindowsSnirectFirefoxManagedPlatform() (bool, error) {
	return false, errWindowsPolicyUnsupported
}

func setWindowsSnirectFirefoxManagedPlatform(bool) error {
	return errWindowsPolicyUnsupported
}
