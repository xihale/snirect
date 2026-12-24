//go:build windows

package sysproxy

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows/registry"
)

const (
	windowsFirefoxPolicySubkey        = `Software\Policies\Mozilla\Firefox\Certificates`
	windowsFirefoxPolicyValue         = "ImportEnterpriseRoots"
	windowsSnirectStateSubkey         = `Software\snirect`
	windowsSnirectFirefoxManagedValue = "FirefoxEnterpriseRootsManaged"
)

func readWindowsFirefoxEnterpriseRootsPlatform() (uint32, bool, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, windowsFirefoxPolicySubkey, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("failed to open HKCU\\%s: %w", windowsFirefoxPolicySubkey, err)
	}
	defer key.Close()

	val, _, err := key.GetIntegerValue(windowsFirefoxPolicyValue)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("failed to read %s: %w", windowsFirefoxPolicyValue, err)
	}
	return uint32(val), true, nil
}

func writeWindowsFirefoxEnterpriseRootsPlatform(val uint32) error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, windowsFirefoxPolicySubkey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("failed to create HKCU\\%s: %w", windowsFirefoxPolicySubkey, err)
	}
	defer key.Close()

	if err := key.SetDWordValue(windowsFirefoxPolicyValue, val); err != nil {
		return fmt.Errorf("failed to set %s: %w", windowsFirefoxPolicyValue, err)
	}
	return nil
}

func deleteWindowsFirefoxEnterpriseRootsPlatform() error {
	key, err := registry.OpenKey(registry.CURRENT_USER, windowsFirefoxPolicySubkey, registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("failed to open HKCU\\%s: %w", windowsFirefoxPolicySubkey, err)
	}
	defer key.Close()

	if err := key.DeleteValue(windowsFirefoxPolicyValue); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("failed to delete %s: %w", windowsFirefoxPolicyValue, err)
	}
	return nil
}

func readWindowsSnirectFirefoxManagedPlatform() (bool, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, windowsSnirectStateSubkey, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("failed to open HKCU\\%s: %w", windowsSnirectStateSubkey, err)
	}
	defer key.Close()

	val, _, err := key.GetIntegerValue(windowsSnirectFirefoxManagedValue)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("failed to read %s: %w", windowsSnirectFirefoxManagedValue, err)
	}
	return val == 1, nil
}

func setWindowsSnirectFirefoxManagedPlatform(managed bool) error {
	if !managed {
		key, err := registry.OpenKey(registry.CURRENT_USER, windowsSnirectStateSubkey, registry.SET_VALUE)
		if err != nil {
			if errors.Is(err, registry.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("failed to open HKCU\\%s: %w", windowsSnirectStateSubkey, err)
		}
		defer key.Close()
		if err := key.DeleteValue(windowsSnirectFirefoxManagedValue); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return fmt.Errorf("failed to delete %s: %w", windowsSnirectFirefoxManagedValue, err)
		}
		return nil
	}

	key, _, err := registry.CreateKey(registry.CURRENT_USER, windowsSnirectStateSubkey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("failed to create HKCU\\%s: %w", windowsSnirectStateSubkey, err)
	}
	defer key.Close()

	if err := key.SetDWordValue(windowsSnirectFirefoxManagedValue, 1); err != nil {
		return fmt.Errorf("failed to set %s: %w", windowsSnirectFirefoxManagedValue, err)
	}
	return nil
}
