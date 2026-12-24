//go:build windows

package service

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/sysproxy"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	runKeyPath   = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValueName = "Snirect"
)

func installPlatform(exe string, args []string) error {
	cmdLine := fmt.Sprintf(`"%s"`, exe)
	if len(args) > 0 {
		cmdLine = fmt.Sprintf(`"%s" %s`, exe, strings.Join(args, " "))
	}

	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("opening registry key: %w", err)
	}
	defer k.Close()

	if err := k.SetStringValue(runValueName, cmdLine); err != nil {
		return fmt.Errorf("setting registry autostart value: %w", err)
	}

	return restartPlatform()
}

func uninstallPlatform() error {
	_ = stopPlatform()

	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err == nil {
		defer k.Close()
		if err := k.DeleteValue(runValueName); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return fmt.Errorf("deleting registry value: %w", err)
		}
	}
	return nil
}

func startPlatform() error {
	if isRunningWindows() {
		return nil
	}

	var cmdStr string
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.QUERY_VALUE)
	if err == nil {
		cmdStr, _, _ = k.GetStringValue(runValueName)
		k.Close()
	}

	var exePath string
	var exeArgs []string
	if cmdStr != "" {
		exePath, exeArgs = splitCommandLine(cmdStr)
	}
	if exePath == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		exePath = exe
		exeArgs = []string{"run"}
	}

	cmd := exec.Command(exePath, exeArgs...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS | 0x08000000, // CREATE_NO_WINDOW = 0x08000000
		HideWindow:    true,
	}

	logPath, err := config.DefaultServiceLogPath()
	if err != nil {
		return fmt.Errorf("resolving service log path: %w", err)
	}
	if logPath != "" {
		logFile, err := openWindowsServiceLog(logPath)
		if err != nil {
			return fmt.Errorf("opening service log file: %w", err)
		}
		defer logFile.Close()
		cmd.Stdout = logFile
		cmd.Stderr = logFile
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("spawning background process: %w", err)
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}

func openWindowsServiceLog(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, fmt.Errorf("creating log dir: %w", err)
	}
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// Open with FILE_APPEND_DATA and full read/write/delete share access so
	// `snirect logs -f` can read while the background service appends.
	h, err := windows.CreateFile(
		pathPtr,
		windows.FILE_APPEND_DATA|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func stopPlatform() error {
	_ = exec.Command("taskkill", "/F", "/IM", "snirect.exe", "/FI", fmt.Sprintf("PID ne %d", os.Getpid())).Run()
	return clearSnirectPAC()
}

func clearSnirectPAC() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, sysproxy.WindowsInternetSettingsSubkey, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("opening Internet Settings registry key: %w", err)
	}
	val, _, err := k.GetStringValue("AutoConfigURL")
	k.Close()
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("reading AutoConfigURL: %w", err)
	}
	if !sysproxy.IsSnirectPACURL(val) {
		return nil
	}
	return sysproxy.ClearPAC()
}

func restartPlatform() error {
	_ = stopPlatform()
	return startPlatform()
}

func reloadPlatform() error {
	return ErrReloadUnsupported
}

func statusPlatform() (installed, running bool, detail string) {
	var installedState bool
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.QUERY_VALUE)
	if err == nil {
		val, _, valErr := k.GetStringValue(runValueName)
		k.Close()
		if valErr == nil && val != "" {
			installedState = true
		}
	}

	runningState := isRunningWindows()
	if runningState {
		return installedState, true, "running"
	}
	if installedState {
		return true, false, "stopped"
	}
	return false, false, ""
}

func isRunningWindows() bool {
	out, err := exec.Command("tasklist", "/FI", "IMAGENAME eq snirect.exe", "/FI", fmt.Sprintf("PID ne %d", os.Getpid()), "/FO", "CSV", "/NH").Output()
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(string(out)), "snirect.exe")
}

func splitCommandLine(cmdLine string) (string, []string) {
	cmdLine = strings.TrimSpace(cmdLine)
	if strings.HasPrefix(cmdLine, "\"") {
		idx := strings.Index(cmdLine[1:], "\"")
		if idx >= 0 {
			exe := cmdLine[1 : 1+idx]
			rest := strings.TrimSpace(cmdLine[1+idx+1:])
			return exe, strings.Fields(rest)
		}
	}
	parts := strings.Fields(cmdLine)
	if len(parts) == 0 {
		return "", nil
	}
	return parts[0], parts[1:]
}
