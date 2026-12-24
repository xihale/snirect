package main

/*
#include <stdlib.h>
*/
import "C"
import "unsafe"

func cToGoString(s *C.char) string {
	if s == nil {
		return ""
	}
	return C.GoString(s)
}

//export SnirectSetDataDir
func SnirectSetDataDir(dir *C.char) {
	defaultEngine.setDataDir(cToGoString(dir))
}

//export SnirectStartProxy
func SnirectStartProxy(configJSON *C.char) *C.char {
	return C.CString(defaultEngine.startProxy(cToGoString(configJSON)))
}

//export SnirectStopProxy
func SnirectStopProxy() *C.char {
	return C.CString(defaultEngine.stopProxy())
}

//export SnirectOnSleep
func SnirectOnSleep() {
	defaultEngine.onSleep()
}

//export SnirectOnWake
func SnirectOnWake() {
	defaultEngine.onWake()
}

//export SnirectOnNetworkChange
func SnirectOnNetworkChange() {
	defaultEngine.onNetworkChange()
}

//export SnirectGetCACertPEM
func SnirectGetCACertPEM() *C.char {
	return C.CString(defaultEngine.getCACertPEM())
}

//export SnirectGetStatus
func SnirectGetStatus() *C.char {
	return C.CString(defaultEngine.getStatus())
}

//export SnirectGetLogs
func SnirectGetLogs(maxLines C.int) *C.char {
	return C.CString(defaultEngine.getLogs(int(maxLines)))
}

//export SnirectGetLogsSince
func SnirectGetLogsSince(afterSeq C.ulonglong, maxLines C.int) *C.char {
	return C.CString(defaultEngine.getLogsSince(uint64(afterSeq), int(maxLines)))
}

//export SnirectClearLogs
func SnirectClearLogs() {
	defaultEngine.clearLogs()
}

//export SnirectFlushLogs
func SnirectFlushLogs() {
	defaultEngine.flushLogs()
}

//export SnirectCheckUpdate
func SnirectCheckUpdate(currentVersion *C.char) *C.char {
	return C.CString(defaultEngine.checkUpdate(cToGoString(currentVersion)))
}

//export SnirectStartCertServer
func SnirectStartCertServer() *C.char {
	return C.CString(defaultEngine.startCertServer())
}

//export SnirectStopCertServer
func SnirectStopCertServer() *C.char {
	return C.CString(defaultEngine.stopCertServer())
}

//export SnirectReloadRules
func SnirectReloadRules(configJSON *C.char) *C.char {
	return C.CString(defaultEngine.reloadRules(cToGoString(configJSON)))
}

//export SnirectSyncRules
func SnirectSyncRules(urlsJSON *C.char) *C.char {
	return C.CString(defaultEngine.syncRules(cToGoString(urlsJSON)))
}

//export SnirectResetUpstreamRules
func SnirectResetUpstreamRules() *C.char {
	return C.CString(defaultEngine.resetUpstreamRules())
}

//export SnirectProbeDNS
func SnirectProbeDNS(configJSON *C.char) *C.char {
	return C.CString(defaultEngine.probeDNS(cToGoString(configJSON)))
}

//export SnirectTestHost
func SnirectTestHost(host *C.char, configJSON *C.char) *C.char {
	return C.CString(defaultEngine.testHost(cToGoString(host), cToGoString(configJSON)))
}

//export SnirectExportDiagnostics
func SnirectExportDiagnostics(configJSON *C.char, caTrustStatus *C.char, appVersion *C.char, optionsJSON *C.char) *C.char {
	return C.CString(defaultEngine.exportDiagnostics(
		cToGoString(configJSON),
		cToGoString(caTrustStatus),
		cToGoString(appVersion),
		cToGoString(optionsJSON),
	))
}

//export SnirectFreeString
func SnirectFreeString(s *C.char) {
	if s != nil {
		C.free(unsafe.Pointer(s))
	}
}

func main() {}
