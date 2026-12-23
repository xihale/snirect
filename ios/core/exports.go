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

//export SnirectGetCACertPEM
func SnirectGetCACertPEM() *C.char {
	return C.CString(defaultEngine.getCACertPEM())
}

//export SnirectGetMobileConfig
func SnirectGetMobileConfig() *C.char {
	return C.CString(defaultEngine.getMobileConfig())
}

//export SnirectGetStatus
func SnirectGetStatus() *C.char {
	return C.CString(defaultEngine.getStatus())
}

//export SnirectGetLogs
func SnirectGetLogs(maxLines C.int) *C.char {
	return C.CString(defaultEngine.getLogs(int(maxLines)))
}

//export SnirectClearLogs
func SnirectClearLogs() {
	defaultEngine.clearLogs()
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

//export SnirectFreeString
func SnirectFreeString(s *C.char) {
	if s != nil {
		C.free(unsafe.Pointer(s))
	}
}

func main() {}
