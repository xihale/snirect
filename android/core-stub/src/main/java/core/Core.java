package core;

/**
 * Compile-only stub matching the gomobile-generated {@code core.Core} class from
 * {@code android/app/libs/core.aar}. Used only when {@code core.aar} has not been
 * built locally (e.g. during JVM unit tests in CI) and never packaged into APKs.
 */
public final class Core {
    private Core() {}

    public static void setDataDir(String path) {
        throw new UnsupportedOperationException("core.aar stub");
    }

    public static byte[] getCACertificate() {
        throw new UnsupportedOperationException("core.aar stub");
    }

    public static void startEngine(long fd, String configStr, EngineCallbacks cb) {
        throw new UnsupportedOperationException("core.aar stub");
    }

    public static void startProxyEngine(String configStr, EngineCallbacks cb) {
        throw new UnsupportedOperationException("core.aar stub");
    }

    public static void stopEngine() {
        throw new UnsupportedOperationException("core.aar stub");
    }

    public static void onLightSleep() {
        throw new UnsupportedOperationException("core.aar stub");
    }

    public static void onSleep() {
        throw new UnsupportedOperationException("core.aar stub");
    }

    public static void onWake() {
        throw new UnsupportedOperationException("core.aar stub");
    }

    public static void onNetworkChange() {
        throw new UnsupportedOperationException("core.aar stub");
    }

    public static UpdateInfo checkUpdate(String current) throws Exception {
        throw new UnsupportedOperationException("core.aar stub");
    }

    public static String probeDNS(String configStr) {
        throw new UnsupportedOperationException("core.aar stub");
    }

    public static String testHost(String host, String configStr) {
        throw new UnsupportedOperationException("core.aar stub");
    }

    public static String exportDiagnostics(String configStr, boolean caInstalled, String appVersion, String recentLogs) {
        throw new UnsupportedOperationException("core.aar stub");
    }

    public static void reloadRules(String configJSON) throws Exception {
        throw new UnsupportedOperationException("core.aar stub");
    }

    public static RuleSyncInfo syncUpstreamRules(String urlsJSON) throws Exception {
        throw new UnsupportedOperationException("core.aar stub");
    }

    public static void resetUpstreamRules() throws Exception {
        throw new UnsupportedOperationException("core.aar stub");
    }
}
