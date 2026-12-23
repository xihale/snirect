package core;

/**
 * Compile-only stub matching the gomobile-generated {@code core.EngineCallbacks}
 * interface from {@code android/app/libs/core.aar}.
 */
public interface EngineCallbacks {
    void onStatusChanged(String status);
    boolean protect(long fd);
    void onEngineStarted();
    void onEngineError(String reason);
    void onEngineStopped(String reason);
    void onCertRejected(String payload);
    int lookupUID(String srcIP, int srcPort, String dstIP, int dstPort);
}
