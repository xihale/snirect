import Foundation
import SnirectCore
import XCTest
@testable import Snirect

@MainActor
final class UIStateAndErrorActionTests: XCTestCase {
    func testProbeAllMarksAllUpstreamsFailedWhenSummaryHasErrorAndEmptyResults() {
        let servers = [
            "https://dns.alidns.com/dns-query",
            "tls://223.5.5.5",
        ]
        let summary = DNSProbeSummary(
            probeHost: "github.com",
            ok: false,
            results: [],
            error: "network offline"
        )

        let states = DNSSettingsView.resolvedProbeStates(for: servers, summary: summary)

        XCTAssertEqual(states.count, servers.count)
        for server in servers {
            XCTAssertEqual(states[server], .failed(.raw("network offline"), hint: nil))
        }
    }

    func testProbeAllMarksMissingUpstreamsNoResponseWhenSummaryErrorEmpty() throws {
        let json = """
        {
          "probe_host": "github.com",
          "ok": false,
          "results": [
            {
              "upstream": "https://dns.alidns.com/dns-query",
              "scheme": "https",
              "ok": true,
              "duration_ms": 42,
              "addresses": ["140.82.112.4"],
              "category": "",
              "error": "",
              "hint": ""
            },
            {
              "upstream": "tls://223.5.5.5",
              "scheme": "tls",
              "ok": false,
              "duration_ms": 5000,
              "addresses": [],
              "category": "timeout",
              "error": "TLS handshake timed out after 5s",
              "hint": "Check bootstrap DNS or switch to DoH over port 443."
            }
          ],
          "error": ""
        }
        """
        let summary = try JSONDecoder().decode(DNSProbeSummary.self, from: Data(json.utf8))
        let servers = [
            "https://dns.alidns.com/dns-query",
            "tls://223.5.5.5",
            "quic://dns.adguard-dns.com",
        ]

        let states = DNSSettingsView.resolvedProbeStates(for: servers, summary: summary)

        XCTAssertEqual(states["https://dns.alidns.com/dns-query"], .ok(42))
        XCTAssertEqual(
            states["tls://223.5.5.5"],
            .failed(
                .raw("TLS handshake timed out after 5s"),
                hint: "Check bootstrap DNS or switch to DoH over port 443."
            )
        )
        XCTAssertEqual(states["quic://dns.adguard-dns.com"], .failed(.noResponse, hint: nil))
    }

    func testLogsExportTextRespectsActiveFilters() {
        let entries = [
            LogEntry(id: 0, timestamp: "12:00:01", level: .info, message: "started", rawLine: "12:00:01 [INFO] started"),
            LogEntry(id: 1, timestamp: "12:00:02", level: .error, message: "boom", rawLine: "12:00:02 [ERROR] boom"),
        ]
        let allLogsText = "12:00:01 [INFO] started\n12:00:02 [ERROR] boom\n12:00:03 [DEBUG] extra"

        XCTAssertEqual(
            LogsView.exportText(entries: [entries[1]], allLogsText: allLogsText, hasActiveFilters: true),
            "12:00:02 [ERROR] boom"
        )
        XCTAssertEqual(
            LogsView.exportText(entries: [], allLogsText: allLogsText, hasActiveFilters: true),
            ""
        )
        XCTAssertEqual(
            LogsView.exportText(entries: entries, allLogsText: allLogsText, hasActiveFilters: false),
            allLogsText
        )
    }

    func testVPNErrorSupportsRetryConnectClassification() {
        XCTAssertTrue(VPNError.startFailed("timeout").supportsRetryConnect)
        XCTAssertTrue(VPNError.reconnectFailed("timeout").supportsRetryConnect)
        XCTAssertTrue(VPNError.loadConfigFailed("permission denied").supportsRetryConnect)

        XCTAssertFalse(VPNError.caNotGenerated.supportsRetryConnect)
        XCTAssertFalse(VPNError.certServerStartFailed.supportsRetryConnect)
        XCTAssertFalse(VPNError.openSafariFailed("http://127.0.0.1:8080/ca.cer").supportsRetryConnect)
        XCTAssertFalse(VPNError.raw("cert server error").supportsRetryConnect)
    }
}
