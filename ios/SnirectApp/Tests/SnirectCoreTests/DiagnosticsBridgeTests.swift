import Foundation
import SnirectCore
import XCTest

final class DiagnosticsBridgeTests: XCTestCase {
    func testCATrustStatusCanonicalValues() {
        XCTAssertEqual(CATrustStatus.trusted.canonicalValue, "trusted")
        XCTAssertEqual(CATrustStatus.untrusted.canonicalValue, "untrusted")
        XCTAssertEqual(CATrustStatus.notGenerated.canonicalValue, "not_found")
        XCTAssertEqual(CATrustStatus.unknown.canonicalValue, "unknown")
    }

    func testDecodeHostTestResultReportsErrorOnMalformedJSON() {
        let result = SnirectCoreBridge.decodeHostTestResult(from: "{not-valid-json", host: "example.com")
        XCTAssertFalse(result.ok)
        XCTAssertEqual(result.host, "example.com")
        XCTAssertTrue(result.stages.isEmpty)
        XCTAssertTrue(result.error.contains("Invalid core response"))
    }

    func testDecodeHostTestResultReportsLocalizedErrorOnEmptyResponse() {
        let result = SnirectCoreBridge.decodeHostTestResult(from: "   ", host: "example.com")
        XCTAssertFalse(result.ok)
        XCTAssertEqual(result.host, "example.com")
        XCTAssertTrue(result.stages.isEmpty)
        XCTAssertFalse(result.error.isEmpty)
    }

    func testDiagnosticExportOptionsEncodesExpectedSnakeCaseKeys() throws {
        let options = DiagnosticExportOptions(
            serviceStatus: "running",
            recentLogs: ["[INFO] started", "[WARN] retry"]
        )
        let data = try JSONEncoder().encode(options)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(json["service_status"] as? String, "running")
        XCTAssertEqual(json["recent_logs"] as? [String], ["[INFO] started", "[WARN] retry"])
    }
}
