import SwiftUI

enum LogLevel: String, CaseIterable, Identifiable, Sendable {
    case info = "INFO"
    case warn = "WARN"
    case error = "ERROR"
    case debug = "DEBUG"

    var id: String { rawValue }

    var displayName: String {
        rawValue
    }

    var tintColor: Color {
        switch self {
        case .info:
            return Theme.secondary
        case .warn:
            return Theme.warning
        case .error:
            return Theme.danger
        case .debug:
            return Theme.secondary
        }
    }
}

struct LogEntry: Identifiable, Equatable, Sendable {
    let id: Int
    let timestamp: String
    let level: LogLevel
    let message: String
    let rawLine: String
}

enum LogParser {
    /// Parses Go core log lines formatted like `15:04:05 [INFO] message`.
    static func parse(_ raw: String) -> [LogEntry] {
        guard !raw.isEmpty else { return [] }
        let lines = raw.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
        return parseLines(lines, startingID: 0)
    }

    static func parseLines(_ lines: [String], startingID: Int = 0) -> [LogEntry] {
        guard !lines.isEmpty else { return [] }
        var result: [LogEntry] = []
        result.reserveCapacity(lines.count)

        var nextID = startingID
        for line in lines {
            guard !line.isEmpty else { continue }
            result.append(parseLine(line, index: nextID))
            nextID += 1
        }
        return result
    }

    private static func parseLine(_ line: String, index: Int) -> LogEntry {
        guard let openBracket = line.firstIndex(of: "["),
              let closeBracket = line[openBracket...].firstIndex(of: "]"),
              openBracket < closeBracket
        else {
            return LogEntry(
                id: index,
                timestamp: "",
                level: inferLevel(from: line),
                message: line,
                rawLine: line
            )
        }

        let tsPart = line[..<openBracket].trimmingCharacters(in: .whitespaces)
        let levelStart = line.index(after: openBracket)
        let levelRaw = line[levelStart..<closeBracket].uppercased()
        let msgStart = line.index(after: closeBracket)
        let message = line[msgStart...].trimmingCharacters(in: .whitespaces)

        let level: LogLevel
        switch levelRaw {
        case "INFO":
            level = .info
        case "WARN", "WARNING":
            level = .warn
        case "ERROR", "ERR":
            level = .error
        case "DEBUG":
            level = .debug
        default:
            level = inferLevel(from: line)
        }

        return LogEntry(
            id: index,
            timestamp: tsPart,
            level: level,
            message: message.isEmpty ? line : message,
            rawLine: line
        )
    }

    private static func inferLevel(from line: String) -> LogLevel {
        let upper = line.uppercased()
        if upper.contains("ERROR") || upper.contains("FATAL") || upper.contains("FAIL") {
            return .error
        }
        if upper.contains("WARN") {
            return .warn
        }
        if upper.contains("DEBUG") {
            return .debug
        }
        return .info
    }
}
