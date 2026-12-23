package service

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"
)

func escapeXMLText(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

// renderDarwinPlist builds the macOS LaunchAgent plist XML content.
// When logPath is non-empty, StandardOutPath and StandardErrorPath are included
// so launchd persists service stdout and stderr to disk.
func renderDarwinPlist(label, exe string, args []string, logPath string) string {
	var argItems strings.Builder
	fmt.Fprintf(&argItems, "\t\t<string>%s</string>\n", escapeXMLText(exe))
	for _, arg := range args {
		fmt.Fprintf(&argItems, "\t\t<string>%s</string>\n", escapeXMLText(arg))
	}

	var logKeys strings.Builder
	if logPath != "" {
		escapedLog := escapeXMLText(logPath)
		fmt.Fprintf(&logKeys, "\t<key>StandardOutPath</key>\n\t<string>%s</string>\n", escapedLog)
		fmt.Fprintf(&logKeys, "\t<key>StandardErrorPath</key>\n\t<string>%s</string>\n", escapedLog)
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
%s	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
%s</dict>
</plist>
`, escapeXMLText(label), argItems.String(), logKeys.String())
}
