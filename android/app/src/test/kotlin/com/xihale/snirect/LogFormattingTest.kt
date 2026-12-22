package com.xihale.snirect

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import com.xihale.snirect.ui.screens.ParsedLog
import com.xihale.snirect.ui.screens.formatLogMessage
import com.xihale.snirect.ui.screens.parseLogMessage
import org.junit.Assert.assertEquals
import org.junit.Test

class LogFormattingTest {

    @Test
    fun parseLogMessageExtractsModuleTag() {
        assertEquals(
            ParsedLog(module = "dns", body = "query host=example.com"),
            parseLogMessage("  [dns] query host=example.com  ")
        )
        assertEquals(
            ParsedLog(module = "upstream_v2", body = "connected addr=127.0.0.1:443"),
            parseLogMessage("[upstream_v2] connected addr=127.0.0.1:443")
        )
    }

    @Test
    fun parseLogMessageHandlesNoModuleTag() {
        assertEquals(
            ParsedLog(module = null, body = "plain message without tag"),
            parseLogMessage("  plain message without tag ")
        )
    }

    @Test
    fun formatLogMessageHighlightsKeyValueAndErrorTokens() {
        val keyColor = Color(0xFF112233)
        val valueColor = Color(0xFF445566)
        val errorColor = Color(0xFFCC0000)

        val input = "dial addr=127.0.0.1:443 error=timeout host=example.com done"
        val formatted = formatLogMessage(input, keyColor, valueColor, errorColor)

        assertEquals(input, formatted.text)
        // 3 key=value pairs -> 6 span styles (key= and value for each)
        assertEquals(6, formatted.spanStyles.size)

        // addr=127.0.0.1:443
        assertEquals("addr=", input.substring(formatted.spanStyles[0].start, formatted.spanStyles[0].end))
        assertEquals(keyColor, formatted.spanStyles[0].item.color)
        assertEquals(FontWeight.SemiBold, formatted.spanStyles[0].item.fontWeight)
        assertEquals("127.0.0.1:443", input.substring(formatted.spanStyles[1].start, formatted.spanStyles[1].end))
        assertEquals(valueColor, formatted.spanStyles[1].item.color)

        // error=timeout
        assertEquals("error=", input.substring(formatted.spanStyles[2].start, formatted.spanStyles[2].end))
        assertEquals(errorColor, formatted.spanStyles[2].item.color)
        assertEquals(FontWeight.SemiBold, formatted.spanStyles[2].item.fontWeight)
        assertEquals("timeout", input.substring(formatted.spanStyles[3].start, formatted.spanStyles[3].end))
        assertEquals(errorColor, formatted.spanStyles[3].item.color)

        // host=example.com
        assertEquals("host=", input.substring(formatted.spanStyles[4].start, formatted.spanStyles[4].end))
        assertEquals(keyColor, formatted.spanStyles[4].item.color)
        assertEquals("example.com", input.substring(formatted.spanStyles[5].start, formatted.spanStyles[5].end))
        assertEquals(valueColor, formatted.spanStyles[5].item.color)
    }
}
