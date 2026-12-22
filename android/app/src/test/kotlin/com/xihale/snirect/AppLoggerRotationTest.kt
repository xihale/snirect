package com.xihale.snirect

import com.xihale.snirect.util.AppLogger
import com.xihale.snirect.util.RotatingLogFileWriter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class AppLoggerRotationTest {

    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    @Test
    fun rotatesAt256KBAndMinimizesFileOpens() {
        val dir = tempFolder.newFolder("logs")
        val writer = RotatingLogFileWriter(
            dir = dir,
            fileName = AppLogger.LOG_FILE_NAME,
            maxBytes = AppLogger.LOG_FILE_MAX_BYTES,
        )

        // Each line is 100 ASCII bytes (99 chars + '\n'); 2700 lines = 270,000 bytes > 262,144 (256 KB).
        val payload = "A".repeat(90)
        for (i in 0 until 2700) {
            val line = String.format("%08d %s\n", i, payload)
            writer.write(line, flush = (i == 2699))
        }
        writer.closeQuietly()

        val current = File(dir, AppLogger.LOG_FILE_NAME)
        val rotated = File(dir, "${AppLogger.LOG_FILE_NAME}.1")

        assertTrue("Rotated backup snirect.log.1 should exist", rotated.exists())
        assertTrue("Current snirect.log should exist", current.exists())
        assertTrue(
            "Rotated file should exceed 256 KB threshold (actual=${rotated.length()})",
            rotated.length() > AppLogger.LOG_FILE_MAX_BYTES
        )
        assertTrue("Current file should contain post-rotation entries", current.length() > 0L)
        assertEquals("Should only open file twice (initial + post-rotation)", 2, writer.openCount)
        assertEquals("Should only flush once on drain", 1, writer.flushCount)
    }

    @Test
    fun recoversWhenLogFileIsDeletedExternally() {
        val dir = tempFolder.newFolder("logs-recovery")
        val writer = RotatingLogFileWriter(
            dir = dir,
            fileName = AppLogger.LOG_FILE_NAME,
            maxBytes = AppLogger.LOG_FILE_MAX_BYTES,
        )
        val logFile = File(dir, AppLogger.LOG_FILE_NAME)

        writer.write("first line\n", flush = true)
        assertTrue(logFile.exists())
        assertEquals("first line\n", logFile.readText())

        // Simulate external deletion of snirect.log
        assertTrue(logFile.delete())
        assertFalse(logFile.exists())

        writer.write("second line after delete\n", flush = true)
        writer.closeQuietly()

        assertTrue("Log file should be reopened after deletion", logFile.exists())
        assertEquals("second line after delete\n", logFile.readText())
        assertEquals(2, writer.openCount)
    }
}
