package com.xihale.snirect

import com.xihale.snirect.data.model.LogEntry
import com.xihale.snirect.data.model.LogLevel

internal data class FilteredLogResult(val entries: List<LogEntry> = emptyList(), val filteredRevision: Long = 0L)

/**
 * Incrementally filters [LogSnapshot] streams for [com.xihale.snirect.ui.screens.LogsScreen].
 *
 * On consecutive flushes with unchanged filter criteria, drops evicted head entries using
 * [LogSnapshot.firstSequence] and filters only the newest [LogSnapshot.appendedCount] entries.
 * Reuses the previous filtered list instance and keeps [FilteredLogResult.filteredRevision]
 * unchanged when no entries were evicted or newly matched.
 */
internal class IncrementalLogFilter {
    private val matchedEntries = ChunkedRingBuffer<LogEntry>()
    private val matchedSequences = ChunkedLongQueue()

    private var initialized: Boolean = false
    private var lastModeWasPassthrough: Boolean = false
    private var lastSnapshotRevision: Long = -1L
    private var lastSelectedLevel: LogLevel? = null
    private var lastSearchQuery: String = ""
    private var lastFilteredEntries: List<LogEntry> = emptyList()
    private var filteredRevision: Long = 0L

    fun update(snapshot: LogSnapshot, selectedLevel: LogLevel?, searchQuery: String): FilteredLogResult {
        if (initialized &&
            snapshot.revision == lastSnapshotRevision &&
            selectedLevel == lastSelectedLevel &&
            searchQuery == lastSearchQuery
        ) {
            return FilteredLogResult(lastFilteredEntries, filteredRevision)
        }

        if (selectedLevel == null && searchQuery.isEmpty()) {
            if (matchedEntries.isNotEmpty()) {
                matchedEntries.clear()
                matchedSequences.clear()
            }
            val changed = !initialized ||
                !lastModeWasPassthrough ||
                snapshot.revision != lastSnapshotRevision
            if (changed) {
                lastFilteredEntries = snapshot.entries
                filteredRevision++
            }
            initialized = true
            lastModeWasPassthrough = true
            lastSnapshotRevision = snapshot.revision
            lastSelectedLevel = null
            lastSearchQuery = ""
            return FilteredLogResult(lastFilteredEntries, filteredRevision)
        }

        val canUpdateIncrementally = initialized &&
            !lastModeWasPassthrough &&
            selectedLevel == lastSelectedLevel &&
            searchQuery == lastSearchQuery &&
            !snapshot.isReset &&
            snapshot.baseRevision == lastSnapshotRevision &&
            snapshot.revision >= lastSnapshotRevision &&
            snapshot.appendedCount in 0..snapshot.entries.size

        if (canUpdateIncrementally) {
            var changed = false
            while (matchedSequences.isNotEmpty() && matchedSequences.first() < snapshot.firstSequence) {
                matchedSequences.removeFirst()
                matchedEntries.removeFirst()
                changed = true
            }

            val entries = snapshot.entries
            val startIndex = entries.size - snapshot.appendedCount
            val startSequence = snapshot.firstSequence + startIndex
            for (i in startIndex until entries.size) {
                val entry = entries[i]
                if (matches(entry, selectedLevel, searchQuery)) {
                    matchedEntries.addLast(entry)
                    matchedSequences.addLast(startSequence + (i - startIndex))
                    changed = true
                }
            }

            if (changed) {
                lastFilteredEntries = matchedEntries.snapshot()
                filteredRevision++
            }
            lastSnapshotRevision = snapshot.revision
            return FilteredLogResult(lastFilteredEntries, filteredRevision)
        }

        rebuild(snapshot, selectedLevel, searchQuery)
        return FilteredLogResult(lastFilteredEntries, filteredRevision)
    }

    private fun rebuild(snapshot: LogSnapshot, selectedLevel: LogLevel?, searchQuery: String) {
        matchedEntries.clear()
        matchedSequences.clear()

        val entries = snapshot.entries
        val firstSequence = snapshot.firstSequence
        for (i in 0 until entries.size) {
            val entry = entries[i]
            if (matches(entry, selectedLevel, searchQuery)) {
                matchedEntries.addLast(entry)
                matchedSequences.addLast(firstSequence + i)
            }
        }

        lastFilteredEntries = matchedEntries.snapshot()
        filteredRevision++
        initialized = true
        lastModeWasPassthrough = false
        lastSnapshotRevision = snapshot.revision
        lastSelectedLevel = selectedLevel
        lastSearchQuery = searchQuery
    }

    private fun matches(entry: LogEntry, selectedLevel: LogLevel?, searchQuery: String): Boolean {
        if (selectedLevel != null && entry.level != selectedLevel) {
            return false
        }
        if (searchQuery.isNotEmpty() && !entry.message.contains(searchQuery, ignoreCase = true)) {
            return false
        }
        return true
    }
}
