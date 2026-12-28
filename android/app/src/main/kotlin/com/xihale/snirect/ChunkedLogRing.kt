package com.xihale.snirect

internal const val LOG_CHUNK_SIZE = 64
private const val LOG_CHUNK_SHIFT = 6
private const val LOG_CHUNK_MASK = LOG_CHUNK_SIZE - 1

/**
 * Immutable [RandomAccess] list backed by a frozen array of fixed-size 64-entry chunks.
 * All published snapshots share unchanged chunk arrays safely across threads.
 */
internal class ChunkedLogList<T>(
    private val chunks: Array<Array<Any?>>,
    private val headOffset: Int,
    override val size: Int
) : AbstractList<T>(),
    RandomAccess {

    override fun get(index: Int): T {
        if (index !in 0 until size) {
            throw IndexOutOfBoundsException("Index $index out of bounds for length $size")
        }
        val absoluteIndex = headOffset + index
        val chunkIndex = absoluteIndex ushr LOG_CHUNK_SHIFT
        val entryIndex = absoluteIndex and LOG_CHUNK_MASK
        @Suppress("UNCHECKED_CAST")
        return chunks[chunkIndex][entryIndex] as T
    }
}

/**
 * Chunked FIFO ring buffer with copy-on-write on the tail chunk.
 *
 * [snapshot] copies only chunk references (at most ~33 references for 2,000 entries)
 * and marks the tail chunk as shared. Subsequent [addLast] calls copy only the single
 * 64-entry tail chunk before mutating. [removeFirst] advances [headOffset] without
 * mutating any chunk array, so all previously published snapshots remain strictly immutable.
 */
internal class ChunkedRingBuffer<T> {
    private val chunks = ArrayDeque<Array<Any?>>()
    private var headOffset: Int = 0
    private var tailSize: Int = 0
    private var tailShared: Boolean = false

    var size: Int = 0
        private set

    fun isEmpty(): Boolean = size == 0

    fun isNotEmpty(): Boolean = size > 0

    fun addLast(item: T) {
        if (chunks.isEmpty() || tailSize == LOG_CHUNK_SIZE) {
            chunks.addLast(arrayOfNulls(LOG_CHUNK_SIZE))
            tailSize = 0
            tailShared = false
        } else if (tailShared) {
            chunks[chunks.lastIndex] = chunks.last().copyOf()
            tailShared = false
        }
        chunks.last()[tailSize] = item
        tailSize++
        size++
    }

    fun removeFirst(): T {
        if (size == 0) {
            throw NoSuchElementException("ChunkedRingBuffer is empty")
        }
        val firstChunk = chunks.first()

        @Suppress("UNCHECKED_CAST")
        val evicted = firstChunk[headOffset] as T
        headOffset++
        size--
        if (size == 0) {
            chunks.removeFirst()
            headOffset = 0
            tailSize = 0
            tailShared = false
        } else if (headOffset == LOG_CHUNK_SIZE) {
            chunks.removeFirst()
            headOffset = 0
        }
        return evicted
    }

    fun clear() {
        chunks.clear()
        headOffset = 0
        tailSize = 0
        tailShared = false
        size = 0
    }

    fun snapshot(): List<T> {
        if (size == 0) {
            return emptyList()
        }
        tailShared = true
        val chunkRefs = Array(chunks.size) { index -> chunks[index] }
        return ChunkedLogList(chunkRefs, headOffset, size)
    }
}

/**
 * Primitive [Long] FIFO queue backed by 64-entry [LongArray] chunks to avoid boxing
 * when tracking sequence numbers for incrementally filtered log entries.
 */
internal class ChunkedLongQueue {
    private val chunks = ArrayDeque<LongArray>()
    private var headOffset: Int = 0
    private var tailSize: Int = 0

    var size: Int = 0
        private set

    fun isNotEmpty(): Boolean = size > 0

    fun first(): Long {
        if (size == 0) {
            throw NoSuchElementException("ChunkedLongQueue is empty")
        }
        return chunks.first()[headOffset]
    }

    fun addLast(value: Long) {
        if (chunks.isEmpty() || tailSize == LOG_CHUNK_SIZE) {
            chunks.addLast(LongArray(LOG_CHUNK_SIZE))
            tailSize = 0
        }
        chunks.last()[tailSize] = value
        tailSize++
        size++
    }

    fun removeFirst(): Long {
        if (size == 0) {
            throw NoSuchElementException("ChunkedLongQueue is empty")
        }
        val value = chunks.first()[headOffset]
        headOffset++
        size--
        if (size == 0) {
            chunks.removeFirst()
            headOffset = 0
            tailSize = 0
        } else if (headOffset == LOG_CHUNK_SIZE) {
            chunks.removeFirst()
            headOffset = 0
        }
        return value
    }

    fun clear() {
        chunks.clear()
        headOffset = 0
        tailSize = 0
        size = 0
    }
}
