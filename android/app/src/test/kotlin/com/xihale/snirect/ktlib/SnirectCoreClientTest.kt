package com.xihale.snirect.ktlib

import android.content.Context
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.system.measureNanoTime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`

@OptIn(ExperimentalCoroutinesApi::class)
class SnirectCoreClientTest {

    @Before
    fun setUp() {
        Dispatchers.setMain(Dispatchers.Unconfined)
        SnirectClient.resetForTest()
        SnirectCoreBridge.resetForTest()
    }

    @After
    fun tearDown() {
        SnirectCoreBridge.resetForTest()
        SnirectClient.resetForTest()
        Dispatchers.resetMain()
    }

    @Test
    fun fromAndFromDataDir_doNotInvokeNativeInitSynchronously() {
        val initCalls = AtomicInteger(0)
        SnirectCoreBridge.setDataDirInvoker = {
            initCalls.incrementAndGet()
            error("Native initialization must not run synchronously during SnirectClient construction")
        }

        val context = mock(Context::class.java)
        `when`(context.filesDir).thenReturn(File("/tmp/snirect-lazy-from-context"))

        val clientFromContext = SnirectClient.from(context)
        val clientFromSameDir = SnirectClient.fromDataDir("/tmp/snirect-lazy-from-context")

        assertSame(clientFromContext, clientFromSameDir)
        assertEquals(0, initCalls.get())
        assertEquals(EngineState.Idle, clientFromContext.engineState.value)
        assertThrows(IllegalStateException::class.java) {
            SnirectCoreBridge.requireInitialized()
        }
    }

    @Test
    fun firstSuspendCall_initializesBridgeOnDispatchersIoBeforeExecutingBlock() = runBlocking {
        val callerThread = Thread.currentThread()
        val events = CopyOnWriteArrayList<String>()
        val initThreads = CopyOnWriteArrayList<Thread>()

        SnirectCoreBridge.setDataDirInvoker = { dir ->
            initThreads.add(Thread.currentThread())
            events.add("init:$dir")
        }

        val client = SnirectClient.fromDataDir("/tmp/snirect-lazy-io-order")
        assertTrue(events.isEmpty())

        val result = client.withBridgeIo {
            SnirectCoreBridge.requireInitialized()
            events.add("block")
            "ok"
        }

        assertEquals("ok", result)
        assertEquals(listOf("init:/tmp/snirect-lazy-io-order", "block"), events)
        assertEquals(1, initThreads.size)
        assertNotSame(
            "Native initialization must run off the calling thread",
            callerThread,
            initThreads.single()
        )
        assertTrue(
            "Expected Dispatchers.IO worker thread, got ${initThreads.single().name}",
            initThreads.single().name.startsWith("DefaultDispatcher-worker")
        )
    }

    @Test
    fun concurrentFirstSuspendCalls_initializeSetDataDirExactlyOncePerDataDir() = runBlocking {
        val initCalls = AtomicInteger(0)
        val initializedDirs = CopyOnWriteArrayList<String>()
        val workerCount = 8
        val allReady = CountDownLatch(workerCount)

        SnirectCoreBridge.setDataDirInvoker = { dir ->
            initCalls.incrementAndGet()
            initializedDirs.add(dir)
            // Hold lock briefly so concurrent callers collide on synchronized(this).
            Thread.sleep(25)
        }

        val client = SnirectClient.fromDataDir("/tmp/snirect-concurrent-a")
        assertEquals(0, initCalls.get())

        val results = List(workerCount) { index ->
            async(Dispatchers.IO) {
                allReady.countDown()
                assertTrue(allReady.await(5, TimeUnit.SECONDS))
                client.withBridgeIo {
                    SnirectCoreBridge.requireInitialized()
                    index
                }
            }
        }.awaitAll()

        assertEquals((0 until workerCount).toList(), results)
        assertEquals(1, initCalls.get())
        assertEquals(listOf("/tmp/snirect-concurrent-a"), initializedDirs)

        // Switching to a new dataDir re-initializes once for the new path.
        val clientB = SnirectClient.fromDataDir("/tmp/snirect-concurrent-b")
        assertEquals(1, initCalls.get())
        clientB.withBridgeIo { SnirectCoreBridge.requireInitialized() }
        assertEquals(2, initCalls.get())
        assertEquals(listOf("/tmp/snirect-concurrent-a", "/tmp/snirect-concurrent-b"), initializedDirs)
    }

    @Test
    fun startEngine_andStartProxyEngine_propagateInitErrorAndPreserveStateTransitions() = runBlocking {
        val initCalls = AtomicInteger(0)
        SnirectCoreBridge.setDataDirInvoker = {
            initCalls.incrementAndGet()
            throw IllegalStateException("simulated libgojni init failure")
        }

        val client = SnirectClient.fromDataDir("/tmp/snirect-init-failure")
        val config = SnirectEngineConfig()
        val callbacks = object : SnirectEngineCallbacks {
            override fun onStatusChanged(status: String?) = Unit
            override fun protect(fd: Long): Boolean = true
        }

        val vpnError = runCatching { client.startEngine(42L, config, callbacks) }.exceptionOrNull()
        assertTrue(vpnError is IllegalStateException)
        assertEquals("simulated libgojni init failure", vpnError?.message)
        assertEquals(EngineState.Failed("simulated libgojni init failure"), client.engineState.value)
        assertEquals(1, initCalls.get())

        // Failed init must not poison initializedDataDir: retry invokes initializer again.
        val proxyError = runCatching { client.startProxyEngine(config, callbacks) }.exceptionOrNull()
        assertTrue(proxyError is IllegalStateException)
        assertEquals("simulated libgojni init failure", proxyError?.message)
        assertEquals(EngineState.Failed("simulated libgojni init failure"), client.engineState.value)
        assertEquals(2, initCalls.get())
    }

    @Test
    fun benchmarkBeforeAndAfterMainThreadClientConstruction() {
        val simulatedNativeLoadMs = 25L

        // Warmup pure Kotlin allocation path.
        repeat(50) { i ->
            SnirectClient.resetForTest()
            SnirectClient.fromDataDir("/tmp/snirect-bench-warm-$i")
        }

        // BEFORE: synchronous native init inside constructor blocks the caller thread.
        val beforeNanos = measureNanoTime {
            SnirectCoreBridge.resetForTest()
            SnirectCoreBridge.setDataDirInvoker = { Thread.sleep(simulatedNativeLoadMs) }
            SnirectCoreBridge.initialize("/tmp/snirect-bench-before")
        }

        // AFTER: SnirectClient.fromDataDir defers native init to Dispatchers.IO.
        SnirectClient.resetForTest()
        SnirectCoreBridge.resetForTest()
        val lazyInitCalls = AtomicInteger(0)
        SnirectCoreBridge.setDataDirInvoker = {
            lazyInitCalls.incrementAndGet()
            Thread.sleep(simulatedNativeLoadMs)
        }

        val afterNanos = measureNanoTime {
            SnirectClient.fromDataDir("/tmp/snirect-bench-after")
        }

        val beforeMs = beforeNanos / 1_000_000.0
        val afterMs = afterNanos / 1_000_000.0
        println(
            "SnirectClientConstructionBenchmark: before=%.3f ms (sync native init) -> after=%.3f ms (lazy Kotlin alloc)"
                .format(beforeMs, afterMs)
        )

        assertEquals(0, lazyInitCalls.get())
        assertTrue(
            "Expected sub-millisecond pure Kotlin construction (actual=%.3f ms)".format(afterMs),
            afterMs < 5.0
        )
        assertTrue(
            "Lazy construction should avoid simulated native load latency (before=%.3f ms, after=%.3f ms)"
                .format(beforeMs, afterMs),
            afterNanos < beforeNanos / 10
        )
    }
}
