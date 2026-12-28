package com.xihale.snirect.data.repository

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.onStart

/**
 * Test wrapper around [DataStore] that counts every [data] flow subscription.
 */
internal class CountingDataStore(private val delegate: DataStore<Preferences>) : DataStore<Preferences> {
    val readCount = AtomicInteger(0)

    override val data: Flow<Preferences> = delegate.data.onStart {
        readCount.incrementAndGet()
    }

    override suspend fun updateData(transform: suspend (t: Preferences) -> Preferences): Preferences =
        delegate.updateData(transform)
}
