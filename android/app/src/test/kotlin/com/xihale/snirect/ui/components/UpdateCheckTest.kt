package com.xihale.snirect.ui.components

import android.content.ActivityNotFoundException
import android.content.ContextWrapper
import android.content.Intent
import com.xihale.snirect.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowToast

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class UpdateCheckTest {

    @Test
    fun openInBrowser_showsToastWhenNoBrowserInstalled() {
        val baseContext = RuntimeEnvironment.getApplication()
        val throwingContext = object : ContextWrapper(baseContext) {
            override fun startActivity(intent: Intent?) {
                throw ActivityNotFoundException("No Activity found to handle Intent")
            }
        }

        openInBrowser(throwingContext, SOURCE_URL)

        assertEquals(
            baseContext.getString(R.string.toast_no_browser_found),
            ShadowToast.getTextOfLatestToast()
        )
    }

    @Test
    fun openInBrowser_launchesActionViewIntentWithParsedUri() {
        val baseContext = RuntimeEnvironment.getApplication()
        var capturedIntent: Intent? = null
        val recordingContext = object : ContextWrapper(baseContext) {
            override fun startActivity(intent: Intent?) {
                capturedIntent = intent
            }
        }

        openInBrowser(recordingContext, SOURCE_URL)

        assertNotNull(capturedIntent)
        assertEquals(Intent.ACTION_VIEW, capturedIntent?.action)
        assertEquals(SOURCE_URL, capturedIntent?.data?.toString())
    }
}
