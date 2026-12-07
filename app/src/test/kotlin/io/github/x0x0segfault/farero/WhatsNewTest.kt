// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

class WhatsNewTest {
    /** The in-app text is the store changelog of this version: one source, no drift. */
    @Test fun whatsNewIsTheStoreChangelogOfThisVersion() {
        val store = File("../fastlane/metadata/android/en-US/changelogs/${BuildConfig.VERSION_CODE}.txt")
        assertEquals(store.readText(), File("src/main/assets/whats-new.txt").readText())
    }
}
