// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import io.github.x0x0segfault.farero.selfcheck.SelfCheck
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class SelfCheckTest {
    /** The key in the code is the key the README tells people to check. */
    @Test
    fun releaseKeyMatchesTheReadme() {
        val readme = listOf(File("../README.md"), File("README.md")).first { it.exists() }.readText()
        assertTrue(SelfCheck.RELEASE_CERT_SHA256 in readme)
    }
}
