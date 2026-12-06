// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.StringReader

class BoundedLinesTest {
    @Test fun splitsLikeLineSequence() {
        assertEquals(listOf("a", "b", "", "c"), CaptureReader.boundedLines(StringReader("a\r\nb\n\nc")).toList())
    }

    @Test fun cutsAHugeLine() {
        val huge = "x".repeat(1_000_000)
        val lines = CaptureReader.boundedLines(StringReader("$huge\nnext\n")).toList()
        assertEquals(256 * 1024, lines[0].length)
        assertEquals("next", lines[1])
    }
}
