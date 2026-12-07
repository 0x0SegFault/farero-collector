// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import io.github.x0x0segfault.farero.detect.LogGaps
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class LogGapsTest {
    @Test fun noGapInOrder() = assertEquals(0, LogGaps.missing(10, listOf(11, 12, 13)))
    @Test fun firstBatchHasNoBaseline() = assertEquals(0, LogGaps.missing(null, listOf(500, 501)))
    @Test fun jumpBetweenBatches() = assertEquals(4, LogGaps.missing(10, listOf(15, 16)))
    @Test fun jumpInsideABatch() = assertEquals(2, LogGaps.missing(10, listOf(11, 14)))
    @Test fun aNewCountIsNotALoss() = assertEquals(0, LogGaps.missing(900, listOf(1, 2, 3)))
    @Test fun noEventWithoutLoss() = assertNull(LogGaps.event(0, 1, "t", "d", 1))
    @Test fun eventCarriesTheCount() =
        assertEquals(4L, LogGaps.event(4, 15, "t", "d", 1)?.logMissingEvents)
}
