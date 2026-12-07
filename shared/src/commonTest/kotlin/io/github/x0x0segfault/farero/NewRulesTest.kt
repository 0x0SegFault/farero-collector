// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import io.github.x0x0segfault.farero.match.Correlation
import io.github.x0x0segfault.farero.match.NewRules
import io.github.x0x0segfault.farero.match.RuleDef
import kotlin.test.Test
import kotlin.test.assertEquals

class NewRulesTest {
    private val rules = listOf(
        RuleDef(id = "old", tag = "APP_INVENTORY"),
        RuleDef(id = "new", tag = "DNS_QUERY"),
        RuleDef(id = "new_window", tag = "OS_STARTUP", correlation = Correlation(groupBy = "device_id", timespanSeconds = 60, gte = 3)),
    )

    @Test fun onlyRulesAddedSinceTheLastCheckRun() =
        assertEquals(listOf("new"), NewRules.of(rules, setOf("old")).map { it.id })

    @Test fun nothingIsNewBeforeTheFirstRecord() =
        assertEquals(emptyList(), NewRules.of(rules, null))

    @Test fun nothingIsNewWhenAllAreKnown() =
        assertEquals(emptyList(), NewRules.of(rules, setOf("old", "new", "new_window")))
}
