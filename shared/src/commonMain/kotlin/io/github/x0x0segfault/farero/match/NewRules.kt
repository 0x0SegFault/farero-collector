// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.match

/**
 * The rules an app update added. Stored events were checked only with the rules of their
 * day: these new rules must also look at them once.
 */
object NewRules {
    /**
     * Rules in [rules] whose id is not in [known]. Null [known] means "never recorded" (a
     * new install, or an update from a version that did not record it): nothing is new then.
     * Rules that count events in a time window are left out: the live log already counted
     * those events with the windows of their day.
     */
    fun of(rules: List<RuleDef>, known: Set<String>?): List<RuleDef> =
        if (known == null) emptyList() else rules.filter { it.id !in known && it.correlation == null }
}
