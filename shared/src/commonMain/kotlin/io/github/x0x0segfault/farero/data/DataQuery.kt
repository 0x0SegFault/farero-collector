// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.data

import io.github.x0x0segfault.farero.model.FareroEvent

/**
 * The search of the Data tab. Terms are separated by spaces; all must match.
 *
 * - `word` — the word is somewhere in the event (any field), case ignored.
 * - `field:word` — the field has the word in it, for example `package_name:example`.
 * - `field=value` — the field is exactly the value, for example `tag=DNS_QUERY` or `dns_blocked=true`.
 * - `-term` — the event does not match the term.
 *
 * Field names are those of the event model (farero-detect/schema/event-model.md).
 */
class DataQuery private constructor(private val terms: List<Term>) {

    private data class Term(val field: String?, val value: String, val exact: Boolean, val not: Boolean)

    /** One word every match has in its JSON, for the database to filter on first (fast), or null. */
    val text: String? get() = terms.firstOrNull { !it.not && it.value.none { c -> c == '"' || c == '\\' } }?.value

    val isEmpty: Boolean get() = terms.isEmpty()

    fun matches(e: FareroEvent?, json: String? = null): Boolean {
        if (terms.isEmpty()) return true
        if (e == null) return false
        return terms.all { t -> one(t, e, json) != t.not }
    }

    private fun one(t: Term, e: FareroEvent, json: String?): Boolean {
        if (t.field == null) {
            return (json ?: e.toString()).contains(t.value, ignoreCase = true)
        }
        return e.values(t.field).any { v -> if (t.exact) v.equals(t.value, ignoreCase = true) else v.contains(t.value, ignoreCase = true) }
    }

    companion object {
        private val FIELD = Regex("^([a-z][a-z0-9_]*)([:=])(.+)$")

        fun parse(q: String): DataQuery = DataQuery(
            q.trim().split(Regex("\\s+")).filter { it.isNotEmpty() && it != "-" }.map { raw ->
                val not = raw.startsWith("-")
                val body = raw.removePrefix("-")
                val m = FIELD.matchEntire(body)
                if (m != null) Term(m.groupValues[1], m.groupValues[3], m.groupValues[2] == "=", not)
                else Term(null, body, false, not)
            },
        )
    }
}
