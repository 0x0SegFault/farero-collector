package io.github.x0x0segfault.farero.match

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Compact on-device rule format. A build step in farero-detect converts the subset of
 * Sigma rules the device runs into `farero-rules.json` (a [RuleSet]); farero-detect stays
 * the single source of truth. This holds only the shapes those rules actually use:
 * field equality, in-list, negation, IOC lists, booleans, absent fields, string
 * modifiers (endswith, startswith, contains) and a count-over-window correlation.
 */
@Serializable
data class RuleSet(
    val version: String,
    /** farero-detect git tag these rules were generated from; recorded in events. */
    @SerialName("source_ref") val sourceRef: String? = null,
    val rules: List<RuleDef>,
)

@Serializable
data class RuleDef(
    val id: String,
    val level: String = "medium",
    /** Required event `tag` for this rule to apply (null = any tag). */
    val tag: String? = null,
    /** field == value (all must hold). */
    val equals: Map<String, String> = emptyMap(),
    /** field in [values] (all must hold). */
    @SerialName("in") val inList: Map<String, List<String>> = emptyMap(),
    /** field != value (all must hold). */
    @SerialName("not") val notEquals: Map<String, String> = emptyMap(),
    /** field not in [values] (all must hold). */
    @SerialName("not_in") val notIn: Map<String, List<String>> = emptyMap(),
    /** field matches an IOC list of the [IocPack] (all must hold). */
    val ioc: Map<String, IocRef> = emptyMap(),
    /** fields that must be boolean true / false / absent. */
    @SerialName("true") val isTrue: List<String> = emptyList(),
    @SerialName("false") val isFalse: List<String> = emptyList(),
    @SerialName("null") val isNull: List<String> = emptyList(),
    /** field ends with / starts with / contains any of the strings (case-insensitive; all fields must hold). */
    val endswith: Map<String, List<String>> = emptyMap(),
    val startswith: Map<String, List<String>> = emptyMap(),
    val contains: Map<String, List<String>> = emptyMap(),
    /**
     * When present, a time-window rule: a count of the base selection (event_count), or the
     * [Correlation.steps] in order (temporal_ordered).
     */
    val correlation: Correlation? = null,
    /** What the rule means and how to investigate a hit (from the Sigma rule). */
    val doc: RuleDoc? = null,
)

/**
 * The text of a Sigma rule, for the person who reads a hit on the phone: what it looks for,
 * why it matters, the owner's check, the known false positives, the analyst's investigation
 * steps, the event fields to pivot on, and the references.
 */
@Serializable
data class RuleDoc(
    val title: String = "",
    @SerialName("sigma_id") val sigmaId: String? = null,
    val file: String? = null,
    val summary: String? = null,
    val what: String? = null,
    val why: String? = null,
    val check: String? = null,
    val falsepositives: List<String> = emptyList(),
    val investigation: List<String> = emptyList(),
    val fields: List<String> = emptyList(),
    val references: List<String> = emptyList(),
    val attack: List<String> = emptyList(),
)

@Serializable
data class IocRef(
    val list: String,
    /** `exact`, or `domain`: equal to an entry or a subdomain of it. */
    val match: String = "exact",
)

@Serializable
data class Correlation(
    val type: String = "event_count",
    @SerialName("group_by") val groupBy: String,
    @SerialName("timespan_seconds") val timespanSeconds: Int,
    /** event_count: how many base events in the window. */
    val gte: Int = 1,
    /** temporal_ordered: the selections that must match in this order, inside the window. */
    val steps: List<RuleDef> = emptyList(),
) {
    val isSequence: Boolean get() = type == "temporal_ordered"
}

/** Every event tag a rule reads: its own, and those of its sequence steps. */
val RuleDef.allTags: Set<String>
    get() = setOfNotNull(tag) + correlation?.steps.orEmpty().mapNotNull { it.tag }
