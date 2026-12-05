package io.github.x0x0segfault.faro.match

import io.github.x0x0segfault.faro.model.FaroEvent

/**
 * The on-device rule engine. Evaluates the compact [RuleSet] (generated from faro-detect)
 * against [FaroEvent]s for a fast, low-confidence "this looks weird" flag. It is NOT the
 * SIEM: the SIEM runs the full Sigma set and cross-device correlation. Pure and
 * deterministic, so it is unit-tested off-device and safe for reproducible builds.
 */
class SigmaMatcher(ruleSet: RuleSet) {

    data class Hit(val ruleId: String, val level: String)

    private val simpleRules = ruleSet.rules.filter { it.correlation == null }
    private val correlationRules = ruleSet.rules.filter { it.correlation != null }
    private val trackers = correlationRules.map { CorrelationTracker(it) }

    /**
     * Feed one event. Returns the rules that fired on it: every simple rule that matches,
     * plus any correlation rule whose threshold this event crosses.
     * @param nowEpochSeconds wall-clock time used for the correlation window.
     */
    fun onEvent(event: FaroEvent, nowEpochSeconds: Long): List<Hit> {
        val hits = ArrayList<Hit>()
        for (rule in simpleRules) {
            if (matchesSelection(rule, event)) hits.add(Hit(rule.id, rule.level))
        }
        for (tracker in trackers) {
            if (tracker.accept(event, nowEpochSeconds)) {
                hits.add(Hit(tracker.rule.id, tracker.rule.level))
            }
        }
        return hits
    }

    private fun matchesSelection(rule: RuleDef, e: FaroEvent): Boolean {
        if (rule.tag != null && e.tag != rule.tag) return false
        for ((k, v) in rule.equals) if (e.field(k) != v) return false
        for ((k, vs) in rule.inList) if (e.field(k) !in vs) return false
        for ((k, v) in rule.notEquals) if (e.field(k) == v) return false
        return true
    }

    /** Exposed for tests: does the base selection match, ignoring correlation? */
    internal fun selectionMatches(rule: RuleDef, e: FaroEvent) = matchesSelection(rule, e)
}

/**
 * Counts events matching a correlation rule's base selection, per group, inside a sliding
 * time window. [accept] returns true the moment the count reaches the threshold.
 */
class CorrelationTracker(val rule: RuleDef) {
    private val corr = requireNotNull(rule.correlation) { "not a correlation rule" }
    // group key -> timestamps (epoch seconds) of matching events in the window
    private val windows = HashMap<String, ArrayDeque<Long>>()

    fun accept(e: FaroEvent, nowEpochSeconds: Long): Boolean {
        if (rule.tag != null && e.tag != rule.tag) return false
        for ((k, v) in rule.equals) if (e.field(k) != v) return false
        for ((k, vs) in rule.inList) if (e.field(k) !in vs) return false
        for ((k, v) in rule.notEquals) if (e.field(k) == v) return false

        val key = e.field(corr.groupBy) ?: return false
        val cutoff = nowEpochSeconds - corr.timespanSeconds
        val q = windows.getOrPut(key) { ArrayDeque() }
        q.addLast(nowEpochSeconds)
        while (q.isNotEmpty() && q.first() < cutoff) q.removeFirst()
        return q.size >= corr.gte
    }
}
