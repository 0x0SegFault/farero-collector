package io.github.x0x0segfault.farero.match

import io.github.x0x0segfault.farero.model.FareroEvent

/**
 * The on-device rule engine. Evaluates the compact [RuleSet] (generated from farero-detect)
 * against [FareroEvent]s for a fast, low-confidence "this looks weird" flag. It is NOT the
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
    fun onEvent(event: FareroEvent, nowEpochSeconds: Long): List<Hit> {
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

    /**
     * Feeds an OLDER event (already evaluated in an earlier run) into the correlation windows
     * only, without raising alerts. So a burst split across two log batches is still caught.
     */
    fun warmUp(event: FareroEvent, nowEpochSeconds: Long) {
        for (tracker in trackers) tracker.accept(event, nowEpochSeconds)
    }

    /** Tags the correlation rules watch, and their longest window, for [warmUp]. */
    val correlationTags: Set<String> = correlationRules.mapNotNull { it.tag }.toSet()
    val longestWindowSeconds: Int = correlationRules.maxOfOrNull { it.correlation!!.timespanSeconds } ?: 0

    private fun matchesSelection(rule: RuleDef, e: FareroEvent): Boolean {
        if (rule.tag != null && e.tag != rule.tag) return false
        for ((k, v) in rule.equals) if (e.field(k) != v) return false
        for ((k, vs) in rule.inList) if (e.field(k) !in vs) return false
        for ((k, v) in rule.notEquals) if (e.field(k) == v) return false
        return true
    }

    /** Exposed for tests: does the base selection match, ignoring correlation? */
    internal fun selectionMatches(rule: RuleDef, e: FareroEvent) = matchesSelection(rule, e)
}

/**
 * Counts events matching a correlation rule's base selection, per group, inside a sliding
 * time window. [accept] returns true the moment the count reaches the threshold; that
 * group's window then starts again, so one burst gives one alert, not one per extra event.
 */
class CorrelationTracker(val rule: RuleDef) {
    private val corr = requireNotNull(rule.correlation) { "not a correlation rule" }
    // group key -> timestamps (epoch seconds) of matching events in the window
    private val windows = HashMap<String, ArrayDeque<Long>>()

    fun accept(e: FareroEvent, nowEpochSeconds: Long): Boolean {
        if (rule.tag != null && e.tag != rule.tag) return false
        for ((k, v) in rule.equals) if (e.field(k) != v) return false
        for ((k, vs) in rule.inList) if (e.field(k) !in vs) return false
        for ((k, v) in rule.notEquals) if (e.field(k) == v) return false

        val key = e.field(corr.groupBy) ?: return false
        val cutoff = nowEpochSeconds - corr.timespanSeconds
        val q = windows.getOrPut(key) { ArrayDeque() }
        q.addLast(nowEpochSeconds)
        while (q.isNotEmpty() && q.first() < cutoff) q.removeFirst()
        if (q.size < corr.gte) return false
        q.clear() // one alert per burst; the next alert needs a new full count
        return true
    }
}
