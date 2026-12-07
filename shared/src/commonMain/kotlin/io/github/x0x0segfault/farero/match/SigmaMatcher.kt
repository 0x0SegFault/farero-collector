package io.github.x0x0segfault.farero.match

import io.github.x0x0segfault.farero.model.FareroEvent

/**
 * The on-device rule engine. Evaluates the compact [RuleSet] (generated from farero-detect)
 * against [FareroEvent]s for a fast, low-confidence "this looks weird" flag. It is NOT the
 * SIEM: the SIEM runs the full Sigma set and cross-device correlation. Pure and
 * deterministic, so it is unit-tested off-device and safe for reproducible builds.
 */
class SigmaMatcher(ruleSet: RuleSet, iocs: IocPack = IocPack.EMPTY) {

    /** A rule that fired; [detail] names what matched, for example the stalkerware family. */
    data class Hit(val ruleId: String, val level: String, val detail: String? = null)

    private val selector = Selector(IocIndex(iocs))

    /** The indicator list each rule looks up, if any (for the report: hits per indicator list). */
    val iocListOf: Map<String, String> = ruleSet.rules.mapNotNull { r -> r.ioc.values.firstOrNull()?.let { r.id to it.list } }.toMap()
    private val simpleRules = ruleSet.rules.filter { it.correlation == null }
    private val correlationRules = ruleSet.rules.filter { it.correlation != null }
    private val trackers: List<WindowTracker> = correlationRules.map {
        if (it.correlation!!.isSequence) SequenceTracker(it, selector) else CorrelationTracker(it, selector)
    }

    /**
     * Feed one event. Returns the rules that fired on it: every simple rule that matches,
     * plus any correlation rule whose threshold this event crosses.
     * @param nowEpochSeconds wall-clock time used for the correlation window.
     */
    fun onEvent(event: FareroEvent, nowEpochSeconds: Long): List<Hit> {
        val hits = ArrayList<Hit>()
        for (rule in simpleRules) {
            val m = selector.match(rule, event) ?: continue
            hits.add(Hit(rule.id, rule.level, m.detail))
        }
        for (tracker in trackers) {
            if (tracker.accept(event, nowEpochSeconds)) {
                hits.add(Hit(tracker.rule.id, tracker.rule.level))
            }
        }
        return hits
    }

    /**
     * Feed one event of a file (a bug report or a log), at the time it happened. Give the
     * events oldest first. An event with no time ([epochSeconds] null) goes to the simple
     * rules only: it cannot be placed in a time window.
     */
    fun onCaptureEvent(event: FareroEvent, epochSeconds: Long?): List<Hit> {
        val hits = ArrayList<Hit>()
        for (rule in simpleRules) {
            val m = selector.match(rule, event) ?: continue
            hits.add(Hit(rule.id, rule.level, m.detail))
        }
        if (epochSeconds != null) {
            for (tracker in trackers) {
                if (tracker.accept(event, epochSeconds)) hits.add(Hit(tracker.rule.id, tracker.rule.level))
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
    val correlationTags: Set<String> = correlationRules.flatMap { it.allTags }.toSet()
    val longestWindowSeconds: Int = correlationRules.maxOfOrNull { it.correlation!!.timespanSeconds } ?: 0

    /** Exposed for tests: does the base selection match, ignoring correlation? */
    internal fun selectionMatches(rule: RuleDef, e: FareroEvent) = selector.match(rule, e) != null
}

/** The base selection of a rule. Returns null when it does not match. */
internal class Selector(private val iocs: IocIndex) {

    class Match(val detail: String?)

    fun match(rule: RuleDef, e: FareroEvent): Match? {
        if (rule.tag != null && e.tag != rule.tag) return null
        for ((k, v) in rule.equals) if (e.field(k) != v) return null
        for ((k, vs) in rule.inList) if (e.values(k).none { it in vs }) return null
        for ((k, v) in rule.notEquals) if (e.field(k) == v) return null
        for ((k, vs) in rule.notIn) if (e.values(k).any { it in vs }) return null
        for (k in rule.isTrue) if (e.field(k) != "true") return null
        for (k in rule.isFalse) if (e.field(k) != "false") return null
        for (k in rule.isNull) if (e.field(k) != null) return null
        if (!strings(rule.endswith, e) { v, s -> v.endsWith(s, ignoreCase = true) }) return null
        if (!strings(rule.startswith, e) { v, s -> v.startsWith(s, ignoreCase = true) }) return null
        if (!strings(rule.contains, e) { v, s -> v.contains(s, ignoreCase = true) }) return null
        var detail: String? = null
        for ((k, ref) in rule.ioc) {
            val family = e.values(k).firstNotNullOfOrNull { iocs.match(ref.list, it, ref.match) } ?: return null
            detail = detail ?: family
        }
        return Match(detail)
    }

    private inline fun strings(m: Map<String, List<String>>, e: FareroEvent, test: (String, String) -> Boolean): Boolean {
        for ((k, needles) in m) {
            if (e.values(k).none { v -> needles.any { test(v, it) } }) return false
        }
        return true
    }
}

/**
 * Counts events matching a correlation rule's base selection, per group, inside a sliding
 * time window. [accept] returns true the moment the count reaches the threshold; that
 * group's window then starts again, so one burst gives one alert, not one per extra event.
 */
internal interface WindowTracker {
    val rule: RuleDef
    fun accept(e: FareroEvent, nowEpochSeconds: Long): Boolean
}

internal class CorrelationTracker(override val rule: RuleDef, private val selector: Selector) : WindowTracker {
    private val corr = requireNotNull(rule.correlation) { "not a correlation rule" }
    // group key -> timestamps (epoch seconds) of matching events in the window
    private val windows = HashMap<String, ArrayDeque<Long>>()

    override fun accept(e: FareroEvent, nowEpochSeconds: Long): Boolean {
        if (selector.match(rule, e) == null) return false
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

/**
 * Sigma temporal_ordered: the steps of [rule] match in order, on one group (for example one
 * app), all inside the time window. Give events oldest first. Fires once when the last step
 * completes a chain; that group then starts again.
 */
internal class SequenceTracker(override val rule: RuleDef, private val selector: Selector) : WindowTracker {
    private val corr = requireNotNull(rule.correlation) { "not a correlation rule" }
    private val steps = corr.steps
    // group key -> for each step, the start time of the newest chain that reached it
    private val reached = HashMap<String, Array<Long?>>()

    override fun accept(e: FareroEvent, nowEpochSeconds: Long): Boolean {
        if (steps.size < 2) return false
        val key = e.field(corr.groupBy) ?: return false
        var chain: Array<Long?>? = reached[key]
        // Last step first: one event never moves a chain two steps.
        for (i in steps.indices.reversed()) {
            if (selector.match(steps[i], e) == null) continue
            if (i == 0) {
                chain = chain ?: arrayOfNulls<Long>(steps.size).also { reached[key] = it }
                chain[0] = nowEpochSeconds
                continue
            }
            val c = chain ?: continue
            val start = c[i - 1] ?: continue
            if (nowEpochSeconds - start > corr.timespanSeconds) continue
            if (i == steps.size - 1) {
                reached.remove(key)
                return true
            }
            c[i] = maxOf(c[i] ?: start, start)
        }
        return false
    }
}
