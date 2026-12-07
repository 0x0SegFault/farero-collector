// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.work

import android.content.Context
import io.github.x0x0segfault.farero.alert.Alerts
import io.github.x0x0segfault.farero.match.NewRules
import io.github.x0x0segfault.farero.match.RuleDef
import io.github.x0x0segfault.farero.match.RuleSet
import io.github.x0x0segfault.farero.match.Rules
import io.github.x0x0segfault.farero.match.SigmaMatcher
import io.github.x0x0segfault.farero.store.EventStore
import io.github.x0x0segfault.farero.store.Settings

/** Runs some rules on the stored events again, and records new alerts once. */
object HistoryCheck {
    private const val PAGE = 2000

    /** Runs [rules] (no time-window rules) on the stored events. Returns the new alerts. */
    fun run(ctx: Context, store: EventStore, rules: List<RuleDef>): List<SigmaMatcher.Hit> {
        val simple = rules.filter { it.correlation == null }
        if (simple.isEmpty()) return emptyList()
        val all = Rules.load(ctx)
        val matcher = SigmaMatcher(RuleSet(all.version, all.sourceRef, simple), Rules.iocs(ctx))
        val tags = simple.mapNotNull { it.tag }.toSet()
        val hits = ArrayList<SigmaMatcher.Hit>()
        var after = 0L
        while (true) {
            val page = store.eventsPage(after, tags, PAGE)
            if (page.isEmpty()) break
            for ((rowId, e) in page) {
                after = rowId
                // Farero's own DNS VPN is not a finding (the live check skips it too).
                if (io.github.x0x0segfault.farero.inventory.Inventory.isOwnApp(e, ctx.packageName)) continue
                for (hit in matcher.onEvent(e, 0)) {
                    if (store.alertExists(hit.ruleId, e.eventId, e.timestamp)) continue
                    store.insertAlert(hit, e)
                    hits += hit
                }
            }
        }
        return hits
    }

    /**
     * After an app update: runs the rules that are new in this version on the stored
     * events, once. Then records the rule ids of this version.
     */
    fun newRulesIfAny(ctx: Context, store: EventStore) {
        val settings = Settings(ctx)
        val rules = Rules.load(ctx).rules
        val fresh = NewRules.of(rules, settings.knownRuleIds)
        if (fresh.isNotEmpty()) {
            val hits = run(ctx, store, fresh)
            if (hits.isNotEmpty()) {
                Alerts.post(ctx, hits, settings.alertMode)
                if (store.loadSinkConfigJson() != null) Work.enqueueForward(ctx)
            }
        }
        settings.knownRuleIds = rules.map { it.id }.toSet()
    }
}
