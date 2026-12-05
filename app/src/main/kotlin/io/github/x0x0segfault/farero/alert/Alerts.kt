// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.alert

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import io.github.x0x0segfault.farero.MainActivity
import io.github.x0x0segfault.farero.R
import io.github.x0x0segfault.farero.match.SigmaMatcher
import io.github.x0x0segfault.farero.report.ReportTexts
import io.github.x0x0segfault.farero.store.AlertMode

/**
 * Alerts on the phone, for people without a SIEM. The notice never holds event data.
 *
 * - DISCREET (default): "New findings" only, and hidden on the lock screen. A person who
 *   watches the phone (the likely installer of stalkerware) learns nothing from it.
 * - DETAILED: the names of the rules that fired; the lock screen still shows only a
 *   generic line.
 */
object Alerts {
    private const val CHANNEL = "findings"
    private const val NOTICE_ID = 1

    /** True when Android lets the app show notices (Android 13+ asks the user first). */
    fun allowed(context: Context): Boolean {
        val granted = Build.VERSION.SDK_INT < 33 ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
        return granted && NotificationManagerCompat.from(context).areNotificationsEnabled()
    }

    fun post(context: Context, hits: List<SigmaMatcher.Hit>, mode: AlertMode) {
        if (mode == AlertMode.OFF || hits.isEmpty() || !allowed(context)) return
        val nm = context.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, context.getString(R.string.alert_channel), NotificationManager.IMPORTANCE_DEFAULT)
                .apply {
                    description = context.getString(R.string.alert_channel_description)
                    lockscreenVisibility = NotificationCompat.VISIBILITY_PRIVATE
                },
        )
        val open = PendingIntent.getActivity(
            context, 0,
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        fun base() = NotificationCompat.Builder(context, CHANNEL)
            .setSmallIcon(R.drawable.ic_farero_monochrome)
            .setContentTitle(context.getString(R.string.alert_title))
            .setContentText(context.getString(R.string.alert_discreet_text))
            .setContentIntent(open)
            .setAutoCancel(true)
            .setCategory(NotificationCompat.CATEGORY_STATUS)

        val notice = when (mode) {
            AlertMode.DISCREET -> base().setVisibility(NotificationCompat.VISIBILITY_SECRET).build()
            AlertMode.DETAILED -> {
                val names = hits.map { ReportTexts.ruleTitleRes(it.ruleId)?.let(context::getString) ?: it.ruleId }.distinct()
                base()
                    .setContentTitle(context.resources.getQuantityString(R.plurals.alert_detailed_title, hits.size, hits.size))
                    .setContentText(names.joinToString(" · "))
                    .setStyle(NotificationCompat.BigTextStyle().bigText(names.joinToString("\n")))
                    .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                    .setPublicVersion(base().build())
                    .build()
            }
            AlertMode.OFF -> return
        }
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED || Build.VERSION.SDK_INT < 33
        ) {
            NotificationManagerCompat.from(context).notify(NOTICE_ID, notice)
        }
    }
}
