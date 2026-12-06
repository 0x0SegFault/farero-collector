// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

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

/** Tells the user that the bug report Farero asked for is ready to check. */
object BugReportNotice {
    private const val CHANNEL = "hunt"
    private const val ID = 4201
    const val EXTRA_OPEN_HUNT = "io.github.x0x0segfault.farero.OPEN_HUNT"

    fun ready(context: Context) {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return
        context.getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, context.getString(R.string.capture_channel), NotificationManager.IMPORTANCE_DEFAULT),
        )
        val open = PendingIntent.getActivity(
            context, ID,
            Intent(context, MainActivity::class.java)
                .putExtra(EXTRA_OPEN_HUNT, true)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val n = NotificationCompat.Builder(context, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_farero)
            .setContentTitle(context.getString(R.string.capture_ready_title))
            .setContentText(context.getString(R.string.capture_ready_text))
            .setContentIntent(open)
            .setAutoCancel(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .build()
        NotificationManagerCompat.from(context).notify(ID, n)
    }
}
