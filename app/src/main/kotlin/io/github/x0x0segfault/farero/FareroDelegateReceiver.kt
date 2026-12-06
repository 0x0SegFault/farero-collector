// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import android.app.admin.DelegatedAdminReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.annotation.RequiresApi
import io.github.x0x0segfault.farero.collect.LogIntake

/**
 * Log callbacks when Farero is a delegate of the device owner (an MDM gave it the security
 * logging and/or network logging scope). Network logs: Android 10+. Security log: Android 12+.
 */
@RequiresApi(Build.VERSION_CODES.Q)
class FareroDelegateReceiver : DelegatedAdminReceiver() {

    override fun onNetworkLogsAvailable(context: Context, intent: Intent, batchToken: Long, networkLogsCount: Int) =
        LogIntake.networkLogsAvailable(context, batchToken)

    override fun onSecurityLogsAvailable(context: Context, intent: Intent) =
        LogIntake.securityLogsAvailable(context)
}
