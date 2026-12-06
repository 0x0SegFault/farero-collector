// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import android.os.Build
import android.content.Intent
import android.net.Uri
import androidx.core.content.IntentCompat
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.x0x0segfault.farero.hunt.BugReportNotice
import io.github.x0x0segfault.farero.ui.BrandHeader
import io.github.x0x0segfault.farero.ui.FareroTheme
import io.github.x0x0segfault.farero.ui.Splash
import io.github.x0x0segfault.farero.ui.SeaBox
import androidx.compose.foundation.layout.Box
import androidx.compose.material3.Surface
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import io.github.x0x0segfault.farero.store.Settings
import io.github.x0x0segfault.farero.ui.AppRoot
import io.github.x0x0segfault.farero.ui.FareroViewModel
import kotlinx.coroutines.launch

/**
 * The launcher screen: consent, enrollment status, sink config, app lock and the
 * event/alert list. App lock (BiometricPrompt) is on by default; FLAG_SECURE blocks
 * screenshots of the event list. Same lock pattern as Ondea.
 */
class MainActivity : FragmentActivity() {
    private val vm: FareroViewModel by viewModels()
    private var unlocked by mutableStateOf(false)

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        takeSharedCapture(intent)
    }

    /**
     * A bug report shared to Farero (from the "bug report ready" notice, or a file app).
     * Android's notice shares the zip, and sometimes a screenshot, with ACTION_SEND_MULTIPLE.
     */
    private fun takeSharedCapture(intent: Intent?) {
        if (intent?.getBooleanExtra(BugReportNotice.EXTRA_OPEN_HUNT, false) == true) vm.openHunt.value = true
        val uri: Uri? = when (intent?.action) {
            Intent.ACTION_SEND -> IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
            Intent.ACTION_SEND_MULTIPLE -> IntentCompat.getParcelableArrayListExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
                ?.let { list -> list.firstOrNull { it.lastPathSegment.orEmpty().endsWith(".zip") } ?: list.firstOrNull() }
            else -> null
        }
        uri?.takeIf(::isForeignContent)?.let(vm::checkCapture)
    }

    /**
     * Only a content:// file that another app shares. A file:// path, or a uri of Farero's own
     * provider, could make Farero read its own private files for another app.
     */
    private fun isForeignContent(uri: Uri): Boolean =
        uri.scheme == "content" && uri.authority?.startsWith(packageName) != true

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // Let the sea run under the 3-button bar too; the buttons stay readable on its pale or dark tone.
        if (Build.VERSION.SDK_INT >= 29) window.isNavigationBarContrastEnforced = false
        unlocked = savedInstanceState?.getBoolean(KEY_UNLOCKED) ?: false
        if (savedInstanceState == null) takeSharedCapture(intent)

        setContent {
            FareroTheme {
                // Gives every screen the theme background (the tour and lock screens have no Scaffold).
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    // The lighthouse opening plays once per app start, on top of the lock or app.
                    var splash by rememberSaveable { mutableStateOf(true) }
                    Box {
                        if (unlocked) {
                            AppRoot(vm)
                        } else {
                            // Locked. Never a dead end: if the user dismissed the prompt, they
                            // can open it again here instead of leaving and coming back.
                            SeaBox {
                                Column(
                                    Modifier.fillMaxSize().padding(24.dp),
                                    verticalArrangement = Arrangement.spacedBy(24.dp, Alignment.CenterVertically),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                ) {
                                    BrandHeader()
                                    Button(onClick = { authenticate() }) { Text(stringResource(R.string.unlock_title)) }
                                }
                            }
                        }
                        if (splash) Splash { splash = false }
                    }
                }
            }
        }

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                val settings = Settings(this@MainActivity)
                applySecureScreen(settings.secureScreen)
                if (settings.appLock && !unlocked) authenticate() else unlocked = unlocked || !settings.appLock
            }
        }
    }

    override fun onResume() {
        super.onResume()
        vm.refresh()
        val settings = Settings(this)
        applySecureScreen(settings.secureScreen)
        if (settings.appLock && !unlocked) authenticate() else if (!settings.appLock) unlocked = true
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations && !LockGate.consumeSkip()) unlocked = false
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(KEY_UNLOCKED, unlocked)
    }

    private fun applySecureScreen(secure: Boolean) {
        // Debug builds allow screen capture (for emulator verification); release keeps
        // FLAG_SECURE so the event list cannot be screenshotted or shown in Recents.
        val debuggable =
            (applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val effective = secure && !debuggable
        if (effective) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(!effective)
    }

    private fun deviceCanAuthenticate(): Boolean =
        BiometricManager.from(this).canAuthenticate(BIOMETRIC_WEAK or DEVICE_CREDENTIAL) == BiometricManager.BIOMETRIC_SUCCESS

    private var prompting = false

    private fun authenticate() {
        if (unlocked || prompting || supportFragmentManager.isStateSaved) return
        if (!deviceCanAuthenticate()) {
            // The phone has no screen lock, so an app lock would be meaningless.
            unlocked = true
            return
        }
        prompting = true
        val prompt = BiometricPrompt(
            this, ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    prompting = false
                    unlocked = true
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    prompting = false
                }
            },
        )
        prompt.authenticate(
            BiometricPrompt.PromptInfo.Builder()
                .setTitle(getString(R.string.unlock_title))
                .setAllowedAuthenticators(BIOMETRIC_WEAK or DEVICE_CREDENTIAL)
                .build(),
        )
    }

    private companion object {
        const val KEY_UNLOCKED = "unlocked"
    }
}

/** Lets the UI open a system picker without the app re-locking when it returns. */
object LockGate {
    @Volatile private var skip = false
    fun skipNextLock() { skip = true }
    fun consumeSkip(): Boolean = skip.also { skip = false }
}
