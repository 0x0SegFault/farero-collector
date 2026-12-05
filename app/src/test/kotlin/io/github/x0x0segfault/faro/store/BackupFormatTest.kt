// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.faro.store

import io.github.x0x0segfault.faro.model.FaroEvent
import io.github.x0x0segfault.faro.net.ProxyConfig
import io.github.x0x0segfault.faro.net.ProxyType
import io.github.x0x0segfault.faro.net.SinkConfig
import io.github.x0x0segfault.faro.net.SinkType
import io.github.x0x0segfault.faro.wire.SinkFormat
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The JSON inside a backup: full round trip and the format-version rules. */
class BackupFormatTest {

    private val json = EventStore.json

    private val backup = FaroBackup(
        created = "2026-12-05T10:00:00Z",
        appVersion = "0.1.0",
        deviceId = "7f1c2f6e-9a3b-4f0e-8a51-0d1b2c3d4e5f",
        appLock = true,
        secureScreen = false,
        sink = SinkConfig(
            type = SinkType.HTTPS, format = SinkFormat.SPLUNK_HEC, url = "https://siem.example:8088",
            token = "hec-token", pinnedCaPem = "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----",
            proxy = ProxyConfig(ProxyType.SOCKS5, "127.0.0.1", 9050, "u", "p"),
            clientCertP12 = "UEsDBA==", clientCertPassword = "p12pw",
        ),
        events = listOf(
            FaroEvent(timestamp = "2026-12-05T09:00:00.000Z", eventId = 7, tag = "CERT_AUTHORITY_INSTALLED",
                category = "admin", deviceId = "7f1c2f6e-9a3b-4f0e-8a51-0d1b2c3d4e5f", outcome = "success",
                certSubject = "CN=rogue"),
        ),
        alerts = listOf(BackupAlert("faro_cert_authority_installed", "high", 7, "CERT_AUTHORITY_INSTALLED",
            "2026-12-05T09:00:00.000Z")),
    )

    @Test fun fullRoundTrip() {
        val text = json.encodeToString(FaroBackup.serializer(), backup)
        assertEquals(backup, json.decodeFromString(FaroBackup.serializer(), text))
    }

    @Test fun formatVersionIsAlwaysWritten() {
        // The store's Json skips default values; the format number must still be in the file,
        // or an older app could never notice that a backup is too new for it.
        val text = json.encodeToString(FaroBackup.serializer(), backup)
        assertTrue(text, "\"format\":${FaroBackup.FORMAT}" in text)
    }

    @Test fun newerFileWithExtraFieldsStillParses() {
        // Additive fields from a later version are ignored, not fatal.
        val text = json.encodeToString(FaroBackup.serializer(), backup).replaceFirst("{", "{\"futureField\":42,")
        assertEquals(backup, json.decodeFromString(FaroBackup.serializer(), text))
    }
}
