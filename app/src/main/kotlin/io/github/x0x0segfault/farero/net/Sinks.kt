// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.net

/** Builds the right [Sink] for a configuration. Returns null for an invalid config. */
object Sinks {
    fun create(config: SinkConfig): Sink? {
        if (!config.isValid()) return null
        return when (config.type) {
            SinkType.SYSLOG_TLS -> SyslogTlsSink(config)
            SinkType.HTTPS -> HttpSink(config)
        }
    }
}
