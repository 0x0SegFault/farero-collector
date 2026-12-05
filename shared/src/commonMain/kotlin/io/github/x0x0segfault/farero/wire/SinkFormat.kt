package io.github.x0x0segfault.farero.wire

/**
 * Wire formats the collector can emit, so Farero forwards to essentially any SIEM using
 * open standards rather than one vendor's protocol:
 *
 * - [SYSLOG_RFC5424] — the universal SIEM ingest format (RFC 5424), carried over TLS
 *   (RFC 5425). Works with every SIEM; the default.
 * - [NDJSON] — one JSON event per line, for a generic HTTPS collector or Elastic.
 * - [SPLUNK_HEC] — Splunk HTTP Event Collector envelope.
 * - [CEF] — ArcSight Common Event Format (also ingested by QRadar and others).
 *
 * The event body is the same normalized [io.github.x0x0segfault.farero.model.FareroEvent]
 * in every format, so switching SIEM never changes what is collected.
 */
enum class SinkFormat {
    SYSLOG_RFC5424,
    NDJSON,
    SPLUNK_HEC,
    CEF,
}
