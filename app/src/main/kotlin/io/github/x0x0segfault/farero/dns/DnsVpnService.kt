// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.dns

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import android.util.Log
import io.github.x0x0segfault.farero.DeviceId
import io.github.x0x0segfault.farero.FareroAdminReceiver
import io.github.x0x0segfault.farero.R
import io.github.x0x0segfault.farero.audit.Audit
import io.github.x0x0segfault.farero.inventory.NetLog
import io.github.x0x0segfault.farero.match.IocIndex
import io.github.x0x0segfault.farero.match.Rules
import io.github.x0x0segfault.farero.store.Settings
import io.github.x0x0segfault.farero.work.Work
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * Local DNS monitor. For people with no device owner and no MDM: Android gives the app that
 * runs the VPN the DNS lookups of all apps, and (Android 10+) the app that made each one.
 *
 * Only DNS goes into this VPN: the phone gets one DNS server (10.111.222.1) and one route to
 * it. All other traffic goes out as before. Each lookup goes on to the DNS servers of the
 * network the phone uses (the ones it would use anyway), and the answer comes back. Each
 * lookup becomes a DNS_QUERY event (source dns_vpn), so the same domain indicators and rules
 * apply as for the device-owner network log. Nothing leaves the phone that would not leave it
 * anyway.
 *
 * Limits: Android has one VPN at a time, so this cannot run with another VPN app. With Private
 * DNS set to a provider name, Android encrypts lookups to that provider and they do not come
 * here. An app with its own DNS (DNS over HTTPS) is not seen.
 */
class DnsVpnService : VpnService() {

    companion object {
        @Volatile var running: Boolean = false
            private set

        private const val TAG = "FareroDns"
        private const val ACTION_STOP = "io.github.x0x0segfault.farero.dns.STOP"
        const val VPN_ADDRESS = "10.111.222.2"
        const val DNS_ADDRESS = "10.111.222.1"
        private const val FLUSH_SECONDS = 30L
        private const val MAX_QUEUE = 500
        /** The same app asking for the same name again within this time is not a new event. */
        private const val REPEAT_MS = 5 * 60 * 1000L

        fun start(context: Context) {
            context.startService(Intent(context, DnsVpnService::class.java))
        }

        fun stop(context: Context) {
            context.startService(Intent(context, DnsVpnService::class.java).setAction(ACTION_STOP))
        }
    }

    private var tun: ParcelFileDescriptor? = null
    private var reader: Thread? = null
    private val pool = Executors.newFixedThreadPool(4)
    private var flusher: ScheduledExecutorService? = null
    private val queue = ConcurrentLinkedQueue<io.github.x0x0segfault.farero.model.FareroEvent>()
    private val lastSeen = ConcurrentHashMap<String, Long>()
    private val ids = AtomicLong()
    private var index: IocIndex? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            Settings(this).dnsMonitor = false
            if (tun != null) Audit.add(this, Audit.Kind.DNS_MONITOR, to = "stopped")
            shutdown()
            stopSelf()
            return START_NOT_STICKY
        }
        if (tun == null && !open()) {
            stopSelf()
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    override fun onRevoke() {
        // The user turned the VPN off in Android settings, or another VPN app started.
        Settings(this).dnsMonitor = false
        Audit.add(this, Audit.Kind.DNS_MONITOR, to = "stopped by Android", ok = false)
        shutdown()
        super.onRevoke()
    }

    override fun onDestroy() {
        shutdown()
        pool.shutdownNow()
        super.onDestroy()
    }

    private fun open(): Boolean {
        val fd = runCatching {
            Builder()
                .setSession(getString(R.string.dns_vpn_session))
                .addAddress(VPN_ADDRESS, 32)
                .addDnsServer(DNS_ADDRESS)
                .addRoute(DNS_ADDRESS, 32)
                .addDisallowedApplication(packageName)
                .setBlocking(true)
                .also { if (Build.VERSION.SDK_INT >= 29) it.setMetered(false) }
                .establish()
        }.onFailure { Log.w(TAG, "VPN not started", it) }.getOrNull() ?: return false
        tun = fd
        running = true
        index = runCatching { IocIndex(Rules.iocs(this)) }.getOrNull()
        Audit.add(this, Audit.Kind.DNS_MONITOR, to = "started")
        flusher = Executors.newSingleThreadScheduledExecutor().also {
            it.scheduleWithFixedDelay({ flush() }, FLUSH_SECONDS, FLUSH_SECONDS, TimeUnit.SECONDS)
        }
        reader = Thread({ readLoop(fd) }, "farero-dns").also { it.start() }
        return true
    }

    private fun shutdown() {
        running = false
        reader?.interrupt()
        reader = null
        runCatching { tun?.close() }
        tun = null
        flusher?.shutdownNow()
        flusher = null
        flush()
    }

    private fun readLoop(fd: ParcelFileDescriptor) {
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val buf = ByteArray(32767)
        while (running && !Thread.currentThread().isInterrupted) {
            val n = runCatching { input.read(buf) }.getOrDefault(-1)
            if (n < 0) break
            val q = DnsPacket.parseQuery(buf, n) ?: continue
            pool.execute { handle(q, output) }
        }
    }

    private fun handle(q: DnsPacket.Query, out: FileOutputStream) {
        val name = q.name
        // Find the app first: the socket that sent the query closes soon after the answer.
        val pkg = owner(q)
        val known = name?.let { index?.matchTypeIn("domain", it, "domain") }
        val block = known != null && Settings(this).dnsBlock
        val answer = if (block) DnsPacket.nxdomain(q.dns) else forward(q.dns) ?: return
        runCatching { synchronized(out) { out.write(DnsPacket.response(q, answer)) } }
        if (name != null && name.isNotEmpty() && !reverse(name)) {
            record(pkg, name, DnsPacket.answers(answer), if (block) known else null)
        }
    }

    /** Address-to-name lookups (PTR), made by the system for many tools: not a domain an app calls. */
    private fun reverse(name: String) = name.endsWith(".in-addr.arpa") || name.endsWith(".ip6.arpa")

    /** Sends the query to the DNS servers of the network the phone uses, outside this VPN. */
    private fun forward(dns: ByteArray): ByteArray? {
        val (network, servers) = upstream() ?: return null
        for (server in servers) {
            val answer = runCatching {
                DatagramSocket().use { s ->
                    protect(s)
                    network.bindSocket(s)
                    s.soTimeout = 4000
                    s.send(DatagramPacket(dns, dns.size, InetSocketAddress(server, 53)))
                    val buf = ByteArray(4096)
                    val p = DatagramPacket(buf, buf.size)
                    s.receive(p)
                    buf.copyOf(p.length)
                }
            }.getOrNull()
            if (answer != null) return answer
        }
        return null
    }

    /** The network under the VPN and its DNS servers. Farero itself is outside its VPN. */
    private fun upstream(): Pair<Network, List<InetAddress>>? {
        val cm = getSystemService(ConnectivityManager::class.java)
        val net = cm.activeNetwork ?: return null
        val caps = cm.getNetworkCapabilities(net)
        if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) return null
        val servers = cm.getLinkProperties(net)?.dnsServers.orEmpty().filter { it.hostAddress != DNS_ADDRESS }
        return if (servers.isEmpty()) null else net to servers
    }

    private fun record(pkg: String?, name: String, ips: List<String>, blocked: Pair<String, String>?) {
        val now = System.currentTimeMillis()
        val key = "$pkg|$name"
        val before = lastSeen.put(key, now)
        if (before != null && now - before < REPEAT_MS) return
        if (blocked != null) io.github.x0x0segfault.farero.alert.Alerts.postBlocked(this, name, pkg, blocked.second)
        if (lastSeen.size > 5000) lastSeen.entries.removeIf { now - it.value > REPEAT_MS }
        // Own ids: time in microseconds, plus a counter, as the other sources Farero makes.
        val id = now * 1000 + 700_000 + (ids.incrementAndGet() % 1000)
        val e = NetLog.dns(Instant.ofEpochMilli(now).toString(), id, DeviceId.get(this),
            FareroAdminReceiver.COLLECTOR_VERSION, pkg, name, ips, ips.size).copy(
            source = "dns_vpn", dnsBlocked = blocked?.let { true }, iocList = blocked?.first, iocName = blocked?.second)
        queue.add(e)
        if (queue.size >= MAX_QUEUE) flush()
    }

    /** The app that sent the query (Android 10+), or null. */
    private fun owner(q: DnsPacket.Query): String? {
        if (Build.VERSION.SDK_INT < 29) return null
        return runCatching {
            val cm = getSystemService(ConnectivityManager::class.java)
            val uid = cm.getConnectionOwnerUid(OsConstants.IPPROTO_UDP,
                InetSocketAddress(InetAddress.getByAddress(q.srcIp), q.srcPort),
                InetSocketAddress(InetAddress.getByAddress(q.dstIp), q.dstPort))
            if (uid < 0) null else packageManager.getPackagesForUid(uid)?.firstOrNull() ?: "uid:$uid"
        }.onFailure { Log.d(TAG, "no owner", it) }.getOrNull()
    }

    @Synchronized
    private fun flush() {
        val batch = ArrayList<io.github.x0x0segfault.farero.model.FareroEvent>()
        while (true) batch += queue.poll() ?: break
        if (batch.isNotEmpty()) runCatching { Work.enqueueCollect(this, batch) }
    }
}
