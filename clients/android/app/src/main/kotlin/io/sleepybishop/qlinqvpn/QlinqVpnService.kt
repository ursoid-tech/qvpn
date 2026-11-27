package io.sleepybishop.qlinqvpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import android.util.Base64
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat

class QlinqVpnService : VpnService() {

    companion object {
        const val ACTION_START = "io.sleepybishop.qlinqvpn.START"
        const val ACTION_STOP = "io.sleepybishop.qlinqvpn.STOP"
        const val ACTION_STATE = "io.sleepybishop.qlinqvpn.STATE"
        const val EXTRA_RUNNING = "running"
        const val EXTRA_STATUS = "status"
        const val EXTRA_ERROR = "error"

        private const val CHANNEL_ID = "qlinq-vpn-tunnel"
        private const val NOTIFICATION_ID = 1
        // serialize native lifecycle across service restarts
        private val nativeOperations = Executors.newSingleThreadExecutor()

        @Volatile
        var running: Boolean = false
            private set

        @Volatile
        var currentStatus: String = "stopped"
            private set

        @Volatile
        var lastError: String? = null
            private set

        fun start(context: Context) {
            ContextCompat.startForegroundService(
                context,
                Intent(context, QlinqVpnService::class.java).setAction(ACTION_START),
            )
        }

        fun stop(context: Context) {
            context.startService(
                Intent(context, QlinqVpnService::class.java).setAction(ACTION_STOP),
            )
        }

        fun decodeKey(input: String): ByteArray? {
            val trimmed = input.trim()
            val decoded = if (trimmed.length == 64 && trimmed.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' }) {
                ByteArray(32) { idx ->
                    trimmed.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
                }
            } else {
                runCatching {
                    Base64.decode(trimmed, Base64.DEFAULT)
                }.getOrNull()?.takeIf { it.size == 32 }
            }
            return decoded?.takeIf { bytes -> bytes.any { it.toInt() != 0 } }
        }

        private fun deriveIpv6(ipv4: String): String {
            val parts = ipv4.split('.').mapNotNull { it.toIntOrNull() }
            if (parts.size != 4 || parts.any { it !in 0..255 }) {
                return "64:ff9b::c0a8:c001"
            }
            return String.format(
                "64:ff9b::%02x%02x:%02x%02x",
                parts[0], parts[1], parts[2], parts[3],
            )
        }
    }

    private var cellularCallback: ConnectivityManager.NetworkCallback? = null
    private var uplinkCallback: ConnectivityManager.NetworkCallback? = null
    private val networkByIface = ConcurrentHashMap<String, Network>()
    private val ifaceByNetwork = ConcurrentHashMap<Network, String>()
    private val operations get() = nativeOperations
    private val mainHandler = Handler(Looper.getMainLooper())
    @Volatile private var stopRequested = false

    override fun onCreate() {
        super.onCreate()
        createChannel()
        operations.execute { QlinqVpnNative.bindService(this, cacheDir.absolutePath) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return when (intent?.action) {
            ACTION_STOP -> {
                shutdown()
                START_NOT_STICKY
            }
            // handle explicit app start, system Always-On VPN launch, and sticky restarts
            ACTION_START, SERVICE_INTERFACE, null -> {
                startForegroundCompat()
                if (running) {
                    broadcastState(true, currentStatus, lastError)
                    return START_STICKY
                }
                stopRequested = false
                running = true
                lastError = null
                broadcastState(true, "starting")
                operations.execute {
                    try {
                        if (!stopRequested) runVpn()
                    } catch (e: Exception) {
                        fail("VPN configuration failed: ${e.message}")
                    }
                }
                START_STICKY
            }
            else -> START_NOT_STICKY
        }
    }

    private fun recordNetwork(cm: ConnectivityManager, network: Network, lp: LinkProperties? = null) {
        if (stopRequested || !running) return
        val props = lp ?: runCatching { cm.getLinkProperties(network) }.getOrNull() ?: return
        val ifname = props.interfaceName?.takeIf { it.isNotBlank() } ?: return
        val prev = ifaceByNetwork.put(network, ifname)
        if (prev != null && prev != ifname) {
            networkByIface.remove(prev, network)
        }
        networkByIface[ifname] = network
    }

    private fun forgetNetwork(network: Network) {
        val ifname = ifaceByNetwork.remove(network)
        if (ifname != null) {
            networkByIface.remove(ifname, network)
        }
    }

    fun networkHandleForInterface(ifname: String): Long {
        if (ifname.isBlank()) return 0L
        networkByIface[ifname]?.let { return it.networkHandle }
        val cm = getSystemService(CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return 0L
        for (net in runCatching { cm.allNetworks }.getOrDefault(emptyArray())) {
            val caps = runCatching { cm.getNetworkCapabilities(net) }.getOrNull() ?: continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
            val lp = runCatching { cm.getLinkProperties(net) }.getOrNull() ?: continue
            if (lp.interfaceName == ifname) {
                recordNetwork(cm, net, lp)
                return net.networkHandle
            }
        }
        return 0L
    }

    @Synchronized
    private fun requestCellularForMultipath(enable: Boolean) {
        val cm = getSystemService(CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        cellularCallback?.let {
            runCatching { cm.unregisterNetworkCallback(it) }
            cellularCallback = null
        }
        uplinkCallback?.let {
            runCatching { cm.unregisterNetworkCallback(it) }
            uplinkCallback = null
        }
        networkByIface.clear()
        ifaceByNetwork.clear()
        if (!enable || stopRequested || !running) return

        val uplinkReq = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val ucb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                recordNetwork(cm, network)
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                recordNetwork(cm, network, linkProperties)
            }

            override fun onLost(network: Network) {
                forgetNetwork(network)
            }
        }
        runCatching {
            cm.registerNetworkCallback(uplinkReq, ucb)
            uplinkCallback = ucb
        }

        val req = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                recordNetwork(cm, network)
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                recordNetwork(cm, network, linkProperties)
            }

            override fun onLost(network: Network) {
                forgetNetwork(network)
            }
        }
        runCatching {
            cm.requestNetwork(req, cb)
            cellularCallback = cb
        }
    }

    private fun runVpn() {
        val server = Prefs.server(this)
        val port = Prefs.port(this).toIntOrNull()
        val key = decodeKey(Prefs.key(this))
        val delivery = Prefs.deliveryMode(this)
        val multipath = Prefs.multipath(this)
        val mtu = Prefs.mtu(this)
        val localIp = Prefs.localIp(this)
        val routeMode = Prefs.routeMode(this)
        val whitelist = Prefs.whitelist(this)

        if (server.isBlank()) {
            fail("No server address configured")
            return
        }
        if (port == null || port !in 1..65535) {
            fail("Invalid UDP port: expected 1-65535")
            return
        }
        if (key == null) {
            fail("Invalid key: expected 32-byte base64 or hex key")
            return
        }
        if (!Prefs.isValidIp4(localIp)) {
            fail("Invalid local tunnel IPv4 address")
            return
        }
        val dnsServers = Prefs.dns(this)
        if (dnsServers == null) {
            fail("Invalid DNS server list: enter valid IPv4 or IPv6 addresses")
            return
        }
        if (routeMode == Prefs.ROUTE_WHITELIST && whitelist.isEmpty()) {
            fail("Whitelist is empty: select at least one app")
            return
        }

        if (stopRequested) return
        requestCellularForMultipath(multipath)

        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(mtu)
            .addAddress(localIp, 32)
            .addAddress(deriveIpv6(localIp), 128)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)

        for (dns in dnsServers) {
            builder.addDnsServer(dns)
        }

        if (routeMode == Prefs.ROUTE_WHITELIST) {
            var allowedApps = 0
            for (pkg in whitelist) {
                if (pkg == packageName) continue
                try {
                    builder.addAllowedApplication(pkg)
                    allowedApps++
                } catch (_: PackageManager.NameNotFoundException) {
                }
            }
            if (allowedApps == 0) {
                fail("No selected apps are installed; update the whitelist")
                return
            }
        } else {
            builder.addDisallowedApplication(packageName)
        }

        if (stopRequested) return
        val pfd = try {
            builder.establish()
        } catch (e: Exception) {
            fail("Establish VPN failed: ${e.message}")
            return
        }
        if (pfd == null) {
            fail("Establish VPN failed: permission revoked")
            return
        }

        val fd = pfd.use { it.detachFd() }
        if (stopRequested) {
            ParcelFileDescriptor.adoptFd(fd).close()
            return
        }
        val rc = try {
            QlinqVpnNative.start(fd, key, server, port, delivery, multipath, mtu)
        } catch (t: Throwable) {
            // close fd only when JNI symbol is missing and native start never ran
            if (t is UnsatisfiedLinkError) ParcelFileDescriptor.adoptFd(fd).close()
            fail("Native start failed: ${t.message}")
            return
        } finally {
            key.fill(0)
        }
        if (rc != 0) {
            fail("Failed to start qlinq QUIC tunnel")
            return
        }

    }

    fun onNativeState(stateCode: Int, detail: String, generation: Long) {
        // dispatch off native worker so stop never self-joins
        mainHandler.post {
            if (generation == QlinqVpnNative.callbackGeneration()) {
                handleNativeState(stateCode, detail)
            }
        }
    }

    private fun handleNativeState(stateCode: Int, detail: String) {
        if (stopRequested || !running) return
        when (stateCode) {
            2 -> {
                running = true
                broadcastState(true, "connected")
            }
            3 -> {
                running = true
                broadcastState(true, "reconnecting")
            }
            4 -> {
                fail(detail.ifBlank { "Tunnel failed" })
            }
            0 -> {
                if (running) {
                    running = false
                    requestCellularForMultipath(false)
                    broadcastState(false, "stopped")
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
    }

    private fun broadcastState(isRunning: Boolean, status: String, error: String? = null) {
        currentStatus = status
        if (error != null) {
            lastError = error
        } else if (status == "connected" || status == "stopped") {
            lastError = null
        }
        sendBroadcast(
            Intent(ACTION_STATE)
                .setPackage(packageName)
                .putExtra(EXTRA_RUNNING, isRunning)
                .putExtra(EXTRA_STATUS, status)
                .putExtra(EXTRA_ERROR, error),
        )
    }

    private fun fail(error: String) {
        mainHandler.post {
            if (stopRequested) return@post
            stopRequested = true
            running = false
            requestCellularForMultipath(false)
            operations.execute { QlinqVpnNative.stop() }
            broadcastState(false, "failed", error)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun shutdown(emitStopped: Boolean = true) {
        val wasActive = running || !stopRequested
        stopRequested = true
        running = false
        requestCellularForMultipath(false)
        operations.execute { QlinqVpnNative.stop() }
        if (emitStopped && (wasActive || currentStatus != "failed")) {
            broadcastState(false, "stopped")
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        if (running || !stopRequested) {
            shutdown(emitStopped = true)
        } else {
            requestCellularForMultipath(false)
            operations.execute { QlinqVpnNative.stop() }
        }
        operations.execute { QlinqVpnNative.bindService(null, null) }
        super.onDestroy()
    }

    override fun onRevoke() {
        shutdown()
        super.onRevoke()
    }

    private fun createChannel() {
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        nm.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                getString(R.string.channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
    }

    private fun startForegroundCompat() {
        val pending = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_vpn)
            .setContentTitle(getString(R.string.notif_title))
            .setContentText(getString(R.string.notif_text))
            .setContentIntent(pending)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }
}
