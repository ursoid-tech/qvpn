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
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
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

        @Volatile
        var running: Boolean = false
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
            if (trimmed.length == 64 && trimmed.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' }) {
                return ByteArray(32) { idx ->
                    trimmed.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
                }
            }
            return runCatching {
                Base64.decode(trimmed, Base64.DEFAULT)
            }.getOrNull()?.takeIf { it.size == 32 }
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

    override fun onCreate() {
        super.onCreate()
        createChannel()
        QlinqVpnNative.bindService(this, cacheDir.absolutePath)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                shutdown()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                startForegroundCompat()
                if (running) {
                    broadcastState(true, "connected")
                    return START_STICKY
                }
                Thread { runVpn() }.start()
            }
        }
        return START_STICKY
    }

    private fun requestCellularForMultipath(enable: Boolean) {
        val cm = getSystemService(CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        cellularCallback?.let {
            runCatching { cm.unregisterNetworkCallback(it) }
            cellularCallback = null
        }
        if (!enable) return

        val req = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {}
        }
        runCatching {
            cm.requestNetwork(req, cb)
            cellularCallback = cb
        }
    }

    private fun runVpn() {
        val server = Prefs.server(this)
        val port = Prefs.port(this).toIntOrNull() ?: 4433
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
        if (key == null) {
            fail("Invalid key: expected 32-byte base64 or hex key")
            return
        }
        if (routeMode == Prefs.ROUTE_WHITELIST && whitelist.isEmpty()) {
            fail("Whitelist is empty: select at least one app")
            return
        }

        requestCellularForMultipath(multipath)

        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(mtu)
            .addAddress(localIp, 32)
            .addAddress(deriveIpv6(localIp), 128)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)

        val dnsServers = Prefs.dns(this).ifEmpty { listOf("1.1.1.1", "8.8.8.8") }
        for (dns in dnsServers) {
            builder.addDnsServer(dns)
        }

        if (routeMode == Prefs.ROUTE_WHITELIST) {
            for (pkg in whitelist) {
                if (pkg == packageName) continue
                try {
                    builder.addAllowedApplication(pkg)
                } catch (_: PackageManager.NameNotFoundException) {
                }
            }
        } else {
            builder.addDisallowedApplication(packageName)
        }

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

        val fd = pfd.detachFd()
        val rc = try {
            QlinqVpnNative.start(fd, key, server, port, delivery, multipath, mtu)
        } catch (t: Throwable) {
            fail("Native start failed: ${t.message}")
            return
        }
        if (rc != 0) {
            fail("Failed to start qlinq QUIC tunnel")
            return
        }

        running = true
        broadcastState(true, "starting")
    }

    fun onNativeState(stateCode: Int, detail: String) {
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
        sendBroadcast(
            Intent(ACTION_STATE)
                .setPackage(packageName)
                .putExtra(EXTRA_RUNNING, isRunning)
                .putExtra(EXTRA_STATUS, status)
                .putExtra(EXTRA_ERROR, error),
        )
    }

    private fun fail(error: String) {
        running = false
        requestCellularForMultipath(false)
        broadcastState(false, "failed", error)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun shutdown() {
        running = false
        requestCellularForMultipath(false)
        runCatching { QlinqVpnNative.stop() }
        broadcastState(false, "stopped")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        shutdown()
        QlinqVpnNative.bindService(null, null)
        super.onDestroy()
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
