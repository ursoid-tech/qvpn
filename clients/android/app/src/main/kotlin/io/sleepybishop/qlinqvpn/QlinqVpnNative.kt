package io.sleepybishop.qlinqvpn

object QlinqVpnNative {
    init {
        System.loadLibrary("qlinq_vpn")
    }

    external fun bindService(service: Any?, cacheDir: String?)

    external fun start(
        tunFd: Int,
        key: ByteArray,
        server: String,
        port: Int,
        deliveryMode: String,
        multipath: Boolean,
        mtu: Int,
    ): Int

    external fun stop()

    external fun isRunning(): Boolean

    external fun callbackGeneration(): Long

    external fun test(
        server: String,
        port: Int,
        key: ByteArray,
        deliveryMode: String,
        cacheDir: String?,
    ): Int

    external fun getStats(): LongArray

    external fun getStatsJson(): String

    external fun fingerprint(key: ByteArray): String
}
