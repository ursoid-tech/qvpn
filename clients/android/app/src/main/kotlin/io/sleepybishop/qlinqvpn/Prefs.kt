package io.sleepybishop.qlinqvpn

import android.content.Context
import android.content.SharedPreferences
import android.system.Os
import android.system.OsConstants

object Prefs {
    private const val FILE = "qlinq_vpn"
    private const val KEY_SERVER = "server"
    private const val KEY_PORT = "port"
    private const val KEY_SECRET = "secret"
    private const val KEY_DELIVERY = "delivery_mode"
    private const val KEY_MULTIPATH = "multipath"
    private const val KEY_MTU = "mtu"
    private const val KEY_DNS = "dns"
    private const val KEY_ROUTE_MODE = "route_mode"
    private const val KEY_WHITELIST = "whitelist"
    private const val KEY_LOCAL_IP = "local_ip"

    const val DEFAULT_PORT = "4433"
    const val DEFAULT_MTU = "1380"
    const val DEFAULT_DNS = "1.1.1.1, 8.8.8.8"
    const val DEFAULT_LOCAL_IP = "192.168.192.1"
    const val DEFAULT_DELIVERY = "fixedrate"

    const val ROUTE_GLOBAL = "global"
    const val ROUTE_WHITELIST = "whitelist"

    val DELIVERY_MODES = listOf("fixedrate", "datagram", "rateless", "reliable")

    private fun prefs(context: Context): SharedPreferences =
        context.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    fun server(context: Context): String =
        prefs(context).getString(KEY_SERVER, "").orEmpty()

    fun saveServer(context: Context, value: String) =
        prefs(context).edit().putString(KEY_SERVER, value.trim()).apply()

    fun port(context: Context): String =
        prefs(context).getString(KEY_PORT, DEFAULT_PORT)?.takeIf { it.isNotBlank() } ?: DEFAULT_PORT

    fun savePort(context: Context, value: String) =
        prefs(context).edit().putString(KEY_PORT, value.trim()).apply()

    fun key(context: Context): String =
        prefs(context).getString(KEY_SECRET, "").orEmpty()

    fun saveKey(context: Context, value: String) =
        prefs(context).edit().putString(KEY_SECRET, value.trim()).apply()

    fun deliveryMode(context: Context): String =
        prefs(context).getString(KEY_DELIVERY, DEFAULT_DELIVERY)?.takeIf { it in DELIVERY_MODES }
            ?: DEFAULT_DELIVERY

    fun saveDeliveryMode(context: Context, value: String) =
        prefs(context).edit().putString(KEY_DELIVERY, value).apply()

    fun multipath(context: Context): Boolean =
        prefs(context).getBoolean(KEY_MULTIPATH, true)

    fun saveMultipath(context: Context, enabled: Boolean) =
        prefs(context).edit().putBoolean(KEY_MULTIPATH, enabled).apply()

    fun mtu(context: Context): Int =
        prefs(context).getString(KEY_MTU, DEFAULT_MTU)?.toIntOrNull()?.coerceIn(1280, 1500) ?: 1380

    fun mtuRaw(context: Context): String =
        prefs(context).getString(KEY_MTU, DEFAULT_MTU)?.takeIf { it.isNotBlank() } ?: DEFAULT_MTU

    fun saveMtu(context: Context, raw: String) =
        prefs(context).edit().putString(KEY_MTU, raw.trim()).apply()

    fun localIp(context: Context): String =
        prefs(context).getString(KEY_LOCAL_IP, DEFAULT_LOCAL_IP)?.takeIf { it.isNotBlank() }
            ?: DEFAULT_LOCAL_IP

    fun saveLocalIp(context: Context, value: String) =
        prefs(context).edit().putString(KEY_LOCAL_IP, value.trim()).apply()

    fun routeMode(context: Context): String =
        prefs(context).getString(KEY_ROUTE_MODE, ROUTE_GLOBAL)?.takeIf { it.isNotBlank() }
            ?: ROUTE_GLOBAL

    fun saveRouteMode(context: Context, mode: String) =
        prefs(context).edit().putString(KEY_ROUTE_MODE, mode).apply()

    fun whitelist(context: Context): Set<String> =
        prefs(context).getStringSet(KEY_WHITELIST, emptySet())?.toSet() ?: emptySet()

    fun saveWhitelist(context: Context, pkgs: Set<String>) =
        prefs(context).edit().putStringSet(KEY_WHITELIST, pkgs).apply()

    fun dnsRaw(context: Context): String =
        prefs(context).getString(KEY_DNS, DEFAULT_DNS) ?: DEFAULT_DNS

    fun saveDns(context: Context, raw: String) =
        prefs(context).edit().putString(KEY_DNS, raw.trim()).apply()

    fun dns(context: Context): List<String>? = parseDnsList(dnsRaw(context))

    fun parseDnsList(raw: String): List<String>? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return emptyList()
        val entries = trimmed.split(',', ';', ' ', '\t', '\n')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        if (entries.isEmpty() || entries.any { !isValidIp(it) }) return null
        return entries.distinct()
    }

    fun isValidIp4(s: String): Boolean =
        !s.contains('%') && runCatching { Os.inet_pton(OsConstants.AF_INET, s) != null }.getOrDefault(false)

    fun isValidIp(s: String): Boolean {
        if (s.isEmpty() || s.contains('%')) return false
        return isValidIp4(s) ||
            runCatching { Os.inet_pton(OsConstants.AF_INET6, s) != null }.getOrDefault(false)
    }
}
