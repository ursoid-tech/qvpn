package io.sleepybishop.qlinqvpn

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import android.system.OsConstants
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object Prefs {
    private const val FILE = "qlinq_vpn"
    private const val KEY_SERVER = "server"
    private const val KEY_PORT = "port"
    private const val KEY_SECRET_LEGACY = "secret"
    private const val KEY_SECRET_ENC = "secret_enc"
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEYSTORE_ALIAS = "io.sleepybishop.qlinqvpn.master_secret"
    private const val AES_GCM = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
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
    const val DEFAULT_DELIVERY = "reliable"

    const val ROUTE_GLOBAL = "global"
    const val ROUTE_WHITELIST = "whitelist"

    val DELIVERY_MODES = listOf("reliable", "auto", "fixedrate", "datagram", "rateless")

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

    @Synchronized
    private fun getOrCreateSecretKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        (ks.getKey(KEYSTORE_ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        gen.init(
            KeyGenParameterSpec.Builder(
                KEYSTORE_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return gen.generateKey()
    }

    private fun encryptSecret(plain: String): String {
        val cipher = Cipher.getInstance(AES_GCM)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateSecretKey())
        val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        val ivB64 = Base64.encodeToString(cipher.iv, Base64.NO_WRAP)
        val ctB64 = Base64.encodeToString(ct, Base64.NO_WRAP)
        return "$ivB64:$ctB64"
    }

    private fun decryptSecret(encoded: String): String? {
        val sep = encoded.indexOf(':')
        if (sep <= 0 || sep >= encoded.lastIndex) return null
        return runCatching {
            val iv = Base64.decode(encoded.substring(0, sep), Base64.NO_WRAP)
            val ct = Base64.decode(encoded.substring(sep + 1), Base64.NO_WRAP)
            val cipher = Cipher.getInstance(AES_GCM)
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            val key = ks.getKey(KEYSTORE_ALIAS, null) as? SecretKey ?: return null
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            String(cipher.doFinal(ct), Charsets.UTF_8)
        }.getOrNull()
    }

    @Synchronized
    fun key(context: Context): String {
        val sp = prefs(context)
        val encrypted = sp.getString(KEY_SECRET_ENC, null)
        if (!encrypted.isNullOrEmpty()) {
            if (sp.contains(KEY_SECRET_LEGACY)) {
                sp.edit().remove(KEY_SECRET_LEGACY).apply()
            }
            return decryptSecret(encrypted).orEmpty()
        }
        val legacy = sp.getString(KEY_SECRET_LEGACY, null)?.trim().orEmpty()
        if (legacy.isNotEmpty()) {
            runCatching { encryptSecret(legacy) }.onSuccess { enc ->
                sp.edit().putString(KEY_SECRET_ENC, enc).remove(KEY_SECRET_LEGACY).apply()
            }
        }
        return legacy
    }

    @Synchronized
    fun saveKey(context: Context, value: String) {
        val trimmed = value.trim()
        val editor = prefs(context).edit().remove(KEY_SECRET_LEGACY)
        if (trimmed.isEmpty()) {
            editor.remove(KEY_SECRET_ENC).apply()
            return
        }
        val enc = encryptSecret(trimmed)
        editor.putString(KEY_SECRET_ENC, enc).apply()
    }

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
