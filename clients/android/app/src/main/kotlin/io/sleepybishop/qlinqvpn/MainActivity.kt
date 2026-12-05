package io.sleepybishop.qlinqvpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import android.os.Bundle
import android.util.Base64
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import io.sleepybishop.qlinqvpn.ui.theme.QlinqVpnTheme
import io.sleepybishop.qlinqvpn.ui.theme.UrsoidPrimaryAction
import io.sleepybishop.qlinqvpn.ui.theme.UrsoidOnPrimaryAction
import java.security.SecureRandom
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

private data class PathTelemetry(
    val iface: String,
    val address: String,
    val state: String,
    val txBytes: Long,
    val rxBytes: Long,
    val packetsLost: Long,
    val rttMs: Long,
    val cwndBytes: Long,
)

private data class TunnelTelemetry(
    val connected: Boolean = false,
    val txPackets: Long = 0,
    val txBytes: Long = 0,
    val rxPackets: Long = 0,
    val rxBytes: Long = 0,
    val fecRecovered: Long = 0,
    val fecDecoded: Long = 0,
    val fecLost: Long = 0,
    val rttMs: Long = 0,
    val activePaths: Long = 0,
    val paths: List<PathTelemetry> = emptyList(),
)

private fun parseTelemetryJson(raw: String): TunnelTelemetry = runCatching {
    val root = JSONObject(raw)
    val arr = root.optJSONArray("paths")
    val list = buildList {
        if (arr != null) {
            for (i in 0 until arr.length()) {
                val p = arr.getJSONObject(i)
                add(
                    PathTelemetry(
                        iface = p.optString("interface", "-"),
                        address = p.optString("address", "-"),
                        state = p.optString("state", "none"),
                        txBytes = p.optLong("tx_bytes", 0),
                        rxBytes = p.optLong("rx_bytes", 0),
                        packetsLost = p.optLong("packets_lost", 0),
                        rttMs = p.optLong("rtt_ms", 0),
                        cwndBytes = p.optLong("cwnd_bytes", 0),
                    ),
                )
            }
        }
    }
    TunnelTelemetry(
        connected = root.optBoolean("connected", false),
        txPackets = root.optLong("tx_packets", 0),
        txBytes = root.optLong("tx_bytes", 0),
        rxPackets = root.optLong("rx_packets", 0),
        rxBytes = root.optLong("rx_bytes", 0),
        fecRecovered = root.optLong("fec_recovered", 0),
        fecDecoded = root.optLong("fec_decoded", 0),
        fecLost = root.optLong("fec_lost", 0),
        rttMs = root.optLong("rtt_ms", 0),
        activePaths = root.optLong("active_paths", 0),
        paths = list,
    )
}.getOrElse { TunnelTelemetry() }

private fun formatBytes(bytes: Long): String = when {
    bytes >= 1024L * 1024L * 1024L -> String.format("%.2f GiB", bytes / (1024.0 * 1024.0 * 1024.0))
    bytes >= 1024L * 1024L -> String.format("%.2f MiB", bytes / (1024.0 * 1024.0))
    bytes >= 1024L -> String.format("%.1f KiB", bytes / 1024.0)
    else -> "$bytes B"
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            QlinqVpnTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    MainScreen()
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun MainScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var server by remember { mutableStateOf(Prefs.server(context)) }
    var port by remember { mutableStateOf(Prefs.port(context)) }
    var key by remember { mutableStateOf(Prefs.key(context)) }
    var deliveryMode by remember { mutableStateOf(Prefs.deliveryMode(context)) }
    var multipath by remember { mutableStateOf(Prefs.multipath(context)) }
    var mtu by remember { mutableStateOf(Prefs.mtuRaw(context)) }
    var dnsRaw by remember { mutableStateOf(Prefs.dnsRaw(context)) }
    var routeMode by remember { mutableStateOf(Prefs.routeMode(context)) }
    var whitelist by remember { mutableStateOf(Prefs.whitelist(context)) }
    var showAppPicker by remember { mutableStateOf(false) }

    var running by remember { mutableStateOf(QlinqVpnService.running) }
    var statusText by remember { mutableStateOf(QlinqVpnService.currentStatus) }
    var feedback by remember { mutableStateOf<String?>(QlinqVpnService.lastError) }
    var showKey by remember { mutableStateOf(false) }
    var telemetry by remember { mutableStateOf(TunnelTelemetry()) }

    DisposableEffect(context) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context?, intent: Intent?) {
                intent ?: return
                running = intent.getBooleanExtra(QlinqVpnService.EXTRA_RUNNING, false)
                statusText = intent.getStringExtra(QlinqVpnService.EXTRA_STATUS) ?: "stopped"
                intent.getStringExtra(QlinqVpnService.EXTRA_ERROR)?.let { feedback = it }
            }
        }
        ContextCompat.registerReceiver(
            context,
            receiver,
            IntentFilter(QlinqVpnService.ACTION_STATE),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        running = QlinqVpnService.running
        statusText = QlinqVpnService.currentStatus
        QlinqVpnService.lastError?.let { feedback = it }
        onDispose {
            runCatching { context.unregisterReceiver(receiver) }
        }
    }

    LaunchedEffect(running) {
        while (running) {
            telemetry = runCatching {
                parseTelemetryJson(QlinqVpnNative.getStatsJson())
            }.getOrElse { TunnelTelemetry() }
            delay(750)
        }
    }

    fun persistAll() {
        Prefs.saveServer(context, server)
        Prefs.savePort(context, port)
        Prefs.saveKey(context, key)
        Prefs.saveDeliveryMode(context, deliveryMode)
        Prefs.saveMultipath(context, multipath)
        Prefs.saveMtu(context, mtu)
        Prefs.saveDns(context, dnsRaw)
        Prefs.saveRouteMode(context, routeMode)
    }

    val vpnLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) {
        if (VpnService.prepare(context) == null) {
            QlinqVpnService.start(context)
        }
    }

    val importLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch(Dispatchers.IO) {
            val msg = runCatching {
                val raw = context.contentResolver.openInputStream(uri)?.use { input ->
                    val buffer = ByteArray(4097)
                    var count = 0
                    while (count < buffer.size) {
                        val n = input.read(buffer, count, buffer.size - count)
                        if (n < 0) break
                        if (n == 0) continue
                        count += n
                    }
                    require(count <= 4096) { "Key file exceeds 4096 bytes" }
                    buffer.copyOf(count)
                } ?: error("Cannot read file")
                val keyBytes = if (raw.size == 32) {
                    raw
                } else {
                    QlinqVpnService.decodeKey(raw.toString(Charsets.UTF_8))
                        ?: error("Expected 32-byte raw, base64, or hex key")
                }
                val encoded = Base64.encodeToString(keyBytes, Base64.NO_WRAP)
                withContext(Dispatchers.Main) {
                    key = encoded
                    Prefs.saveKey(context, encoded)
                }
                "Imported 32-byte key"
            }.getOrElse { "Import failed: ${it.message}" }
            withContext(Dispatchers.Main) { feedback = msg }
        }
    }

    val keyBytes = remember(key) { QlinqVpnService.decodeKey(key) }
    val fingerprint = remember(keyBytes) {
        keyBytes?.let { runCatching { QlinqVpnNative.fingerprint(it).take(16) }.getOrNull() }
    }

    Scaffold(
        topBar = {
            BrandHeader(
                modifier = Modifier
                    .fillMaxWidth()
                    .statusBarsPadding()
                    .padding(horizontal = 16.dp, vertical = 12.dp),
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .padding(innerPadding)
                .padding(horizontal = 16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = "Status: ${statusText.uppercase()}",
                        style = MaterialTheme.typography.titleMedium,
                    )
                    if (running) {
                        Text(
                            text = "Active Paths: ${telemetry.activePaths}/${telemetry.paths.size}  |  Min RTT: ${telemetry.rttMs} ms\n" +
                                "TX: ${formatBytes(telemetry.txBytes)} (${telemetry.txPackets} pkts)  |  " +
                                "RX: ${formatBytes(telemetry.rxBytes)} (${telemetry.rxPackets} pkts)\n" +
                                "FEC recovered: ${telemetry.fecRecovered} (decoded: ${telemetry.fecDecoded}, lost: ${telemetry.fecLost})",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                        )
                        if (telemetry.paths.isNotEmpty()) {
                            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                            val totalWire = telemetry.paths.sumOf { it.txBytes + it.rxBytes }.coerceAtLeast(1L)
                            for (p in telemetry.paths) {
                                val pathWire = p.txBytes + p.rxBytes
                                val share = if (telemetry.paths.sumOf { it.txBytes + it.rxBytes } > 0L) {
                                    pathWire.toFloat() / totalWire.toFloat()
                                } else {
                                    0f
                                }
                                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Text(
                                            text = "${p.iface} (${p.address})",
                                            style = MaterialTheme.typography.labelMedium,
                                            fontFamily = FontFamily.Monospace,
                                        )
                                        Text(
                                            text = "${p.state.uppercase()} · ${String.format("%.1f%%", share * 100f)}",
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FontFamily.Monospace,
                                        )
                                    }
                                    LinearProgressIndicator(
                                        progress = { share },
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                    Text(
                                        text = "TX ${formatBytes(p.txBytes)} · RX ${formatBytes(p.rxBytes)} · RTT ${p.rttMs} ms · Lost ${p.packetsLost} · CWND ${p.cwndBytes / 1024} KiB",
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = server,
                    onValueChange = { server = it },
                    label = { Text("Server Host / IP") },
                    enabled = !running,
                    singleLine = true,
                    modifier = Modifier.weight(0.68f),
                )
                OutlinedTextField(
                    value = port,
                    onValueChange = { port = it },
                    label = { Text("UDP Port") },
                    enabled = !running,
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.weight(0.32f),
                )
            }

            OutlinedTextField(
                value = key,
                onValueChange = { key = it },
                label = { Text("Shared 32-Byte Key (Base64 or Hex)") },
                enabled = !running,
                singleLine = true,
                visualTransformation = if (showKey) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    TextButton(onClick = { showKey = !showKey }) {
                        Text(if (showKey) "Hide" else "Show")
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            )

            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedButton(
                    enabled = !running,
                    onClick = { importLauncher.launch(arrayOf("*/*")) },
                ) {
                    Text("Import File")
                }
                OutlinedButton(
                    enabled = !running,
                    onClick = {
                        val b = ByteArray(32)
                        SecureRandom().nextBytes(b)
                        key = Base64.encodeToString(b, Base64.NO_WRAP)
                        Prefs.saveKey(context, key)
                    },
                ) {
                    Text("Generate")
                }
                if (!fingerprint.isNullOrEmpty()) {
                    Text(
                        text = "FP: $fingerprint",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                    )
                }
            }

            Text("qlinq Delivery Mode", style = MaterialTheme.typography.labelLarge)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                val labels = mapOf(
                    "fixedrate" to "Fixed-Rate FEC",
                    "datagram" to "Datagram",
                    "rateless" to "Rateless FEC",
                    "reliable" to "Reliable",
                )
                for (m in Prefs.DELIVERY_MODES) {
                    FilterChip(
                        selected = deliveryMode == m,
                        enabled = !running,
                        onClick = { deliveryMode = m },
                        label = { Text(labels[m] ?: m) },
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Multipath Link Aggregation", style = MaterialTheme.typography.bodyLarge)
                    Text(
                        "Schedule QUIC + FEC across Wi-Fi and Cellular simultaneously",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Switch(
                    checked = multipath,
                    enabled = !running,
                    onCheckedChange = { multipath = it },
                )
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = mtu,
                    onValueChange = { mtu = it },
                    label = { Text("MTU") },
                    enabled = !running,
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.weight(0.32f),
                )
                OutlinedTextField(
                    value = dnsRaw,
                    onValueChange = { dnsRaw = it },
                    label = { Text("DNS Servers") },
                    enabled = !running,
                    singleLine = true,
                    modifier = Modifier.weight(0.68f),
                )
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                RadioButton(
                    selected = routeMode == Prefs.ROUTE_GLOBAL,
                    enabled = !running,
                    onClick = { routeMode = Prefs.ROUTE_GLOBAL },
                )
                Text("Global Tunnel")
                Spacer(modifier = Modifier.padding(horizontal = 8.dp))
                RadioButton(
                    selected = routeMode == Prefs.ROUTE_WHITELIST,
                    enabled = !running,
                    onClick = { routeMode = Prefs.ROUTE_WHITELIST },
                )
                Text("App Whitelist (${whitelist.size})")
                if (routeMode == Prefs.ROUTE_WHITELIST) {
                    TextButton(enabled = !running, onClick = { showAppPicker = true }) {
                        Text("Select")
                    }
                }
            }

            feedback?.let {
                Text(
                    text = it,
                    color = MaterialTheme.colorScheme.primary,
                    style = MaterialTheme.typography.bodyMedium,
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                OutlinedButton(
                    enabled = !running,
                    modifier = Modifier.weight(1f),
                    onClick = {
                        persistAll()
                        val kb = QlinqVpnService.decodeKey(key)
                        val p = port.toIntOrNull() ?: 4433
                        if (server.isBlank() || kb == null) {
                            feedback = "Enter a valid server and 32-byte key first"
                            return@OutlinedButton
                        }
                        feedback = "Testing QUIC + mTLS handshake..."
                        scope.launch(Dispatchers.IO) {
                            val rc = runCatching {
                                QlinqVpnNative.test(
                                    server.trim(),
                                    p,
                                    kb,
                                    deliveryMode,
                                    context.cacheDir.absolutePath,
                                )
                            }.getOrDefault(-1)
                            withContext(Dispatchers.Main) {
                                feedback = if (rc == 0) {
                                    "Handshake OK: QUIC + mTLS + token verified"
                                } else {
                                    "Handshake failed: check server, UDP port, or key"
                                }
                            }
                        }
                    },
                ) {
                    Text("Test")
                }

                Button(
                    colors = ButtonDefaults.buttonColors(
                        containerColor = UrsoidPrimaryAction,
                        contentColor = UrsoidOnPrimaryAction,
                    ),
                    modifier = Modifier.weight(1f),
                    onClick = {
                        if (running) {
                            QlinqVpnService.stop(context)
                        } else {
                            persistAll()
                            if (Prefs.parseDnsList(dnsRaw) == null) {
                                feedback = "Invalid DNS server list: enter valid IPv4 or IPv6 addresses"
                                return@Button
                            }
                            feedback = null
                            val prep = VpnService.prepare(context)
                            if (prep != null) {
                                vpnLauncher.launch(prep)
                            } else {
                                QlinqVpnService.start(context)
                            }
                        }
                    },
                ) {
                    Text(if (running) "Disconnect" else "Connect")
                }
            }

            Spacer(modifier = Modifier.height(24.dp))
        }
    }

    if (showAppPicker) {
        AppWhitelistDialog(
            selected = whitelist,
            onDismiss = { showAppPicker = false },
            onSave = { updated ->
                whitelist = updated
                Prefs.saveWhitelist(context, updated)
                showAppPicker = false
            },
        )
    }
}

@Composable
private fun AppWhitelistDialog(
    selected: Set<String>,
    onDismiss: () -> Unit,
    onSave: (Set<String>) -> Unit,
) {
    val context = LocalContext.current
    val apps = remember {
        val pm = context.packageManager
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        pm.queryIntentActivities(intent, 0)
            .map { it.activityInfo.packageName to it.loadLabel(pm).toString() }
            .distinctBy { it.first }
            .sortedBy { it.second.lowercase() }
    }
    var current by remember { mutableStateOf(selected) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Allowed Apps") },
        text = {
            LazyColumn(modifier = Modifier.height(360.dp)) {
                items(apps) { (pkg, label) ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                current = if (pkg in current) current - pkg else current + pkg
                            }
                            .padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(
                            checked = pkg in current,
                            onCheckedChange = { checked ->
                                current = if (checked) current + pkg else current - pkg
                            },
                        )
                        Column {
                            Text(label, style = MaterialTheme.typography.bodyMedium)
                            Text(pkg, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onSave(current) }) { Text("Save") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}
