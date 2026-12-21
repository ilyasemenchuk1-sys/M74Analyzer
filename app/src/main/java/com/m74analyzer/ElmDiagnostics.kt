package com.m74analyzer

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothSocket
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import java.io.IOException
import java.util.UUID
import kotlin.concurrent.thread

private data class ElmReading(val rpm: String = "—", val coolant: String = "—", val speed: String = "—", val throttle: String = "—")

@Composable
internal fun ElmDiagnostics() {
    val context = LocalContext.current
    val manager = remember { ElmSession(context.applicationContext) }
    var devices by remember { mutableStateOf<List<BluetoothDevice>>(emptyList()) }
    var status by remember { mutableStateOf("Сначала сопрягите ELM327 в настройках Bluetooth Android") }
    var connectedName by remember { mutableStateOf("") }
    var reading by remember { mutableStateOf(ElmReading()) }
    var busy by remember { mutableStateOf(false) }
    val permissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) {
            devices = manager.pairedDevices()
            status = if (devices.isEmpty()) "Сопряжённые устройства не найдены. Сначала добавьте ELM327 в настройках Bluetooth." else "Выберите сопряжённый адаптер"
        } else status = "Нет разрешения Bluetooth Connect"
    }

    fun loadDevices() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) {
            permissionLauncher.launch(Manifest.permission.BLUETOOTH_CONNECT)
        } else {
            devices = manager.pairedDevices()
            status = if (devices.isEmpty()) "Сопряжённые устройства не найдены. Сначала добавьте ELM327 в настройках Bluetooth." else "Выберите сопряжённый адаптер"
        }
    }

    DisposableEffect(manager) { onDispose { manager.disconnect() } }

    Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF1B2430)), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("BLUETOOTH • ELM327", color = Color(0xFF35C7A1), fontSize = 16.sp)
            Text(if (connectedName.isBlank()) "Адаптер не подключён" else "Подключено: $connectedName", color = Color.White)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { loadDevices() }, enabled = !busy) { Text("Найти сопряжённые") }
                OutlinedButton(onClick = {
                    manager.disconnect()
                    connectedName = ""
                    reading = ElmReading()
                    status = "Отключено"
                }, enabled = connectedName.isNotBlank()) { Text("Отключить") }
            }
            devices.forEach { device ->
                val deviceName = try { device.name ?: "Без имени" } catch (_: SecurityException) { "Bluetooth-устройство" }
                OutlinedButton(
                    onClick = {
                        busy = true
                        status = "Подключение к $deviceName…"
                        manager.connect(device,
                            onStatus = { msg -> status = msg },
                            onConnected = { name -> connectedName = name; busy = false },
                            onReading = { value -> reading = value },
                            onFinished = { busy = false; connectedName = ""; reading = ElmReading() }
                        )
                    },
                    enabled = !busy && connectedName.isBlank(),
                    modifier = Modifier.fillMaxWidth()
                ) { Text(deviceName) }
            }
            if (connectedName.isNotBlank()) {
                Text("Обороты: ${reading.rpm} об/мин     ОЖ: ${reading.coolant} °C", color = Color.White)
                Text("Скорость: ${reading.speed} км/ч     Дроссель: ${reading.throttle} %", color = Color.White)
            }
            Text(status, color = Color(0xFFB8C5D6), fontSize = 12.sp)
            Text("Поддерживаются сопряжённые Bluetooth Classic SPP-адаптеры. Доступность PID зависит от ЭБУ. Это диагностическое чтение; команды записи прошивки не отправляются.", color = Color(0xFFFFC078), fontSize = 11.sp)
        }
    }
}

private class ElmSession(private val context: Context) {
    @Volatile private var socket: BluetoothSocket? = null
    @Volatile private var running = false
    private val sppUuid: UUID = UUID.fromString("00001101-0000-1000-8000-00805F9B34FB")

    fun pairedDevices(): List<BluetoothDevice> = try {
        val adapter = (context.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager).adapter
        adapter?.bondedDevices?.sortedBy { it.name ?: "" }?.toList() ?: emptyList()
    } catch (_: SecurityException) { emptyList() }

    fun connect(
        device: BluetoothDevice,
        onStatus: (String) -> Unit,
        onConnected: (String) -> Unit,
        onReading: (ElmReading) -> Unit,
        onFinished: () -> Unit
    ) {
        disconnect()
        running = true
        val mainHandler = Handler(Looper.getMainLooper())
        thread(name = "ELM327-io") {
            try {
                val s = device.createRfcommSocketToServiceRecord(sppUuid)
                socket = s
                s.connect()
                command(s, "ATZ", 4000)
                command(s, "ATE0")
                command(s, "ATL0")
                command(s, "ATS0")
                val protocol = command(s, "ATSP0")
                mainHandler.post { onStatus("Адаптер отвечает. Автоопределение протокола запрошено.") }
                val name = try { device.name ?: device.address } catch (_: SecurityException) { "ELM327" }
                mainHandler.post { onConnected(name) }
                while (running && s.isConnected) {
                    val rpm = pid(s, "0C") { a, b -> ((a * 256 + b) / 4).toString() }
                    val temp = pid(s, "05") { a, _ -> (a - 40).toString() }
                    val speed = pid(s, "0D") { a, _ -> a.toString() }
                    val throttle = pid(s, "11") { a, _ -> "%.1f".format(java.util.Locale.US, a * 100.0 / 255.0) }
                    val snapshot = ElmReading(rpm ?: "—", temp ?: "—", speed ?: "—", throttle ?: "—")
                    mainHandler.post { if (running) onReading(snapshot) }
                    Thread.sleep(500)
                }
            } catch (e: Exception) {
                val message = "Ошибка ELM327: ${e.message ?: e.javaClass.simpleName}"
                mainHandler.post { onStatus(message) }
            } finally {
                running = false
                try { socket?.close() } catch (_: IOException) {}
                socket = null
                mainHandler.post { onFinished() }
            }
        }
    }

    private fun pid(s: BluetoothSocket, pid: String, decode: (Int, Int) -> String): String? {
        val response = command(s, "01$pid")
        val hex = response.replace(Regex("[^0-9A-Fa-f]"), "").uppercase()
        val marker = "41$pid".uppercase()
        val at = hex.indexOf(marker)
        if (at < 0 || at + marker.length + 2 > hex.length) return null
        val a = hex.substring(at + marker.length, at + marker.length + 2).toIntOrNull(16) ?: return null
        val b = if (pid == "0C" && at + marker.length + 4 <= hex.length)
            hex.substring(at + marker.length + 2, at + marker.length + 4).toIntOrNull(16) ?: return null else 0
        return decode(a, b)
    }

    private fun command(s: BluetoothSocket, text: String, timeout: Int = 1500): String {
        s.outputStream.write((text + "\r").toByteArray(Charsets.US_ASCII))
        s.outputStream.flush()
        val out = StringBuilder()
        val input = s.inputStream
        val deadline = System.currentTimeMillis() + timeout
        while (running && System.currentTimeMillis() < deadline) {
            while (input.available() > 0) {
                val value = input.read()
                if (value < 0 || value.toChar() == '>') return out.toString()
                out.append(value.toChar())
                if (out.length > 4096) return out.toString()
            }
            Thread.sleep(20)
        }
        if (out.isEmpty()) throw IOException("Тайм-аут ответа на команду $text")
        return out.toString()
    }
    fun disconnect() {
        running = false
        try { socket?.close() } catch (_: IOException) {}
        socket = null
    }
}
