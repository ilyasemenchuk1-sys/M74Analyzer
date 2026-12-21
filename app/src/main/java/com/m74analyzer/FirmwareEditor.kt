package com.m74analyzer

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
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
internal fun FirmwareEditor(source: ByteArray, panel: Color, accent: Color) {
    val context = LocalContext.current
    var edited by remember { mutableStateOf(source.copyOf()) }
    var offsetText by remember { mutableStateOf("0") }
    var width by remember { mutableStateOf(1) }
    var littleEndian by remember { mutableStateOf(true) }
    var valueText by remember { mutableStateOf("") }
    var status by remember { mutableStateOf("Изменения выполняются только в копии файла.") }

    LaunchedEffect(source) {
        edited = source.copyOf()
        valueText = ""
        status = "Загружен исходный файл. Изменения пока не внесены."
    }

    val start = offsetText.trim().removePrefix("0x").removePrefix("0X")
        .toLongOrNull(16)?.takeIf { it >= 0L && it + width <= edited.size }?.toInt()
    val current = if (start == null) null else {
        var result = 0L
        for (i in 0 until width) {
            val index = if (littleEndian) start + width - 1 - i else start + i
            result = (result shl 8) or (edited[index].toLong() and 0xFFL)
        }
        result
    }
    val maxValue = when (width) {
        1 -> 0xFFL
        2 -> 0xFFFFL
        else -> 0xFFFFFFFFL
    }
    val changedBytes = remember(edited, source) {
        minOf(edited.size, source.size).let { n -> (0 until n).count { edited[it] != source[it] } } +
            kotlin.math.abs(edited.size - source.size)
    }

    val saveLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri != null) {
            try {
                context.contentResolver.openOutputStream(uri)?.use { it.write(edited) }
                    ?: throw java.io.IOException("Не удалось открыть файл для записи")
                status = "Изменённая копия сохранена."
            } catch (e: Exception) {
                status = "Ошибка сохранения: ${e.message ?: "неизвестная ошибка"}"
            }
        }
    }

    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("РЕДАКТОР BIN", color = accent)
            Text(
                "Редактирование сырых значений по адресу. Без проверенной карты M74 назначение адреса неизвестно.",
                color = Color(0xFFFFC078), fontSize = 12.sp
            )
            OutlinedTextField(
                value = offsetText,
                onValueChange = { offsetText = it.filter { ch -> ch.isDigit() || ch in "abcdefABCDEFxX" }.take(8) },
                label = { Text("Адрес HEX (например 8A000)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(1, 2, 4).forEach { size ->
                    if (width == size) Button(onClick = { width = size; valueText = "" }) { Text("$size байт") }
                    else OutlinedButton(onClick = { width = size; valueText = "" }) { Text("$size байт") }
                }
            }
            OutlinedButton(onClick = { littleEndian = !littleEndian }) {
                Text(if (littleEndian) "Порядок байтов: LE" else "Порядок байтов: BE")
            }
            Text(
                if (current == null) "Адрес вне диапазона файла" else
                    "Текущее значение: $current (0x${current.toString(16).uppercase()})",
                color = Color.White
            )
            OutlinedTextField(
                value = valueText,
                onValueChange = { valueText = it.filter { ch -> ch.isDigit() || ch in "abcdefABCDEFxX" }.take(10) },
                label = { Text("Новое значение: десятичное или 0xHEX") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            val parsed = valueText.trim().let { raw ->
                if (raw.startsWith("0x", true)) raw.drop(2).toLongOrNull(16) else raw.toLongOrNull()
            }
            Button(
                onClick = {
                    if (start != null && parsed != null && parsed in 0..maxValue) {
                        val copy = edited.copyOf()
                        for (i in 0 until width) {
                            val shift = if (littleEndian) i * 8 else (width - 1 - i) * 8
                            copy[start + i] = ((parsed shr shift) and 0xFFL).toByte()
                        }
                        edited = copy
                        status = "Значение изменено в рабочей копии по адресу %08X.".format(start)
                        valueText = ""
                    } else status = "Проверь адрес и новое значение (допустимо 0–$maxValue)."
                },
                enabled = start != null && parsed != null && parsed in 0..maxValue
            ) { Text("Применить изменение") }
            Text("Изменённых байт относительно оригинала: $changedBytes", color = Color.White)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = {
                    edited = source.copyOf()
                    valueText = ""
                    status = "Все изменения отменены."
                }, enabled = changedBytes > 0) { Text("Сбросить всё") }
                Button(onClick = {
                    saveLauncher.launch("firmware_edited.bin")
                }, enabled = changedBytes > 0) { Text("Сохранить BIN-копию") }
            }
            Text(status, color = Color(0xFFB8C5D6), fontSize = 12.sp)
            Text(
                "Оригинальный файл не перезаписывается. Не записывай изменённый BIN в ЭБУ, пока адреса и контрольные суммы не проверены.",
                color = Color(0xFFFFC078), fontSize = 11.sp
            )
        }
    }
}
