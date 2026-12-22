package com.m74analyzer

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
internal fun HexDiffWindowCard(first: Firmware, second: Firmware?, panel: Color, accent: Color) {
    var offsetText by remember(first.name, second?.name) { mutableStateOf("8A240") }
    var report by remember(first.name, second?.name, offsetText) { mutableStateOf("") }
    val start = offsetText.trim().removePrefix("0x").removePrefix("0X").toLongOrNull(16)
        ?.takeIf { it in 0..Int.MAX_VALUE.toLong() }?.toInt()
    val a = first.bytes
    val b = second?.bytes
    val valid = start != null && start < a.size && (b == null || start < b.size)
    val rows = if (valid) (0 until 16).mapNotNull { row ->
        val rowStart = start!! + row * 16
        if (rowStart >= a.size && (b == null || rowStart >= b.size)) null
        else {
            val cells = (0 until 16).mapNotNull { col ->
                val p = rowStart + col
                if (p >= a.size && (b == null || p >= b.size)) null
                else {
                    val av = if (p < a.size) a[p].toInt() and 255 else null
                    val bv = if (b != null && p < b.size) b[p].toInt() and 255 else null
                    val changed = bv != null && av != bv
                    "%02X%s".format(av ?: 0, if (changed) "*" else " ")
                }
            }
            "%08X  %s".format(rowStart, cells.joinToString(" "))
        }
    } else emptyList()
    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("HEX-СРАВНЕНИЕ ОКНА", color = accent)
            Text("Показывает 256 байт от указанного адреса. Звёздочкой отмечены байты, отличающиеся во втором BIN.", color = Color.LightGray, fontSize = 11.sp)
            OutlinedTextField(
                value = offsetText,
                onValueChange = { offsetText = it.filter { c -> c.isDigit() || c in "abcdefABCDEFxX" }.take(8) },
                label = { Text("Начальный адрес HEX") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            if (!valid) {
                Text("Адрес вне диапазона выбранного BIN.")
            } else {
                Text("Файл 1: ${first.name}", fontSize = 11.sp, color = Color.LightGray)
                if (second != null) Text("Файл 2: ${second.name} • * — различие", fontSize = 11.sp, color = Color(0xFFFFC078))
                Text(rows.joinToString("\n"), fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 14.sp)
                val end = minOf(start!! + 255, a.lastIndex, b?.lastIndex ?: a.lastIndex)
                Text("Просмотр: 0x%06X–0x%06X".format(start, end), color = Color.LightGray, fontSize = 10.sp)
            }
        }
    }
}
