package com.m74analyzer

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private data class DifferenceRun(val start: Int, val endExclusive: Int) {
    val length: Int get() = endExclusive - start
}

private fun findDifferenceRuns(a: ByteArray, b: ByteArray): List<DifferenceRun> {
    val common = minOf(a.size, b.size)
    val result = mutableListOf<DifferenceRun>()
    var pos = 0
    while (pos < common) {
        if (a[pos] == b[pos]) {
            pos++
            continue
        }
        val start = pos
        while (pos < common && a[pos] != b[pos]) pos++
        result += DifferenceRun(start, pos)
    }
    return result
}

private fun byteHex(value: Byte): String = "%02X".format(value.toInt() and 0xFF)

private fun asciiContext(bytes: ByteArray, center: Int, radius: Int = 12): String {
    val start = (center - radius).coerceAtLeast(0)
    val end = (center + radius + 1).coerceAtMost(bytes.size)
    return (start until end).joinToString("") { index ->
        val value = bytes[index].toInt() and 0xFF
        if (value in 32..126) value.toChar().toString() else "."
    }
}

private fun buildDifferenceRegionReport(first: Firmware, second: Firmware): String {
    val a = first.bytes
    val b = second.bytes
    val common = minOf(a.size, b.size)
    val runs = findDifferenceRuns(a, b)
    val changed = runs.sumOf { it.length }
    val blockSize = 0x1000
    val blockCounts = linkedMapOf<Int, Int>()
    for (run in runs) {
        var pos = run.start
        while (pos < run.endExclusive) {
            val block = (pos / blockSize) * blockSize
            val blockEnd = minOf(block + blockSize, common)
            val portionEnd = minOf(run.endExclusive, blockEnd)
            blockCounts[block] = (blockCounts[block] ?: 0) + (portionEnd - pos)
            pos = portionEnd
        }
    }

    return buildString {
        appendLine("M74 ANALYZER — АНАЛИЗ ОБЛАСТЕЙ РАЗЛИЧИЙ")
        appendLine("Первый BIN: ${first.name} (${a.size} байт)")
        appendLine("Второй BIN: ${second.name} (${b.size} байт)")
        appendLine("Общая область: $common байт; различий: $changed; совпало: ${common - changed}")
        appendLine("Разница размеров: ${b.size - a.size} байт")
        appendLine("Непрерывных блоков отличий: ${runs.size}")
        appendLine()
        appendLine("РАСПРЕДЕЛЕНИЕ ПО ОБЛАСТЯМ (блоки по 0x1000 байт)")
        if (blockCounts.isEmpty()) appendLine("Изменений в общей области нет")
        blockCounts.entries.sortedByDescending { it.value }.take(24).forEach { (start, count) ->
            val end = minOf(start + blockSize, common) - 1
            appendLine("0x%06X–0x%06X: %d байт".format(start, end, count))
        }
        appendLine()
        appendLine("САМЫЕ КРУПНЫЕ НЕПРЕРЫВНЫЕ БЛОКИ")
        if (runs.isEmpty()) appendLine("Различий нет")
        runs.sortedWith(compareByDescending<DifferenceRun> { it.length }.thenBy { it.start })
            .take(40).forEach { run ->
                appendLine("0x%06X–0x%06X  длина %d".format(run.start, run.endExclusive - 1, run.length))
                val previewEnd = minOf(run.endExclusive, run.start + 16)
                for (pos in run.start until previewEnd) {
                    appendLine("  0x%06X  %s → %s".format(pos, byteHex(a[pos]), byteHex(b[pos])))
                }
                if (run.length > 16) appendLine("  ... ещё ${run.length - 16} байт")
                appendLine("  ASCII A: ${asciiContext(a, run.start)}")
                appendLine("  ASCII B: ${asciiContext(b, run.start)}")
            }
        if (runs.size > 40) appendLine("Показаны 40 крупнейших блоков из ${runs.size}.")
        appendLine()
        appendLine("ПРИМЕЧАНИЕ")
        appendLine("Блоки и HEX-значения показывают только расположение изменений.")
        appendLine("Они не доказывают, что изменённый участок является топливной или иной калибровочной картой.")
        appendLine("Для определения назначения нужны подтверждённые адреса, оси, масштаб, единицы и документация ПО.")
        appendLine("Исходные BIN не изменяются; файл для записи в ЭБУ не создаётся.")
    }
}

@Composable
internal fun DifferenceRegionCard(files: List<Firmware>, panel: Color, accent: Color) {
    if (files.size < 2) return
    var firstIndex by remember(files) { mutableIntStateOf(0) }
    var secondIndex by remember(files) { mutableIntStateOf(1) }
    var firstMenu by remember { mutableStateOf(false) }
    var secondMenu by remember { mutableStateOf(false) }
    val safeFirst = firstIndex.coerceIn(files.indices)
    val safeSecond = secondIndex.coerceIn(files.indices)
    val first = files[safeFirst]
    val second = files[safeSecond]
    val report = remember(first, second) {
        if (safeFirst == safeSecond) "Выбери два разных BIN-файла."
        else buildDifferenceRegionReport(first, second)
    }
    var expanded by remember(files, firstIndex, secondIndex) { mutableStateOf(true) }
    val context = androidx.compose.ui.platform.LocalContext.current

    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("АНАЛИЗ ОБЛАСТЕЙ РАЗЛИЧИЙ", color = accent)
            Text("Выбери любую пару из загруженного пакета. Адреса указаны как смещения внутри BIN.", color = Color.LightGray, fontSize = 11.sp)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Column(Modifier.weight(1f)) {
                    OutlinedButton(onClick = { firstMenu = true }, modifier = Modifier.fillMaxWidth()) {
                        Text("Первый: ${first.name}", fontSize = 10.sp)
                    }
                    DropdownMenu(expanded = firstMenu, onDismissRequest = { firstMenu = false }) {
                        files.forEachIndexed { index, file ->
                            DropdownMenuItem(text = { Text(file.name) }, onClick = {
                                firstIndex = index
                                if (index == secondIndex && files.size > 1) secondIndex = (index + 1) % files.size
                                firstMenu = false
                            })
                        }
                    }
                }
                Column(Modifier.weight(1f)) {
                    OutlinedButton(onClick = { secondMenu = true }, modifier = Modifier.fillMaxWidth()) {
                        Text("Второй: ${second.name}", fontSize = 10.sp)
                    }
                    DropdownMenu(expanded = secondMenu, onDismissRequest = { secondMenu = false }) {
                        files.forEachIndexed { index, file ->
                            DropdownMenuItem(text = { Text(file.name) }, onClick = {
                                secondIndex = index
                                if (index == firstIndex && files.size > 1) firstIndex = (index + 1) % files.size
                                secondMenu = false
                            })
                        }
                    }
                }
            }
            Text("Сравниваются: ${first.name} ↔ ${second.name}", color = accent, fontSize = 12.sp)
            OutlinedButton(onClick = { expanded = !expanded }) {
                Text(if (expanded) "Скрыть подробный отчёт" else "Показать подробный отчёт")
            }
            if (expanded) {
                Text(report, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 14.sp)
                Button(onClick = {
                    val intent = android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(android.content.Intent.EXTRA_SUBJECT, "M74 Analyzer — анализ областей различий")
                        putExtra(android.content.Intent.EXTRA_TEXT, report)
                    }
                    context.startActivity(android.content.Intent.createChooser(intent, "Сохранить или отправить отчёт"))
                }) { Text("Экспортировать отчёт") }
            }
            Text("Анализ только читает BIN и не меняет исходные данные.", color = Color(0xFFFFC078), fontSize = 10.sp)
        }
    }
}
