package com.m74analyzer

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val trackedDifferenceOffsets = listOf(0x080AA2, 0x080AA3, 0x08A28A, 0x08A28C)

private fun trackedByte(bytes: ByteArray, offset: Int): String =
    if (offset in bytes.indices) "%02X".format(bytes[offset].toInt() and 0xFF) else "--"

private fun buildCrossFirmwareDifferenceReport(files: List<Firmware>): String = buildString {
    appendLine("M74 ANALYZER — ПОВТОРЯЕМОСТЬ ИЗМЕНЁННЫХ АДРЕСОВ")
    appendLine("Файлов в анализе: ${files.size}")
    appendLine("Проверяемые смещения: " + trackedDifferenceOffsets.joinToString { "0x%06X".format(it) })
    appendLine("Все адреса трактуются как смещения внутри BIN, а не как абсолютные адреса памяти ЭБУ.")
    appendLine()

    trackedDifferenceOffsets.forEach { offset ->
        val present = files.filter { offset in it.bytes.indices }
        val values = present.groupBy { it.bytes[offset].toInt() and 0xFF }
        appendLine("АДРЕС 0x%06X".format(offset))
        appendLine("Файлов с доступным байтом: ${present.size}/${files.size}; различных значений: ${values.size}")
        present.forEach { fw ->
            appendLine("  ${fw.name}: ${trackedByte(fw.bytes, offset)}")
        }
        appendLine("ГРУППИРОВКА ПО ЗНАЧЕНИЮ")
        values.entries.sortedByDescending { it.value.size }.forEach { (value, matches) ->
            appendLine("  %02X: %d файл(ов) — %s".format(value, matches.size, matches.joinToString { it.name }))
        }
        if (values.size == 1 && present.isNotEmpty()) {
            appendLine("Оценка: значение одинаково во всех доступных файлах.")
        } else if (values.size > 1) {
            appendLine("Оценка: байт меняется между версиями; назначение изменения не установлено.")
        } else {
            appendLine("Оценка: данных для вывода недостаточно.")
        }
        appendLine()
    }

    appendLine("КОНТЕКСТ ±8 БАЙТ")
    trackedDifferenceOffsets.forEach { offset ->
        appendLine("Смещение 0x%06X".format(offset))
        files.forEach { fw ->
            if (offset in fw.bytes.indices) {
                val start = (offset - 8).coerceAtLeast(0)
                val end = (offset + 9).coerceAtMost(fw.bytes.size)
                val hex = (start until end).joinToString(" ") { "%02X".format(fw.bytes[it].toInt() and 0xFF) }
                appendLine("  ${fw.name} [0x%06X..0x%06X]: %s".format(start, end - 1, hex))
            } else {
                appendLine("  ${fw.name}: смещение вне файла")
            }
        }
        appendLine()
    }

    appendLine("ОГРАНИЧЕНИЯ")
    appendLine("Совпадение или различие байта не доказывает, что он относится к калибровке, коду или контрольной сумме.")
    appendLine("Для проверки нужны исходные BIN всех сравниваемых версий и подтверждённая карта адресации.")
    appendLine("Отчёт только читает BIN; исходные файлы не изменяются и файл для записи в ЭБУ не создаётся.")
}

@Composable
internal fun CrossFirmwareDifferenceCard(files: List<Firmware>, panel: Color, accent: Color) {
    if (files.size < 2) return
    val report = remember(files) { buildCrossFirmwareDifferenceReport(files) }
    val context = androidx.compose.ui.platform.LocalContext.current
    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("ПОВТОРЯЕМОСТЬ ИЗМЕНЁННЫХ АДРЕСОВ", color = accent)
            Text("Сравнение четырёх нетекстовых смещений из пары I414DE07/I414DE06 между всеми файлами пакета.", color = Color.LightGray, fontSize = 11.sp)
            Text(report, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 14.sp)
            Button(onClick = {
                val intent = android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(android.content.Intent.EXTRA_SUBJECT, "M74 Analyzer — повторяемость изменённых адресов")
                    putExtra(android.content.Intent.EXTRA_TEXT, report)
                }
                context.startActivity(android.content.Intent.createChooser(intent, "Сохранить или отправить отчёт"))
            }) { Text("Экспортировать отчёт") }
            Text("Результат зависит от реально загруженного пакета BIN. Совпадение значений не подтверждает назначение данных.", color = Color(0xFFFFC078), fontSize = 10.sp)
        }
    }
}
