package com.m74analyzer

import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private fun contextDumpCrc32(bytes: ByteArray): String {
    val crc = java.util.zip.CRC32()
    crc.update(bytes)
    return "%08X".format(crc.value)
}

private data class DumpPoint(val label: String, val offset: Int)

private fun parseHexOffset(value: String): Int? =
    value.trim().removePrefix("0x").removePrefix("0X").toIntOrNull(16)

private fun buildC166SContextDump(files: List<Firmware>, points: List<DumpPoint>, radius: Int): String = buildString {
    appendLine("M74 ANALYZER — C166S V2: КОНТЕКСТ БАЙТОВ")
    appendLine("Режим: только чтение; дизассемблирование и изменение BIN не выполняются.")
    appendLine("Окно: ±0x%X байт от каждого указанного смещения.".format(radius))
    appendLine("Важно: BIN offset пока не объявляется CPU-адресом без подтверждения карты Flash.")
    appendLine()

    files.forEach { fw ->
        appendLine("============================================================")
        appendLine("ФАЙЛ: ${fw.name}")
        appendLine("Размер: 0x${fw.bytes.size.toString(16).uppercase()} (${fw.bytes.size} байт)")
        appendLine("CRC32: ${contextDumpCrc32(fw.bytes)}")
        points.forEach { point ->
            appendLine()
            appendLine("--- ${point.label}; центр BIN+0x%06X ---".format(point.offset))
            if (point.offset !in fw.bytes.indices) {
                appendLine("Смещение вне диапазона этого файла.")
            } else {
                val start = (point.offset - radius).coerceAtLeast(0)
                val endExclusive = (point.offset + radius + 1).coerceAtMost(fw.bytes.size)
                var pos = start
                while (pos < endExclusive) {
                    append("%06X: ".format(pos))
                    val lineEnd = minOf(pos + 16, endExclusive)
                    for (i in pos until lineEnd) {
                        append("%02X ".format(fw.bytes[i].toInt() and 0xFF))
                    }
                    appendLine()
                    pos = lineEnd
                }
                val from = (point.offset - 4).coerceAtLeast(start)
                val to = (point.offset + 8).coerceAtMost(endExclusive)
                append("Фрагмент вокруг центра: ")
                for (i in from until to) append("%02X ".format(fw.bytes[i].toInt() and 0xFF))
                appendLine()
            }
        }
        appendLine()
    }
    appendLine("ПРИМЕЧАНИЕ")
    appendLine("Совпадение байтов с кодом операции само по себе не доказывает границу инструкции.")
    appendLine("Для подтверждения CALLS/CALLA/JMPS/JMPA/PCALL нужна последовательная декодировка от достоверной точки входа.")
}

@Composable
internal fun C166SContextDumpCard(files: List<Firmware>, panel: Color, accent: Color) {
    val context = LocalContext.current
    var firstAddress by remember { mutableStateOf("01C9E8") }
    var secondAddress by remember { mutableStateOf("086486") }
    var targetAddress by remember { mutableStateOf("08A240") }
    var radiusText by remember { mutableStateOf("30") }
    var report by remember(files) { mutableStateOf<String?>(null) }

    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("КОНТЕКСТ БАЙТОВ C166S V2", color = accent)
            Text(
                "Выгружает точные HEX-окна вокруг найденных мест во всех загруженных BIN. Это подготовка к ручной проверке границ инструкций, а не готовый дизассемблер.",
                color = Color.LightGray,
                fontSize = 12.sp
            )
            Text("Загружено BIN: ${files.size}")
            OutlinedTextField(
                value = firstAddress,
                onValueChange = { firstAddress = it.filter { c -> c.isDigit() || c in "abcdefABCDEFxX" }.take(8) },
                label = { Text("Кандидат CALLS, HEX offset") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = secondAddress,
                onValueChange = { secondAddress = it.filter { c -> c.isDigit() || c in "abcdefABCDEFxX" }.take(8) },
                label = { Text("Второе совпадение, HEX offset") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = targetAddress,
                onValueChange = { targetAddress = it.filter { c -> c.isDigit() || c in "abcdefABCDEFxX" }.take(8) },
                label = { Text("Исследуемая область, HEX offset") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = radiusText,
                onValueChange = { radiusText = it.filter { c -> c.isDigit() || c in "abcdefABCDEFxX" }.take(4) },
                label = { Text("Радиус окна, HEX (например 30)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Button(
                enabled = files.isNotEmpty(),
                onClick = {
                    val a = parseHexOffset(firstAddress)
                    val b = parseHexOffset(secondAddress)
                    val t = parseHexOffset(targetAddress)
                    val r = parseHexOffset(radiusText)
                    report = if (a == null || b == null || t == null || r == null || r !in 8..0x200) {
                        "Проверь HEX-адреса и радиус (от 08 до 200)."
                    } else {
                        buildC166SContextDump(
                            files,
                            listOf(
                                DumpPoint("Кандидат CALLS (начало инструкции)", a),
                                DumpPoint("Второе адресное совпадение (проверить начало)", b),
                                DumpPoint("Начало исследуемой области", t)
                            ),
                            r
                        )
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text("Сформировать HEX-контекст") }

            report?.let { output ->
                Text(output, fontFamily = FontFamily.Monospace, fontSize = 9.sp, lineHeight = 12.sp)
                Button(
                    onClick = {
                        val intent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "M74 Analyzer — C166S V2 HEX-контекст")
                            putExtra(Intent.EXTRA_TEXT, output)
                        }
                        context.startActivity(Intent.createChooser(intent, "Отправить HEX-отчёт"))
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Экспортировать HEX-отчёт") }
            }
            Text(
                "Исходные BIN не меняются. Отчёт содержит сырые байты с адресами; интерпретация будет отдельным этапом.",
                color = Color(0xFFFFC078),
                fontSize = 11.sp
            )
        }
    }
}
