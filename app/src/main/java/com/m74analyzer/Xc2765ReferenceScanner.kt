package com.m74analyzer

import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val XC2765_FLASH_BASE = 0xC00000
private const val TARGET_START = 0x08A240
private const val TARGET_END = 0x08A2CF

private data class LiteralAddressHit(
    val sourceOffset: Int,
    val targetOffset: Int,
    val width: Int,
    val endian: String
)

private fun findXc2765LiteralAddressHits(bytes: ByteArray): List<LiteralAddressHit> {
    if (bytes.size < TARGET_END + 1) return emptyList()

    // The full 832-KiB M74 flash image is assumed to start at XC2765X address C0'0000.
    // These are literal byte-pattern matches, not decoded C166/XC16 instructions.
    val targets = HashMap<Long, Int>()
    for (fileOffset in TARGET_START..TARGET_END) {
        targets[(XC2765_FLASH_BASE + fileOffset).toLong()] = fileOffset
    }

    val hits = ArrayList<LiteralAddressHit>()
    val excludedStart = TARGET_START
    val excludedEnd = TARGET_END

    for (pos in bytes.indices) {
        if (pos in excludedStart..excludedEnd) continue

        if (pos + 3 <= bytes.size) {
            val a = bytes[pos].toLong() and 0xFF
            val b = bytes[pos + 1].toLong() and 0xFF
            val c = bytes[pos + 2].toLong() and 0xFF
            val little24 = a or (b shl 8) or (c shl 16)
            val big24 = (a shl 16) or (b shl 8) or c
            targets[little24]?.let { hits.add(LiteralAddressHit(pos, it, 3, "24-bit LE")) }
            targets[big24]?.let { hits.add(LiteralAddressHit(pos, it, 3, "24-bit BE")) }
        }

        if (pos + 4 <= bytes.size) {
            val a = bytes[pos].toLong() and 0xFF
            val b = bytes[pos + 1].toLong() and 0xFF
            val c = bytes[pos + 2].toLong() and 0xFF
            val d = bytes[pos + 3].toLong() and 0xFF
            val little32 = a or (b shl 8) or (c shl 16) or (d shl 24)
            val big32 = (a shl 24) or (b shl 16) or (c shl 8) or d
            targets[little32]?.let { hits.add(LiteralAddressHit(pos, it, 4, "32-bit LE")) }
            targets[big32]?.let { hits.add(LiteralAddressHit(pos, it, 4, "32-bit BE")) }
        }
    }
    return hits.distinctBy { "${it.sourceOffset}:${it.targetOffset}:${it.width}:${it.endian}" }
        .sortedWith(compareBy<LiteralAddressHit> { it.sourceOffset }.thenBy { it.width })
}

private fun xc2765ReferenceReport(files: List<Firmware>, hitsByFile: Map<String, List<LiteralAddressHit>>): String = buildString {
    appendLine("M74 ANALYZER — ПОИСК ЛИТЕРАЛЬНЫХ ССЫЛОК XC2765X")
    appendLine("Целевая область BIN: 0x%06X–0x%06X".format(TARGET_START, TARGET_END))
    appendLine("Проверяемое отображение: адрес Flash = 0xC00000 + смещение BIN.")
    appendLine("Процессор M74: Infineon XC2765X / семейство XC2000, ядро C166S V2.")
    appendLine("Это поиск байтовых представлений адресов, а не дизассемблирование инструкций.")
    appendLine()

    for (file in files) {
        val hits = hitsByFile[file.name].orEmpty()
        appendLine("${file.name} • размер ${file.bytes.size} байт • совпадений: ${hits.size}")
        if (file.bytes.size != 0xC0000 && file.bytes.size != 0xD0000) {
            appendLine("  ПРЕДУПРЕЖДЕНИЕ: размер не равен 0xD0000; отображение C00000 + offset требует проверки.")
        }
        if (hits.isEmpty()) {
            appendLine("  Литеральные представления адресов в проверенных форматах не найдены.")
        } else {
            hits.take(80).forEach { hit ->
                val cpuAddress = XC2765_FLASH_BASE + hit.targetOffset
                appendLine(
                    "  BIN+0x%06X → BIN+0x%06X (CPU 0x%06X), %s".format(
                        hit.sourceOffset, hit.targetOffset, cpuAddress, hit.endian
                    )
                )
            }
            if (hits.size > 80) appendLine("  ... показано 80 из ${hits.size}")
            val targetCount = hits.map { it.targetOffset }.distinct().size
            appendLine("  Разных адресов назначения: $targetCount")
        }
        appendLine()
    }

    appendLine("КАК ЧИТАТЬ РЕЗУЛЬТАТ")
    appendLine("Совпадение может быть адресной константой, частью инструкции, таблицей данных или случайной последовательностью.")
    appendLine("Отсутствие совпадений не исключает ссылку: адрес может формироваться из частей, через регистры или относительную адресацию.")
    appendLine("Следующий уровень проверки — декодирование инструкций C166S V2 с правильной точкой входа и границами кода.")
    appendLine("BIN не изменяются. Калибровочные значения и файл для записи не создаются.")
}

@Composable
internal fun Xc2765ReferenceScanCard(files: List<Firmware>, panel: Color, accent: Color) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var report by remember(files) { mutableStateOf<String?>(null) }
    var scanning by remember(files) { mutableStateOf(false) }

    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("ПОИСК ССЫЛОК НА СТРУКТУРЫ (XC2765X)", color = accent)
            Text(
                "Ищет в загруженных BIN буквальные представления адресов области 0x08A240–0x08A2CF с учётом базового адреса Flash.",
                color = Color.LightGray,
                fontSize = 12.sp
            )
            Text("Загружено прошивок: ${files.size}")
            Button(
                enabled = files.isNotEmpty() && !scanning,
                onClick = {
                    scanning = true
                    report = "Идёт поиск адресных совпадений…"
                    scope.launch {
                        try {
                            val result = withContext(Dispatchers.Default) {
                                val map = files.associate { it.name to findXc2765LiteralAddressHits(it.bytes) }
                                xc2765ReferenceReport(files, map)
                            }
                            report = result
                        } catch (cancelled: CancellationException) {
                            throw cancelled
                        } catch (error: Exception) {
                            report = "АНАЛИЗ НЕ ЗАВЕРШЁН\nПричина: ${error::class.java.simpleName}: ${error.message ?: "нет подробностей"}\nBIN не изменены."
                        } finally {
                            scanning = false
                        }
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text(if (scanning) "Поиск…" else "Найти адресные совпадения") }

            report?.let { output ->
                Text(output, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 14.sp)
                OutlinedButton(
                    onClick = {
                        val intent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "M74 Analyzer — поиск ссылок XC2765X")
                            putExtra(Intent.EXTRA_TEXT, output)
                        }
                        context.startActivity(Intent.createChooser(intent, "Экспортировать отчёт"))
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Экспортировать отчёт") }
            }
            Text(
                "Важно: совпадение адреса не является доказанной ссылкой из кода. Для подтверждения требуется декодирование инструкций C166S V2.",
                color = Color(0xFFFFC078),
                fontSize = 11.sp
            )
        }
    }
}
