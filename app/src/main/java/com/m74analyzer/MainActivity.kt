package com.m74analyzer

import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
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
import java.security.MessageDigest
import java.util.zip.CRC32

private data class Firmware(val name: String, val bytes: ByteArray)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { M74App { uri -> readFirmware(uri) } }
    }

    private fun readFirmware(uri: Uri): Firmware? = try {
        val name = contentResolver.query(uri, null, null, null, null)?.use { c ->
            val i = c.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
            if (c.moveToFirst() && i >= 0) c.getString(i) else "firmware.bin"
        } ?: "firmware.bin"
        val bytes = contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: return null
        Firmware(name, bytes)
    } catch (_: Exception) { null }
}

@Composable
private fun M74App(load: (Uri) -> Firmware?) {
    var first by remember { mutableStateOf<Firmware?>(null) }
    var second by remember { mutableStateOf<Firmware?>(null) }
    var status by remember { mutableStateOf("Загрузите BIN-файл для начала анализа") }
    var showSecond by remember { mutableStateOf(false) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            val fw = load(uri)
            if (fw != null) {
                if (showSecond) second = fw else { first = fw; second = null }
                status = "Файл загружен: ${fw.name}"
            } else status = "Не удалось прочитать файл"
        }
    }
    val bg = Color(0xFF10151D)
    val panel = Color(0xFF1B2430)
    val accent = Color(0xFF35C7A1)
    MaterialTheme(colorScheme = darkColorScheme(primary = accent, background = bg, surface = panel)) {
        Column(Modifier.fillMaxSize().background(bg).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("M74 ANALYZER", color = accent, fontSize = 25.sp)
            Text("Анализатор BIN • версия 1.3", color = Color.LightGray)
            Card(colors = CardDefaults.cardColors(containerColor = panel)) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("ФАЙЛ ПРОШИВКИ", color = accent)
                    Text(first?.let { it.name } ?: "Не выбран")
                    Text(first?.let { "Размер: ${it.bytes.size} байт" } ?: "")
                    Button(onClick = { showSecond = false; picker.launch(arrayOf("*/*")) }) { Text("Открыть BIN") }
                }
            }
            if (first != null) {
                Card(colors = CardDefaults.cardColors(containerColor = panel)) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("КОНТРОЛЬНЫЕ ДАННЫЕ", color = accent)
                        Text("CRC32: ${crc32(first!!.bytes)}", fontFamily = FontFamily.Monospace)
                        Text("SHA-256: ${sha256(first!!.bytes)}", fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                    }
                }
                Card(colors = CardDefaults.cardColors(containerColor = panel)) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("HEX-ПРОСМОТР (первые 256 байт)", color = accent)
                        Text(hexDump(first!!.bytes), fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 15.sp)
                    }
                }
                Card(colors = CardDefaults.cardColors(containerColor = panel)) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("СТРУКТУРА ФАЙЛА", color = accent)
                        Text(structureReport(first!!.bytes), fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 16.sp)
                        Text("Это статистика содержимого блоков по 256 байт, а не карта калибровок. Для определения назначения нужны проверенные адреса и описание формата M74.", color = Color(0xFFFFC078), fontSize = 12.sp)
                    }
                }
                Card(colors = CardDefaults.cardColors(containerColor = panel)) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("ПОИСК ПОСЛЕДОВАТЕЛЬНОСТЕЙ 32-БИТНЫХ ЗНАЧЕНИЙ", color = accent)
                        Text(pointerSequenceReport(first!!.bytes), fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 16.sp)
                        Text("Поиск выявляет повторяющиеся арифметические последовательности в 32-битных словах. Это могут быть адреса, числа или машинные данные; назначение автоматически не определяется.", color = Color(0xFFFFC078), fontSize = 12.sp)
                    }
                }
                Card(colors = CardDefaults.cardColors(containerColor = panel)) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("СРАВНЕНИЕ ПРОШИВОК", color = accent)
                        Text(second?.let { it.name } ?: "Второй файл не выбран")
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(onClick = { showSecond = true; picker.launch(arrayOf("*/*")) }) { Text("Выбрать второй BIN") }
                            OutlinedButton(onClick = { second = null }) { Text("Сброс") }
                        }
                        if (second != null) {
                            val a = first!!.bytes; val b = second!!.bytes
                            val common = minOf(a.size, b.size)
                            val changed = (0 until common).count { a[it] != b[it] }
                            Text("Различающихся байт: $changed")
                            Text("Размеры: ${a.size} / ${b.size} байт")
                            Text("Разница длины: ${b.size - a.size} байт")
                            Text("Классификация изменений", color = accent)
                            val metadataOffsets = (0 until common).filter { a[it] != b[it] && it in 0x8A0A9..0x8A0E8 }
                            val otherOffsets = (0 until common).filter { a[it] != b[it] && it !in 0x8A0A9..0x8A0E8 }
                            Text("Идентификационная область (строки даты/версии): ${metadataOffsets.size} байт")
                            Text("Другие, пока не классифицированные области: ${otherOffsets.size} байт")
                            Text("Первая прошивка: ${extractFirmwareMarkers(a)}")
                            Text("Вторая прошивка: ${extractFirmwareMarkers(b)}")
                            Text("Неклассифицированные отличия нельзя автоматически считать изменениями калибровок. Нужна карта формата ЭБУ и дополнительная проверка.", color = Color(0xFFFFC078), fontSize = 12.sp)
                            Text("Первые отличия:")
                            val offsets = (0 until common).filter { a[it] != b[it] }.take(20)
                            Text(if (offsets.isEmpty()) "В общей части отличий нет" else offsets.joinToString("\n") { i ->
                                "%08X: %02X → %02X".format(i, a[i].toInt() and 255, b[i].toInt() and 255)
                            }, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                        }
                    }
                }
            }
            Text(status, color = Color.LightGray, fontSize = 12.sp)
            Text("Важно: программа пока только анализирует файлы. Она не определяет автоматически калибровки и не записывает прошивку в ЭБУ. Перед любыми изменениями сохраняйте оригинал.", color = Color(0xFFFFC078), fontSize = 12.sp)
        }
    }
}

private fun extractFirmwareMarkers(bytes: ByteArray): String {
    val text = bytes.toString(Charsets.ISO_8859_1)
    val date = Regex("\\d{2}-\\d{2}-\\d{4}").find(text)?.value ?: "дата не найдена"
    val id = Regex("I\\d{3}[A-Z]{2}\\d{2}").find(text)?.value ?: "ID не найден"
    return "$id • $date"
}

private fun crc32(bytes: ByteArray): String = CRC32().apply { update(bytes) }.value.toString(16).uppercase().padStart(8, '0')
private fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
private fun hexDump(bytes: ByteArray): String {
    if (bytes.isEmpty()) return "Файл пуст"
    return bytes.take(256).toList().chunked(16).mapIndexed { row, chunk ->
        val offset = row * 16
        val hex = chunk.joinToString(" ") { "%02X".format(it.toInt() and 255) }.padEnd(47)
        val ascii = chunk.joinToString("") { val v = it.toInt() and 255; if (v in 32..126) v.toChar().toString() else "." }
        "%08X  %s  %s".format(offset, hex, ascii)
    }.joinToString("\n")
}

private fun structureReport(bytes: ByteArray): String {
    if (bytes.isEmpty()) return "Файл пуст"
    val blockSize = 256
    val blocks = bytes.indices.step(blockSize).map { start ->
        val end = minOf(start + blockSize, bytes.size)
        val part = bytes.copyOfRange(start, end)
        val nonFill = part.count { (it.toInt() and 255) != 0 && (it.toInt() and 255) != 255 }
        val distinct = part.map { it.toInt() and 255 }.toSet().size
        val counts = IntArray(256)
        part.forEach { counts[it.toInt() and 255]++ }
        val entropy = counts.filter { it > 0 }.sumOf { count ->
            val p = count.toDouble() / part.size
            -p * (kotlin.math.ln(p) / kotlin.math.ln(2.0))
        }
        Triple(start, nonFill * 100 / part.size, Pair(distinct, entropy))
    }
    val nonEmpty = blocks.count { it.second > 10 }
    val varied = blocks.filter { it.second > 50 && it.third.first > 32 }
        .sortedByDescending { it.third.second }.take(8)
    val out = StringBuilder()
    out.append("Размер: ").append(bytes.size).append(" байт\n")
    out.append("Блоков по 256 байт: ").append(blocks.size).append("\n")
    out.append("Блоков с содержимым (>10%): ").append(nonEmpty).append("\n")
    out.append("Участки с разнообразными данными:\n")
    if (varied.isEmpty()) out.append("Не выделены статистическим фильтром")
    else varied.forEach { b ->
        out.append("%08X".format(b.first))
            .append("  заполнено ").append(b.second).append("%")
            .append("  уникальных ").append(b.third.first)
            .append("  энтропия ").append("%.2f".format(java.util.Locale.US, b.third.second))
            .append("\n")
    }
    return out.toString().trimEnd()
}

private fun pointerSequenceReport(bytes: ByteArray): String {
    if (bytes.size < 16) return "Недостаточно данных"
    data class Run(
        val offset: Int,
        val endOffset: Int,
        val bigEndian: Boolean,
        val step: Long,
        val count: Int,
        val first: Long
    )
    val runs = mutableListOf<Run>()

    // Проверяем только выровненные 32-битные слова: 0, 4, 8...
    for (big in listOf(true, false)) {
        var offset = 0
        while (offset + 16 <= bytes.size) {
            fun word(pos: Int): Long {
                var value = 0L
                for (j in 0..3) {
                    val index = if (big) pos + j else pos + 3 - j
                    value = (value shl 8) or (bytes[index].toLong() and 255L)
                }
                return value
            }
            val first = word(offset)
            val second = word(offset + 4)
            val step = second - first
            if (step <= 0L || step > 0x1000000L) {
                offset += 4
                continue
            }
            var count = 2
            var previous = second
            var pos = offset + 8
            while (pos + 4 <= bytes.size && count < 64) {
                val current = word(pos)
                if (current - previous != step) break
                count++
                previous = current
                pos += 4
            }
            if (count >= 4) {
                runs.add(Run(offset, offset + count * 4 - 1, big, step, count, first))
                offset += count * 4
            } else {
                offset += 4
            }
        }
    }

    // Группируем одинаковые диапазоны байтов, найденные в разных endian-порядках.
    val grouped = runs.groupBy { Pair(it.offset, it.endOffset) }
        .values
        .map { group -> group.sortedBy { it.step }.take(2) }
        .sortedWith(compareByDescending<List<Run>> { it.first().count }.thenBy { it.first().offset })
        .take(12)

    if (grouped.isEmpty()) return "Выровненные последовательности не найдены"
    val out = StringBuilder()
    grouped.forEach { group ->
        val sample = group.first()
        out.append("%08X-%08X  ".format(sample.offset, sample.endOffset))
            .append(sample.count).append(" слов; ")
        out.append(group.joinToString(" / ") { r ->
            (if (r.bigEndian) "BE" else "LE") + " шаг +%X первое %08X".format(r.step, r.first)
        })
        out.append("\nHEX: ")
        val previewEnd = minOf(sample.offset + 32, bytes.size)
        out.append((sample.offset until previewEnd).joinToString(" ") {
            "%02X".format(bytes[it].toInt() and 255)
        })
        out.append("\n")
    }
    return out.toString().trimEnd()
}
