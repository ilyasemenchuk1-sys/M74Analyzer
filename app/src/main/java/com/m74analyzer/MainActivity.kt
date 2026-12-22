package com.m74analyzer

import android.net.Uri
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.security.MessageDigest
import java.util.zip.CRC32

internal data class Firmware(val name: String, val bytes: ByteArray)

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
    val context = androidx.compose.ui.platform.LocalContext.current
    var first by remember { mutableStateOf<Firmware?>(null) }
    var second by remember { mutableStateOf<Firmware?>(null) }
    var batch by remember { mutableStateOf<List<Firmware>>(emptyList()) }
    var status by remember { mutableStateOf("Загрузите BIN-файл для начала анализа") }
    var showSecond by remember { mutableStateOf(false) }
    var showAdvanced by remember { mutableStateOf(false) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            val fw = load(uri)
            if (fw != null) {
                if (showSecond) second = fw else { first = fw; second = null }
                status = "Файл загружен: ${fw.name}"
            } else status = "Не удалось прочитать файл"
        }
    }
    val multiPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        val loaded = uris.mapNotNull { load(it) }
        if (loaded.isNotEmpty()) {
            batch = (batch + loaded).distinctBy { it.name + ":" + it.bytes.size + ":" + crc32(it.bytes) }
            status = "Добавлено файлов: ${loaded.size}; всего в пакете: ${batch.size}"
        } else if (uris.isNotEmpty()) status = "Не удалось прочитать выбранные файлы"
    }
    val bg = Color(0xFF10151D)
    val panel = Color(0xFF1B2430)
    val accent = Color(0xFF35C7A1)
    MaterialTheme(colorScheme = darkColorScheme(primary = accent, background = bg, surface = panel)) {
        Column(Modifier.fillMaxSize().background(bg).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("M74 ANALYZER", color = accent, fontSize = 25.sp)
            Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("ОБНОВЛЕНИЕ ПРОГРАММЫ", color = accent)
                    Text("Проверить новые сборки M74 Analyzer и открыть страницу загрузки APK.", color = Color.LightGray, fontSize = 12.sp)
                    Button(
                        onClick = {
                            val updateIntent = Intent(
                                Intent.ACTION_VIEW,
                                Uri.parse("https://github.com/ilyasemenchuk1-sys/M74Analyzer/actions")
                            )
                            context.startActivity(updateIntent)
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Проверить обновления")
                    }
                    Text("Для скачивания сборки потребуется вход в GitHub и доступ к репозиторию.", color = Color(0xFFFFC078), fontSize = 11.sp)
                }
            }
            ElmDiagnostics()
            Text("Анализатор прошивок M74", color = Color.LightGray)
            BatchFirmwareCard(batch, panel, accent, onPick = { multiPicker.launch(arrayOf("*/*")) }, onClear = { batch = emptyList() })
            DifferenceRegionCard(batch, panel, accent)
            CrossFirmwareDifferenceCard(batch, panel, accent)
            ExactMatrixMatchCard(batch, panel, accent)
            CrossFirmwareMatrixMatcherCard(batch, panel, accent)
            FirmwareRegionMergerCard(batch, panel, accent)
            CrossFirmwareStructuredCard(batch, panel, accent)
            AxisDetectorCard(batch, panel, accent)
            AxisMatrixLinkCard(batch, panel, accent)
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
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("СРАВНЕНИЕ", color = accent)
                        Text(second?.let { it.name } ?: "Второй BIN не выбран")
                        Button(onClick = { showSecond = true; picker.launch(arrayOf("*/*")) }) {
                            Text(if (second == null) "Выбрать второй BIN" else "Заменить второй BIN")
                        }
                        if (second != null) {
                            val a = first!!.bytes
                            val b = second!!.bytes
                            val common = minOf(a.size, b.size)
                            val changed = (0 until common).count { a[it] != b[it] }
                            Text("Различающихся байт: $changed", color = if (changed == 0 && a.size == b.size) accent else Color(0xFFFFC078))
                            Text("Размер файлов: ${a.size} / ${b.size} байт", color = Color.LightGray, fontSize = 12.sp)
                            OutlinedButton(onClick = { second = null }) { Text("Убрать второй файл") }
                        }
                    }
                }
                CalibrationRelationCard(first!!.bytes, first!!.name, second?.bytes, second?.name, panel, accent)
                ContextWindowCard(first!!, second, panel, accent)
                OutlinedButton(onClick = { showAdvanced = !showAdvanced }, modifier = Modifier.fillMaxWidth()) {
                    Text(if (showAdvanced) "Скрыть подробный анализ ▲" else "Подробный анализ ▼")
                }
                if (showAdvanced) {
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
                FirmwareIdentityCard(first!!.bytes, panel, accent)
                CalibrationCandidateCard(first!!.bytes, panel, accent, second?.bytes, second?.name)
                StructuralPatternCard(first!!.bytes, second?.bytes, panel, accent)
                StructuredRegionCard(first!!.bytes, second?.bytes, panel, accent)
                RawDataViewer(first!!.bytes, panel, accent)
                FirmwareEditor(first!!.bytes, panel, accent)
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
                        Text("ПОВТОРЯЮЩИЕСЯ ШАБЛОНЫ", color = accent)
                        Text(repeatingPatternReport(first!!.bytes), fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 16.sp)
                        Text("Повтор шаблона показывает регулярность байтов, но сам по себе не доказывает наличие таблицы калибровок или указателей.", color = Color(0xFFFFC078), fontSize = 12.sp)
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
                            Text("ГРУППЫ ОТЛИЧИЙ", color = accent)
                            Text(differenceRangesReport(a, b), fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 16.sp)
                            Button(onClick = {
                                val report = buildComparisonReport(first!!, second!!)
                                val intent = Intent(Intent.ACTION_SEND).apply {
                                    type = "text/plain"
                                    putExtra(Intent.EXTRA_SUBJECT, "M74 Analyzer — сравнение прошивок")
                                    putExtra(Intent.EXTRA_TEXT, report)
                                }
                                context.startActivity(Intent.createChooser(intent, "Сохранить или отправить отчёт"))
                            }) { Text("Экспортировать отчёт") }
                        }
                    }
                }
                }
            }
            Text(status, color = Color.LightGray, fontSize = 12.sp)
            Text("Важно: программа пока только анализирует файлы. Она не определяет автоматически калибровки и не записывает прошивку в ЭБУ. Перед любыми изменениями сохраняйте оригинал.", color = Color(0xFFFFC078), fontSize = 12.sp)
        }
    }
}

@Composable
private fun RawDataViewer(bytes: ByteArray, panel: Color, accent: Color) {
    var offsetText by remember { mutableStateOf("0") }
    var width by remember { mutableIntStateOf(1) }
    var littleEndian by remember { mutableStateOf(true) }
    var signed by remember { mutableStateOf(false) }
    val start = offsetText.trim().removePrefix("0x").removePrefix("0X").toLongOrNull(16)
        ?.takeIf { it >= 0L && it < bytes.size }?.toInt()
    val values = remember(bytes, start, width, littleEndian, signed) {
        if (start == null) emptyList() else (0 until 32).mapNotNull { n ->
            val pos = start + n * width
            if (pos + width > bytes.size) null else {
                var raw = 0L
                for (j in 0 until width) {
                    val index = if (littleEndian) pos + width - 1 - j else pos + j
                    raw = (raw shl 8) or (bytes[index].toLong() and 255L)
                }
                val value = if (signed) {
                    val bits = width * 8
                    if ((raw and (1L shl (bits - 1))) != 0L) raw - (1L shl bits) else raw
                } else raw
                value
            }
        }
    }
    Card(colors = CardDefaults.cardColors(containerColor = panel)) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("РУЧНОЙ ПРОСМОТР ДАННЫХ", color = accent)
            Text("Укажи смещение в HEX. Это просмотр сырых чисел, не распознанная карта ЭБУ.", color = Color(0xFFFFC078), fontSize = 12.sp)
            OutlinedTextField(
                value = offsetText,
                onValueChange = { offsetText = it.filter { ch -> ch.isDigit() || ch in "abcdefABCDEFxX" }.take(8) },
                label = { Text("Смещение HEX, например 8A000") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(1, 2, 4).forEach { size ->
                    if (width == size) Button(onClick = { width = size }) { Text("$size байт") }
                    else OutlinedButton(onClick = { width = size }) { Text("$size байт") }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedButton(onClick = { littleEndian = !littleEndian }) { Text(if (littleEndian) "LE" else "BE") }
                OutlinedButton(onClick = { signed = !signed }) { Text(if (signed) "Со знаком" else "Без знака") }
            }
            if (start == null) {
                Text("Введи корректное смещение внутри файла (0–${(bytes.size - 1).coerceAtLeast(0).toString(16).uppercase()}).")
            } else {
                Text("Диапазон: %08X–%08X".format(start, (start + values.size * width - 1).coerceAtMost(bytes.lastIndex)), fontFamily = FontFamily.Monospace)
                Text(values.mapIndexed { i, v -> "%02d  %08X  %d".format(i, start + i * width, v) }.joinToString("\n"), fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 15.sp)
                if (values.size > 1) {
                    val minV = values.minOrNull()!!.toDouble()
                    val maxV = values.maxOrNull()!!.toDouble()
                    val span = (maxV - minV).takeIf { it > 0.0 } ?: 1.0
                    Canvas(Modifier.fillMaxWidth().height(120.dp)) {
                        val points = values.mapIndexed { i, v ->
                            Offset(
                                x = if (values.size == 1) 0f else i.toFloat() / (values.size - 1) * size.width,
                                y = size.height - ((v.toDouble() - minV) / span * size.height).toFloat()
                            )
                        }
                        points.zipWithNext().forEach { (a, b) ->
                            drawLine(accent, a, b, strokeWidth = 3f)
                        }
                        points.forEach { drawCircle(accent, radius = 3f, center = it) }
                    }
                    Text("График 32 значений • min $minV • max $maxV", fontSize = 11.sp, color = Color.LightGray)
                }
            }
        }
    }
}

private fun buildComparisonReport(first: Firmware, second: Firmware): String {
    val a = first.bytes
    val b = second.bytes
    val common = minOf(a.size, b.size)
    val changed = (0 until common).count { a[it] != b[it] }
    return buildString {
        appendLine("M74 ANALYZER — ОТЧЁТ СРАВНЕНИЯ")
        appendLine("Первый файл: ${first.name}")
        appendLine("Размер: ${a.size} байт")
        appendLine("CRC32: ${crc32(a)}")
        appendLine("SHA-256: ${sha256(a)}")
        appendLine()
        appendLine("Второй файл: ${second.name}")
        appendLine("Размер: ${b.size} байт")
        appendLine("CRC32: ${crc32(b)}")
        appendLine("SHA-256: ${sha256(b)}")
        appendLine()
        appendLine("Общая длина: $common байт")
        appendLine("Различающихся байт: $changed")
        appendLine("Разница длины: ${b.size - a.size} байт")
        appendLine("Маркеры первого: ${extractFirmwareMarkers(a)}")
        appendLine("Маркеры второго: ${extractFirmwareMarkers(b)}")
        appendLine()
        appendLine("ГРУППЫ ОТЛИЧИЙ")
        appendLine(differenceRangesReport(a, b))
        appendLine()
        appendLine("ПРИМЕЧАНИЕ: отличия не классифицированы как калибровки. Назначение адресов требует проверенной карты формата.")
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
    data class Run(val start: Int, val end: Int, val be: Boolean, val step: Long, val count: Int, val first: Long)
    data class Region(val start: Int, val end: Int, val runs: List<Run>)
    val runs = mutableListOf<Run>()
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
            if (step <= 0L || step > 0x1000000L) { offset += 4; continue }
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
            } else offset += 4
        }
    }
    val merged = mutableListOf<Region>()
    for (run in runs.sortedBy { it.start }) {
        val last = merged.lastOrNull()
        if (last != null && run.start <= last.end) {
            merged[merged.lastIndex] = Region(last.start, maxOf(last.end, run.end), last.runs + run)
        } else merged.add(Region(run.start, run.end, listOf(run)))
    }
    if (merged.isEmpty()) return "Выровненные последовательности не найдены"
    val out = StringBuilder()
    merged.sortedByDescending { it.end - it.start }.take(10).forEach { region ->
        val interpretations = region.runs.distinctBy { "${it.be}:${it.step}:${it.count}" }
            .take(4).joinToString(" / ") { r ->
                (if (r.be) "BE" else "LE") + " шаг +%X (%d слов)".format(r.step, r.count)
            }
        out.append("%08X-%08X  ".format(region.start, region.end))
            .append("${(region.end - region.start + 1) / 4} слов\n")
            .append(interpretations)
            .append("\nHEX всего участка:\n")
        var pos = region.start
        while (pos <= region.end) {
            val end = minOf(pos + 16, region.end + 1)
            out.append("%08X  ".format(pos))
            out.append((pos until end).joinToString(" ") { "%02X".format(bytes[it].toInt() and 255) })
            out.append("\n")
            pos = end
        }
        out.append("Назначение не подтверждено: возможны адреса, данные или код.\n\n")
    }
    return out.toString().trimEnd()
}

private fun repeatingPatternReport(bytes: ByteArray): String {
    if (bytes.size < 32) return "Недостаточно данных"
    data class Pattern(val period: Int, val start: Int, val end: Int, val repeats: Int, val sample: String)
    val found = mutableListOf<Pattern>()
    for (period in 2..16) {
        var pos = 0
        while (pos + period * 8 <= bytes.size) {
            val distinct = (0 until period).map { bytes[pos + it] }.toSet().size
            if (distinct < 2) { pos++; continue }
            var repeats = 1
            while (pos + (repeats + 1) * period <= bytes.size && repeats < 128) {
                var same = true
                for (j in 0 until period) {
                    if (bytes[pos + j] != bytes[pos + repeats * period + j]) { same = false; break }
                }
                if (!same) break
                repeats++
            }
            if (repeats >= 8) {
                val sample = (0 until period).joinToString(" ") { "%02X".format(bytes[pos + it].toInt() and 255) }
                found.add(Pattern(period, pos, pos + repeats * period - 1, repeats, sample))
                pos += repeats * period
            } else pos++
        }
    }
    val unique = found.distinctBy { "${it.period}:${it.start}:${it.end}" }
        .sortedWith(compareByDescending<Pattern> { it.repeats * it.period }.thenBy { it.start })
        .take(8)
    if (unique.isEmpty()) return "Длинные повторяющиеся шаблоны не найдены"
    return unique.joinToString("\n") { p ->
        "%08X-%08X  период %d байт  повторов %d  шаблон %s".format(
            p.start, p.end, p.period, p.repeats, p.sample
        )
    }
}

private fun differenceRangesReport(a: ByteArray, b: ByteArray): String {
    val common = minOf(a.size, b.size)
    val ranges = mutableListOf<Pair<Int, Int>>()
    var i = 0
    while (i < common) {
        if (a[i] == b[i]) {
            i++
            continue
        }
        val start = i
        while (i < common && a[i] != b[i]) i++
        ranges.add(Pair(start, i - 1))
    }
    if (ranges.isEmpty() && a.size == b.size) return "Различий нет"
    val out = StringBuilder()
    ranges.take(20).forEach { range ->
        val count = range.second - range.first + 1
        out.append("%08X-%08X  байт: %d\n".format(range.first, range.second, count))
        val previewEnd = minOf(range.second + 1, range.first + 8)
        for (pos in range.first until previewEnd) {
            out.append("%08X  %02X -> %02X\n".format(
                pos, a[pos].toInt() and 255, b[pos].toInt() and 255
            ))
        }
        if (count > 8) out.append("... ещё ").append(count - 8).append(" байт\n")
    }
    if (ranges.size > 20) out.append("Показаны первые 20 групп из ").append(ranges.size).append("\n")
    if (a.size != b.size) out.append("Хвост отличается по длине: ").append(a.size).append(" / ").append(b.size).append(" байт\n")
    return out.toString().trimEnd()
}


@Composable
private fun BatchFirmwareCard(files: List<Firmware>, panel: Color, accent: Color, onPick: () -> Unit, onClear: () -> Unit) {
    var report by remember(files) { mutableStateOf<String?>(null) }
    val context = androidx.compose.ui.platform.LocalContext.current
    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("ПАКЕТНЫЙ АНАЛИЗ ПРОШИВОК", color = accent)
            Text("Выбери сразу несколько BIN. Приложение сравнит каждую пару.", color = Color.LightGray, fontSize = 12.sp)
            Button(onClick = onPick) { Text("Загрузить несколько BIN") }
            if (files.isEmpty()) Text("Файлы не добавлены.", color = Color.LightGray)
            else {
                val pairCount = files.size * (files.size - 1) / 2
                Text("Файлов: ${files.size} • сравнений: $pairCount", color = accent)
                files.forEachIndexed { i, fw ->
                    Text("#${i + 1} ${fw.name} • ${fw.bytes.size} байт • CRC32 ${crc32(fw.bytes)}", fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { report = buildBatchReport(files) }) { Text("Сравнить весь пакет") }
                    OutlinedButton(onClick = { report = null }) { Text("Очистить отчёт") }
                    OutlinedButton(onClick = { report = null; onClear() }) { Text("Очистить список") }
                }
                report?.let { output ->
                    Text(output, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 14.sp)
                    Button(onClick = {
                        val intent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "M74 Analyzer — пакетный анализ BIN")
                            putExtra(Intent.EXTRA_TEXT, output)
                        }
                        context.startActivity(Intent.createChooser(intent, "Экспортировать отчёт"))
                    }) { Text("Экспортировать отчёт") }
                }
            }
            Text("Сравнение байтов не определяет назначение калибровок. Исходные BIN не изменяются.", color = Color(0xFFFFC078), fontSize = 10.sp)
        }
    }
}

private fun buildBatchReport(files: List<Firmware>): String = buildString {
    appendLine("M74 ANALYZER — ПАКЕТНЫЙ АНАЛИЗ")
    val pairCount = files.size * (files.size - 1) / 2
    appendLine("Файлов: ${files.size}; попарных сравнений: $pairCount")
    files.forEachIndexed { i, fw ->
        appendLine()
        appendLine("#${i + 1} ${fw.name}")
        appendLine("Размер: ${fw.bytes.size}; CRC32: ${crc32(fw.bytes)}; SHA-256: ${sha256(fw.bytes)}")
        appendLine("Маркеры: ${extractFirmwareMarkers(fw.bytes)}")
    }
    appendLine()
    appendLine("ПОПАРНЫЕ СРАВНЕНИЯ")
    for (i in files.indices) for (j in i + 1 until files.size) {
        val a = files[i]
        val b = files[j]
        val common = minOf(a.bytes.size, b.bytes.size)
        val changed = (0 until common).count { a.bytes[it] != b.bytes[it] }
        appendLine("${a.name} ↔ ${b.name}: общая область $common байт; различий $changed; разница размера ${b.bytes.size - a.bytes.size}")
    }
    appendLine()
    appendLine("ОГРАНИЧЕНИЯ: статистика байтов не идентифицирует карты. Отличия могут относиться к коду, данным, идентификаторам или заполнителям.")
    appendLine("Исходные файлы не изменяются; прошивка для записи не создаётся.")
}

@Composable
private fun ContextWindowCard(first: Firmware, second: Firmware?, panel: Color, accent: Color) {
    var firstOffset by remember(first.name, second?.name) { mutableStateOf("8A370") }
    var secondOffset by remember(first.name, second?.name) { mutableStateOf("8A380") }
    var report by remember(first.name, second?.name) { mutableStateOf<String?>(null) }
    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("РАСШИРЕННЫЙ КОНТЕКСТ ВОКРУГ МАТРИЦ", color = accent)
            Text("Сравнение окон ±0x100 байт вокруг заданных адресов.", color = Color.LightGray, fontSize = 11.sp)
            OutlinedTextField(value = firstOffset, onValueChange = { firstOffset = it.filter { c -> c.isDigit() || c in "abcdefABCDEFxX" }.take(8) }, label = { Text("Адрес первого BIN, HEX") }, singleLine = true)
            OutlinedTextField(value = secondOffset, onValueChange = { secondOffset = it.filter { c -> c.isDigit() || c in "abcdefABCDEFxX" }.take(8) }, label = { Text("Адрес второго BIN, HEX") }, singleLine = true)
            Button(enabled = second != null, onClick = {
                val a = firstOffset.trim().removePrefix("0x").removePrefix("0X").toIntOrNull(16)
                val b = secondOffset.trim().removePrefix("0x").removePrefix("0X").toIntOrNull(16)
                report = if (a == null || b == null) "Проверь HEX-адреса." else buildContextWindowReport(first, second!!, a, b)
            }) { Text("Сравнить контекст") }
            report?.let { Text(it, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 14.sp) }
            Text("Совпадение соседних байтов — только структурный признак, не доказательство одинакового назначения таблиц.", color = Color(0xFFFFC078), fontSize = 10.sp)
        }
    }
}

private fun buildContextWindowReport(first: Firmware, second: Firmware, aOffset: Int, bOffset: Int): String {
    val radius = 0x100
    fun window(bytes: ByteArray, center: Int): Pair<Int, ByteArray> {
        val start = (center - radius).coerceAtLeast(0)
        val end = (center + radius + 1).coerceAtMost(bytes.size)
        return start to bytes.copyOfRange(start, end)
    }
    if (aOffset !in first.bytes.indices || bOffset !in second.bytes.indices) return "Один из адресов находится за пределами соответствующего BIN."
    val (aStart, a) = window(first.bytes, aOffset)
    val (bStart, b) = window(second.bytes, bOffset)
    val common = minOf(a.size, b.size)
    val changed = (0 until common).count { a[it] != b[it] }
    var longest = 0
    var run = 0
    for (i in 0 until common) {
        if (a[i] == b[i]) {
            run++
            if (run > longest) longest = run
        } else run = 0
    }
    fun dump(bytes: ByteArray, start: Int): String = buildString {
        val limit = minOf(bytes.size, 0x201)
        var i = 0
        while (i < limit) {
            append("%08X: ".format(start + i))
            val end = minOf(i + 16, limit)
            for (p in i until end) append("%02X ".format(bytes[p].toInt() and 255))
            appendLine()
            i = end
        }
    }
    return buildString {
        appendLine("КОНТЕКСТНЫЙ ОТЧЁТ")
        appendLine("${first.name}: центр 0x%06X, окно 0x%06X..0x%06X".format(aOffset, aStart, aStart + a.size - 1))
        appendLine("${second.name}: центр 0x%06X, окно 0x%06X..0x%06X".format(bOffset, bStart, bStart + b.size - 1))
        appendLine("Сопоставлено по относительному смещению: $common байт")
        appendLine("Различий: $changed; совпало: ${common - changed}; самая длинная серия совпадений: $longest байт")
        appendLine()
        appendLine("ПЕРВЫЙ BIN")
        append(dump(a, aStart))
        appendLine()
        appendLine("ВТОРОЙ BIN")
        append(dump(b, bStart))
        appendLine()
        appendLine("Для определения назначения нужны подтверждённые ссылки, оси, единицы и документация формата.")
    }
}
