package com.m74analyzer

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import android.content.Intent
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private data class RegionWindow(
    val fileA: String, val fileB: String, val start: Int, val length: Int,
    val rows: Int, val columns: Int, val cellBytes: Int, val changed: Int
) {
    val end: Int get() = start + length
}

private data class PairRegion(
    val fileA: String, val fileB: String, val start: Int, val end: Int,
    val cellBytes: Int, val formats: Set<String>, val windows: Int,
    val maxChanged: Int, val windowLength: Int
)

private data class MergedRegion(
    val start: Int, val end: Int, val cellBytes: Int, val formats: Set<String>,
    val files: Set<String>, val pairs: Set<String>, val maxChanged: Int,
    val windows: Int, val windowLength: Int
)

private const val MAX_CANDIDATES = 100_000
private const val MAX_REPORTED_REGIONS = 300

private fun scanRegionWindows(files: List<Firmware>): Pair<List<RegionWindow>, Boolean> {
    val shapes = listOf(
        Triple(8, 8, 1), Triple(8, 16, 1), Triple(16, 16, 1),
        Triple(8, 8, 2), Triple(8, 16, 2), Triple(16, 16, 2)
    )
    val found = ArrayList<RegionWindow>()
    var truncated = false
    for (ai in 0 until files.lastIndex) {
        val a = files[ai]
        for (bi in ai + 1 until files.size) {
            val b = files[bi]
            val common = minOf(a.bytes.size, b.bytes.size)
            for ((rows, columns, cellBytes) in shapes) {
                val length = rows * columns * cellBytes
                if (common < 0x1000 + length) continue
                val maxChanges = maxOf(1, length / 100)
                var offset = 0x1000
                while (offset + length <= common) {
                    var changed = 0
                    val seen = BooleanArray(256)
                    var diversity = 0
                    var fill = 0
                    var i = 0
                    while (i < length) {
                        val value = a.bytes[offset + i].toInt() and 255
                        if (!seen[value]) { seen[value] = true; diversity++ }
                        if (value == 0 || value == 255) fill++
                        if (a.bytes[offset + i] != b.bytes[offset + i]) {
                            changed++
                            if (changed > maxChanges) break
                        }
                        i++
                    }
                    if (changed <= maxChanges && i == length && diversity >= 16 && fill <= length * 3 / 5) {
                        if (found.size < MAX_CANDIDATES) {
                            found.add(RegionWindow(a.name, b.name, offset, length, rows, columns, cellBytes, changed))
                        } else truncated = true
                    }
                    offset += 16
                }
            }
        }
    }
    return Pair(found, truncated)
}

private fun overlapEnough(aStart: Int, aEnd: Int, bStart: Int, bEnd: Int): Boolean {
    val overlap = minOf(aEnd, bEnd) - maxOf(aStart, bStart)
    val smaller = minOf(aEnd - aStart, bEnd - bStart)
    return overlap > 0 && overlap * 2 >= smaller
}

private fun shareFile(a: PairRegion, b: PairRegion): Boolean =
    a.fileA == b.fileA || a.fileA == b.fileB || a.fileB == b.fileA || a.fileB == b.fileB

private fun pairRegions(windows: List<RegionWindow>): List<PairRegion> {
    val result = ArrayList<PairRegion>()
    val groups = windows.groupBy { listOf(it.fileA, it.fileB, it.cellBytes.toString(), it.rows.toString(), it.columns.toString()) }
    for ((_, items) in groups) {
        val sorted = items.sortedBy { it.start }
        val length = sorted.first().length
        var cluster = ArrayList<RegionWindow>()
        fun flush() {
            if (cluster.isEmpty()) return
            result.add(PairRegion(
                cluster.first().fileA, cluster.first().fileB,
                cluster.minOf { it.start }, cluster.maxOf { it.end },
                cluster.first().cellBytes,
                cluster.map { "${it.rows}×${it.columns}/${it.cellBytes * 8}-бит" }.toSet(),
                cluster.size, cluster.maxOf { it.changed }, length
            ))
            cluster = ArrayList()
        }
        var anchorStart = -1
        for (item in sorted) {
            if (cluster.isEmpty()) {
                cluster.add(item); anchorStart = item.start
            } else {
                val currentEnd = cluster.maxOf { it.end }
                val boundedSpan = maxOf(currentEnd, item.end) - anchorStart <= length * 2
                val anchoredOverlap = overlapEnough(anchorStart, anchorStart + length, item.start, item.end)
                if (boundedSpan && anchoredOverlap) cluster.add(item)
                else { flush(); cluster.add(item); anchorStart = item.start }
            }
        }
        flush()
    }
    return result
}

private fun mergeFirmwareRegions(windows: List<RegionWindow>): List<MergedRegion> {
    val candidates = pairRegions(windows).sortedWith(compareBy<PairRegion> { it.cellBytes }.thenBy { it.start })
    val clusters = ArrayList<MutableList<PairRegion>>()
    for (candidate in candidates) {
        val target = clusters.firstOrNull { cluster ->
            val sameWidth = cluster.first().cellBytes == candidate.cellBytes
            val shares = cluster.any { shareFile(it, candidate) }
            val overlapsAll = cluster.all { overlapEnough(it.start, it.end, candidate.start, candidate.end) }
            val newStart = minOf(candidate.start, cluster.minOf { it.start })
            val newEnd = maxOf(candidate.end, cluster.maxOf { it.end })
            val spanLimit = maxOf(candidate.windowLength, cluster.maxOf { it.windowLength }) * 2
            sameWidth && shares && overlapsAll && newEnd - newStart <= spanLimit
        }
        if (target == null) clusters.add(mutableListOf(candidate)) else target.add(candidate)
    }
    return clusters.map { members ->
        MergedRegion(
            members.minOf { it.start }, members.maxOf { it.end }, members.first().cellBytes,
            members.flatMap { it.formats }.toSet(),
            members.flatMap { listOf(it.fileA, it.fileB) }.toSet(),
            members.map { it.fileA + " ↔ " + it.fileB }.toSet(),
            members.maxOf { it.maxChanged }, members.sumOf { it.windows },
            members.maxOf { it.windowLength }
        )
    }.sortedWith(
        compareByDescending<MergedRegion> { it.pairs.size }
            .thenByDescending { it.files.size }
            .thenByDescending { it.windows }
            .thenBy { it.start }
    )
}

private fun regionMergerReport(files: List<Firmware>, windows: List<RegionWindow>, truncated: Boolean): String {
    val regions = mergeFirmwareRegions(windows)
    return buildString {
        appendLine("M74 ANALYZER — ОБЪЕДИНЁННЫЕ ОБЛАСТИ ПРОШИВОК (УТОЧНЁННЫЙ АЛГОРИТМ)")
        appendLine("Исходных BIN: ${files.size}; попарных сравнений: ${files.size * (files.size - 1) / 2}")
        appendLine("Найдено окон-кандидатов: ${windows.size}")
        appendLine("Объединённых областей: ${regions.size}")
        if (truncated) appendLine("ВНИМАНИЕ: достигнут защитный предел ${MAX_CANDIDATES} окон; результаты могут быть неполными.")
        appendLine("Окна сначала группируются отдельно по паре BIN и формату; цепочное объединение ограничено.")
        appendLine("Межфайловые группы требуют общего файла и пересечения с каждым участником группы.")
        appendLine()
        for ((index, region) in regions.take(MAX_REPORTED_REGIONS).withIndex()) {
            val support = when {
                region.pairs.size >= 4 && region.files.size >= 4 -> "повышенная структурная поддержка"
                region.pairs.size >= 2 && region.files.size >= 3 -> "средняя структурная поддержка"
                else -> "ограниченная структурная поддержка"
            }
            appendLine("#${index + 1} 0x${region.start.toString(16).uppercase().padStart(6, '0')}–0x${(region.end - 1).toString(16).uppercase().padStart(6, '0')}")
            appendLine("  Длина: ${region.end - region.start} байт; ширина ячейки: ${region.cellBytes * 8} бит")
            appendLine("  Форматы: ${region.formats.sorted().joinToString(", ")}")
            appendLine("  Прошивок: ${region.files.size}/${files.size}; пар: ${region.pairs.size}; окон: ${region.windows}")
            appendLine("  Максимум отличий в исходном окне: ${region.maxChanged}")
            appendLine("  Оценка приоритета: $support (эвристика, не вероятность)")
            appendLine("  Файлы: ${region.files.sorted().joinToString(", ")}")
        }
        if (regions.size > MAX_REPORTED_REGIONS) appendLine("Показаны первые ${MAX_REPORTED_REGIONS} из ${regions.size} областей; экспорт отчёта содержит тот же ограниченный список.")
        appendLine()
        appendLine("ОГРАНИЧЕНИЯ")
        appendLine("Области не склеиваются только из-за цепочки соседних перекрытий: размер кластера ограничен, а межпарное пересечение проверяется со всеми участниками.")
        appendLine("Охват файла не означает совпадение каждого байта всего интервала.")
        appendLine("Приоритет — прозрачная эвристика по числу файлов и пар, а не вероятность наличия калибровки.")
        appendLine("Группа может содержать код, константы и служебные данные. Для подтверждения карты нужны оси, размерность, масштаб и ссылки из кода.")
        appendLine("Исходные BIN не изменяются; файл прошивки для записи не создаётся.")
    }
}

@Composable
internal fun FirmwareRegionMergerCard(files: List<Firmware>, panel: Color, accent: Color) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var report by remember(files) { mutableStateOf<String?>(null) }
    var scanning by remember(files) { mutableStateOf(false) }
    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("ОБЪЕДИНЁННЫЕ ОБЛАСТИ ПРОШИВОК", color = accent)
            Text("Группирует окна по форме и паре BIN, ограничивает цепочное объединение и оценивает структурную поддержку.", color = Color.LightGray, fontSize = 12.sp)
            Text("Загружено прошивок: ${files.size}")
            Button(
                enabled = files.size >= 2 && !scanning,
                onClick = {
                    scanning = true
                    report = "Поиск окон и уточнённая группировка…"
                    scope.launch {
                        try {
                            val output = withContext(Dispatchers.Default) {
                                val (windows, truncated) = scanRegionWindows(files)
                                regionMergerReport(files, windows, truncated)
                            }
                            report = output
                        } catch (cancelled: CancellationException) {
                            throw cancelled
                        } catch (error: Exception) {
                            report = "ОБЪЕДИНЕНИЕ НЕ ЗАВЕРШЕНО\nПричина: ${error::class.java.simpleName}: ${error.message ?: "нет подробностей"}\nИсходные BIN не изменены."
                        } finally {
                            scanning = false
                        }
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text(if (scanning) "Объединение…" else "Найти объединённые области") }
            if (files.size < 2) Text("Добавьте минимум две прошивки.", color = Color(0xFFFFC078), fontSize = 12.sp)
            report?.let { output ->
                Text(output, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 14.sp)
                OutlinedButton(onClick = {
                    val intent = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(Intent.EXTRA_SUBJECT, "M74 Analyzer — объединённые области")
                        putExtra(Intent.EXTRA_TEXT, output)
                    }
                    context.startActivity(Intent.createChooser(intent, "Экспортировать отчёт"))
                }, modifier = Modifier.fillMaxWidth()) { Text("Экспортировать отчёт") }
            }
            Text("Структурная поддержка помогает расставить приоритеты, но не подтверждает топливную или иную калибровочную карту.", color = Color(0xFFFFC078), fontSize = 11.sp)
        }
    }
}
