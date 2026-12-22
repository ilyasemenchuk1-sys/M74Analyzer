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
    val fileA: String,
    val fileB: String,
    val start: Int,
    val length: Int,
    val rows: Int,
    val columns: Int,
    val cellBytes: Int,
    val changed: Int
) {
    val end: Int get() = start + length
}

private data class PairRegion(
    val fileA: String,
    val fileB: String,
    val start: Int,
    val end: Int,
    val cellBytes: Int,
    val formats: Set<String>,
    val windows: Int,
    val maxChanged: Int
)

private data class MergedRegion(
    val start: Int,
    val end: Int,
    val cellBytes: Int,
    val formats: Set<String>,
    val files: Set<String>,
    val pairs: Set<String>,
    val maxChanged: Int,
    val windows: Int
)

private fun scanRegionWindows(files: List<Firmware>): Pair<List<RegionWindow>, Boolean> {
    val shapes = listOf(
        Triple(8, 8, 1), Triple(8, 16, 1), Triple(16, 16, 1),
        Triple(8, 8, 2), Triple(8, 16, 2), Triple(16, 16, 2)
    )
    val found = ArrayList<RegionWindow>()
    val maxCandidates = 6000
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
                        found.add(RegionWindow(a.name, b.name, offset, length, rows, columns, cellBytes, changed))
                        if (found.size >= maxCandidates) {
                            truncated = true
                            return Pair(found, truncated)
                        }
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

private fun mergeFirmwareRegions(windows: List<RegionWindow>): List<MergedRegion> {
    val pairRegions = ArrayList<PairRegion>()
    val byPairAndWidth = windows.groupBy { Triple(it.fileA, it.fileB, it.cellBytes) }
    for ((_, items) in byPairAndWidth) {
        val sorted = items.sortedBy { it.start }
        var cluster = ArrayList<RegionWindow>()
        fun flush() {
            if (cluster.isEmpty()) return
            pairRegions.add(
                PairRegion(
                    cluster.first().fileA, cluster.first().fileB,
                    cluster.minOf { it.start }, cluster.maxOf { it.end },
                    cluster.first().cellBytes,
                    cluster.map { "${it.rows}×${it.columns}/${it.cellBytes * 8}-бит" }.toSet(),
                    cluster.size, cluster.maxOf { it.changed }
                )
            )
            cluster = ArrayList()
        }
        for (item in sorted) {
            if (cluster.isEmpty()) {
                cluster.add(item)
            } else {
                val currentStart = cluster.minOf { it.start }
                val currentEnd = cluster.maxOf { it.end }
                if (overlapEnough(currentStart, currentEnd, item.start, item.end)) cluster.add(item)
                else { flush(); cluster.add(item) }
            }
        }
        flush()
    }

    val parent = IntArray(pairRegions.size) { it }
    fun root(value: Int): Int {
        var x = value
        while (parent[x] != x) {
            parent[x] = parent[parent[x]]
            x = parent[x]
        }
        return x
    }
    for (i in pairRegions.indices) for (j in i + 1 until pairRegions.size) {
        val a = pairRegions[i]
        val b = pairRegions[j]
        if (a.cellBytes != b.cellBytes) continue
        val shareFile = a.fileA == b.fileA || a.fileA == b.fileB || a.fileB == b.fileA || a.fileB == b.fileB
        if (shareFile && overlapEnough(a.start, a.end, b.start, b.end)) {
            val ri = root(i); val rj = root(j)
            if (ri != rj) parent[rj] = ri
        }
    }
    return pairRegions.indices.groupBy { root(it) }.values.map { indexes ->
        val members = indexes.map { pairRegions[it] }
        MergedRegion(
            members.minOf { it.start }, members.maxOf { it.end }, members.first().cellBytes,
            members.flatMap { it.formats }.toSet(),
            members.flatMap { listOf(it.fileA, it.fileB) }.toSet(),
            members.map { it.fileA + " ↔ " + it.fileB }.toSet(),
            members.maxOf { it.maxChanged }, members.sumOf { it.windows }
        )
    }.sortedWith(
        compareByDescending<MergedRegion> { it.files.size }
            .thenByDescending { it.pairs.size }
            .thenBy { it.start }
    )
}

private fun regionMergerReport(files: List<Firmware>, windows: List<RegionWindow>, truncated: Boolean): String {
    val regions = mergeFirmwareRegions(windows)
    return buildString {
        appendLine("M74 ANALYZER — ОБЪЕДИНЁННЫЕ ОБЛАСТИ ПРОШИВОК")
        appendLine("Исходных BIN: ${files.size}; попарных сравнений: ${files.size * (files.size - 1) / 2}")
        appendLine("Найдено окон-кандидатов: ${windows.size}")
        appendLine("Объединённых областей: ${regions.size}")
        if (truncated) appendLine("ВНИМАНИЕ: достигнут предел 6000 окон; результаты могут быть неполными.")
        appendLine("Объединение выполняется по перекрытию адресных интервалов, общему файлу и ширине ячейки.")
        appendLine()
        for ((index, region) in regions.withIndex()) {
            appendLine("#${index + 1} 0x${region.start.toString(16).uppercase().padStart(6, '0')}–0x${(region.end - 1).toString(16).uppercase().padStart(6, '0')}")
            appendLine("  Длина объединённого участка: ${region.end - region.start} байт; ${region.cellBytes * 8}-битные ячейки")
            appendLine("  Форматы окон: ${region.formats.sorted().joinToString(", ")}")
            appendLine("  Найдено в прошивках: ${region.files.size} из ${files.size}")
            appendLine("  Совпавших пар: ${region.pairs.size}; максимум отличий в исходном окне: ${region.maxChanged}")
            appendLine("  Файлы: ${region.files.sorted().joinToString(", ")}")
        }
        appendLine()
        appendLine("ОГРАНИЧЕНИЯ")
        appendLine("Перекрытие объединяет близкие окна в один адресный регион, но не доказывает общую функциональную принадлежность.")
        appendLine("Охват файла означает, что он участвовал хотя бы в одном совпадении внутри региона; это не подтверждает совпадение каждого байта всего объединённого интервала.")
        appendLine("Разные ширины ячеек не объединяются. Группы могут включать код, константы и служебные данные.")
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
            Text("Схлопывает перекрывающиеся окна и показывает диапазоны адресов и охват по BIN.", color = Color.LightGray, fontSize = 12.sp)
            Text("Загружено прошивок: ${files.size}")
            Button(
                enabled = files.size >= 2 && !scanning,
                onClick = {
                    scanning = true
                    report = "Поиск и объединение областей…"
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
            Text("Объединённый регион — структурный кандидат, не подтверждённая калибровочная карта.", color = Color(0xFFFFC078), fontSize = 11.sp)
        }
    }
}
