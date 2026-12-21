package com.m74analyzer

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.abs
import kotlin.math.max

private data class MapCandidate(
    val offset: Int,
    val width: Int,
    val dimension: Int,
    val bigEndian: Boolean,
    val score: Double,
    val horizontal: Double,
    val vertical: Double,
    val low: Int,
    val high: Int
) {
    val byteCount: Int get() = dimension * dimension * width
}

private fun percentile(sorted: IntArray, fraction: Double): Int {
    val index = ((sorted.size - 1) * fraction).toInt().coerceIn(0, sorted.lastIndex)
    return sorted[index]
}

private fun median(values: MutableList<Int>): Double {
    if (values.isEmpty()) return 0.0
    values.sort()
    val middle = values.size / 2
    return if (values.size % 2 == 0) {
        (values[middle - 1].toDouble() + values[middle].toDouble()) / 2.0
    } else values[middle].toDouble()
}

private fun readCell(bytes: ByteArray, offset: Int, width: Int, bigEndian: Boolean): Int {
    val a = bytes[offset].toInt() and 0xFF
    if (width == 1) return a
    val b = bytes[offset + 1].toInt() and 0xFF
    return if (bigEndian) (a shl 8) or b else a or (b shl 8)
}

private fun scanCalibrationCandidates(bytes: ByteArray): List<MapCandidate> {
    val found = ArrayList<MapCandidate>()
    val step = 16
    for (width in intArrayOf(1, 2)) {
        val endianModes = if (width == 1) listOf(false) else listOf(false, true)
        for (bigEndian in endianModes) {
            for (dimension in intArrayOf(8, 16)) {
                val cells = dimension * dimension
                val byteCount = cells * width
                var offset = 0
                while (offset + byteCount <= bytes.size) {
                    val values = IntArray(cells) { i -> readCell(bytes, offset + i * width, width, bigEndian) }
                    val sorted = values.copyOf().also { it.sort() }
                    val low = percentile(sorted, 0.05)
                    val high = percentile(sorted, 0.95)
                    val span = high - low
                    if (span >= if (width == 1) 8 else 16) {
                        val coverage = values.count { it in low..high }.toDouble() / cells
                        if (coverage >= 0.88) {
                            val horizontalDeltas = ArrayList<Int>(dimension * (dimension - 1))
                            val verticalDeltas = ArrayList<Int>(dimension * (dimension - 1))
                            for (r in 0 until dimension) for (c in 0 until dimension) {
                                val i = r * dimension + c
                                if (c + 1 < dimension) horizontalDeltas.add(abs(values[i] - values[i + 1]))
                                if (r + 1 < dimension) verticalDeltas.add(abs(values[i] - values[i + dimension]))
                            }
                            val h = (1.0 - median(horizontalDeltas) / span.toDouble()).coerceIn(0.0, 1.0)
                            val v = (1.0 - median(verticalDeltas) / span.toDouble()).coerceIn(0.0, 1.0)
                            val score = (h * 0.5 + v * 0.5) * coverage
                            if (h >= 0.35 && v >= 0.35 && score >= 0.55) {
                                found.add(MapCandidate(offset, width, dimension, bigEndian, score, h, v, low, high))
                            }
                        }
                    }
                    offset += step
                }
            }
        }
    }
    val deduplicated = ArrayList<MapCandidate>()
    for (candidate in found.sortedByDescending { it.score }) {
        val overlaps = deduplicated.any { kept ->
            kept.width == candidate.width && kept.dimension == candidate.dimension &&
                kept.bigEndian == candidate.bigEndian &&
                abs(kept.offset - candidate.offset) < candidate.byteCount / 2
        }
        if (!overlaps) deduplicated.add(candidate)
        if (deduplicated.size >= 12) break
    }
    return deduplicated
}

private fun candidateReport(first: ByteArray, second: ByteArray?): String {
    val primary = scanCalibrationCandidates(first)
    if (primary.isEmpty()) return "Кандидаты, прошедшие усиленные фильтры, не найдены."
    return buildString {
        appendLine("ПЕРВАЯ ПРОШИВКА — ${primary.size} кандидатов")
        primary.forEachIndexed { i, item ->
            appendLine("%02d  0x%06X  %dx%d  %d-бит  %s  score %.2f  Г %.2f / В %.2f  P5..P95 %d..%d".format(
                i + 1, item.offset, item.dimension, item.dimension, item.width * 8,
                if (item.bigEndian) "BE" else "LE", item.score,
                item.horizontal, item.vertical, item.low, item.high
            ))
        }
        if (second == null) {
            appendLine()
            append("Загрузи второй BIN, чтобы сопоставить кандидатов между версиями.")
        } else {
            val other = scanCalibrationCandidates(second)
            appendLine()
            appendLine("СОПОСТАВЛЕНИЕ СО ВТОРОЙ ПРОШИВКОЙ")
            appendLine("Во второй прошивке найдено кандидатов: ${other.size}")
            var matched = 0
            primary.forEach { a ->
                val b = other.filter { it.width == a.width && it.dimension == a.dimension && it.bigEndian == a.bigEndian }
                    .minByOrNull { abs(it.offset - a.offset) }
                    ?.takeIf { abs(it.offset - a.offset) <= max(a.byteCount, 256) }
                if (b == null) appendLine("0x%06X  совпадение не найдено".format(a.offset))
                else {
                    matched++
                    appendLine("0x%06X → 0x%06X  P5..P95 %d..%d → %d..%d  Δ score %+.2f".format(
                        a.offset, b.offset, a.low, a.high, b.low, b.high, b.score - a.score
                    ))
                }
            }
            appendLine("Сопоставлено: $matched из ${primary.size}")
            appendLine("Смещения и статистические показатели не подтверждают назначение участка.")
        }
    }.trimEnd()
}

private fun readMatrix(bytes: ByteArray, offset: Int, width: Int, dimension: Int, bigEndian: Boolean): IntArray? {
    val count = width * dimension * dimension
    if (offset < 0 || offset + count > bytes.size) return null
    return IntArray(dimension * dimension) { i -> readCell(bytes, offset + i * width, width, bigEndian) }
}

private fun heatColor(value: Int, min: Int, max: Int): Color {
    val t = if (max == min) 0f else ((value - min).toFloat() / (max - min)).coerceIn(0f, 1f)
    return if (t < 0.5f) {
        val k = t * 2f
        Color(0.08f + 0.05f * k, 0.20f + 0.55f * k, 0.38f + 0.42f * k)
    } else {
        val k = (t - 0.5f) * 2f
        Color(0.13f + 0.82f * k, 0.75f - 0.48f * k, 0.80f - 0.68f * k)
    }
}

@Composable
internal fun CalibrationCandidateCard(
    bytes: ByteArray,
    panel: Color,
    accent: Color,
    secondBytes: ByteArray? = null
) {
    var report by remember(bytes, secondBytes) { mutableStateOf<String?>(null) }
    var candidates by remember(bytes) { mutableStateOf<List<MapCandidate>>(emptyList()) }
    var selected by remember(bytes) { mutableIntStateOf(0) }
    var displayWidth by remember(bytes) { mutableIntStateOf(1) }
    var displayDimension by remember(bytes) { mutableIntStateOf(8) }
    var bigEndian by remember(bytes) { mutableStateOf(false) }

    val candidate = candidates.getOrNull(selected)
    val matrix = candidate?.let { readMatrix(bytes, it.offset, displayWidth, displayDimension, bigEndian) }
    val comparison = candidate?.let { secondBytes?.let { other ->
        readMatrix(other, it.offset, displayWidth, displayDimension, bigEndian)
    } }
    val minValue = matrix?.minOrNull() ?: 0
    val maxValue = matrix?.maxOrNull() ?: 0
    val changed = if (matrix != null && comparison != null && matrix.size == comparison.size) {
        matrix.indices.count { matrix[it] != comparison[it] }
    } else null

    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("ПОИСК И ВИЗУАЛИЗАЦИЯ КАНДИДАТОВ", color = accent)
            Text(
                "Поиск матриц 8×8 и 16×16: 8/16 бит, LE/BE. Оценка — эвристика, не вероятность и не подтверждение карты.",
                color = Color(0xFFFFC078), fontSize = 11.sp
            )
            Button(onClick = {
                candidates = scanCalibrationCandidates(bytes)
                selected = 0
                candidate?.let { }
                candidates.firstOrNull()?.let {
                    displayWidth = it.width
                    displayDimension = it.dimension
                    bigEndian = it.bigEndian
                }
                report = candidateReport(bytes, secondBytes)
            }) { Text("Найти и показать кандидаты") }
            report?.let { Text(it, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 15.sp) }

            if (candidates.isNotEmpty()) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(enabled = selected > 0, onClick = {
                        selected--
                        candidates.getOrNull(selected - 1)?.let {
                            displayWidth = it.width; displayDimension = it.dimension; bigEndian = it.bigEndian
                        }
                    }) { Text("Предыдущий") }
                    Button(enabled = selected < candidates.lastIndex, onClick = {
                        selected++
                        candidates.getOrNull(selected + 1)?.let {
                            displayWidth = it.width; displayDimension = it.dimension; bigEndian = it.bigEndian
                        }
                    }) { Text("Следующий") }
                }
                Text("Кандидат ${selected + 1} из ${candidates.size} • смещение 0x%06X".format(candidate!!.offset),
                    color = accent, fontFamily = FontFamily.Monospace)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Button(onClick = { displayDimension = if (displayDimension == 8) 16 else 8 }) {
                        Text("${displayDimension}×${displayDimension}")
                    }
                    Button(onClick = { displayWidth = if (displayWidth == 1) 2 else 1 }) {
                        Text("${displayWidth * 8} бит")
                    }
                    Button(onClick = { if (displayWidth == 2) bigEndian = !bigEndian }) {
                        Text(if (displayWidth == 1) "LE (8 бит)" else if (bigEndian) "BE" else "LE")
                    }
                }
                if (matrix == null) {
                    Text("Для выбранного смещения данных не хватает на матрицу с этими параметрами.", color = Color(0xFFFFC078))
                } else {
                    Text("Тепловая карта • диапазон $minValue…$maxValue", color = accent)
                    Canvas(Modifier.fillMaxWidth().height(220.dp)) {
                        val cellW = size.width / displayDimension
                        val cellH = size.height / displayDimension
                        matrix.forEachIndexed { index, value ->
                            val row = index / displayDimension
                            val col = index % displayDimension
                            drawRect(
                                color = heatColor(value, minValue, maxValue),
                                topLeft = Offset(col * cellW, row * cellH),
                                size = Size(cellW - 1f, cellH - 1f)
                            )
                            if (comparison != null && comparison.getOrNull(index) != value) {
                                drawRect(
                                    color = Color.White.copy(alpha = 0.75f),
                                    topLeft = Offset(col * cellW + cellW * 0.35f, row * cellH + cellH * 0.35f),
                                    size = Size(cellW * 0.3f, cellH * 0.3f)
                                )
                            }
                        }
                    }
                    Text("ТАБЛИЦА ЗНАЧЕНИЙ (* — отличается от второго BIN)", color = accent, fontSize = 11.sp)
                    Text(
                        (0 until displayDimension).joinToString("\n") { row ->
                            (0 until displayDimension).joinToString(" ") { col ->
                                val i = row * displayDimension + col
                                "%5d%s".format(matrix[i], if (comparison != null && comparison.getOrNull(i) != matrix[i]) "*" else " ")
                            }
                        },
                        fontFamily = FontFamily.Monospace, fontSize = 9.sp, lineHeight = 12.sp
                    )
                    Text("Изменено ячеек относительно второго BIN: ${changed?.toString() ?: "второй BIN не загружен или участок недоступен"}",
                        color = if (changed != null && changed > 0) Color(0xFFFFC078) else Color.LightGray,
                        fontSize = 11.sp)
                    Text("Показаны сырые значения без пересчёта в физические единицы. Сравнение выполняется по тому же смещению; совпадение адреса не доказывает одинаковое назначение данных.",
                        color = Color(0xFFFFC078), fontSize = 10.sp)
                }
            }
        }
    }
}
