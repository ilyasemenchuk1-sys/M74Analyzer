package com.m74analyzer

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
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
                    val values = IntArray(cells) { i ->
                        readCell(bytes, offset + i * width, width, bigEndian)
                    }
                    val sorted = values.copyOf().also { it.sort() }
                    val low = percentile(sorted, 0.05)
                    val high = percentile(sorted, 0.95)
                    val span = high - low

                    // Reject nearly constant blocks and blocks dominated by extreme/noisy values.
                    if (span >= if (width == 1) 8 else 16) {
                        val inRange = values.count { it in low..high }
                        val coverage = inRange.toDouble() / cells
                        if (coverage >= 0.88) {
                            val horizontalDeltas = ArrayList<Int>(dimension * (dimension - 1))
                            val verticalDeltas = ArrayList<Int>(dimension * (dimension - 1))
                            for (r in 0 until dimension) {
                                for (c in 0 until dimension) {
                                    val i = r * dimension + c
                                    if (c + 1 < dimension) {
                                        horizontalDeltas.add(abs(values[i] - values[i + 1]))
                                    }
                                    if (r + 1 < dimension) {
                                        verticalDeltas.add(abs(values[i] - values[i + dimension]))
                                    }
                                }
                            }

                            val h = (1.0 - median(horizontalDeltas) / span.toDouble()).coerceIn(0.0, 1.0)
                            val v = (1.0 - median(verticalDeltas) / span.toDouble()).coerceIn(0.0, 1.0)
                            val score = (h * 0.5 + v * 0.5) * coverage

                            // Require continuity in both axes; a single smooth direction is insufficient.
                            if (h >= 0.35 && v >= 0.35 && score >= 0.55) {
                                found.add(
                                    MapCandidate(
                                        offset, width, dimension, bigEndian, score,
                                        h, v, low, high
                                    )
                                )
                            }
                        }
                    }
                    offset += step
                }
            }
        }
    }

    // Keep the strongest representative when nearby windows describe the same byte region.
    val deduplicated = ArrayList<MapCandidate>()
    for (candidate in found.sortedByDescending { it.score }) {
        val overlaps = deduplicated.any { kept ->
            kept.width == candidate.width &&
                kept.dimension == candidate.dimension &&
                kept.bigEndian == candidate.bigEndian &&
                abs(kept.offset - candidate.offset) < candidate.byteCount / 2
        }
        if (!overlaps) deduplicated.add(candidate)
        if (deduplicated.size >= 12) break
    }
    return deduplicated
}

@Composable
internal fun CalibrationCandidateCard(bytes: ByteArray, panel: Color, accent: Color) {
    var report by remember(bytes) { mutableStateOf<String?>(null) }
    Card(
        colors = CardDefaults.cardColors(containerColor = panel),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text("ПОИСК КАНДИДАТОВ В ТАБЛИЦЫ", color = accent)
            Text(
                "Поиск матриц 8×8 и 16×16: 8/16 бит, LE/BE. Используются устойчивый диапазон 5–95%, медианные перепады по обеим осям и удаление близких совпадений. Оценка — эвристика, не вероятность и не подтверждение карты.",
                color = Color(0xFFFFC078),
                fontSize = 11.sp
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = {
                    val candidates = scanCalibrationCandidates(bytes)
                    report = if (candidates.isEmpty()) {
                        "Кандидаты, прошедшие усиленные фильтры, не найдены."
                    } else {
                        candidates.mapIndexed { i, item ->
                            "%02d  0x%06X  %dx%d  %d-бит  %s  оценка %.2f (Г %.2f / В %.2f)  P5..P95 %d..%d".format(
                                i + 1, item.offset, item.dimension, item.dimension,
                                item.width * 8, if (item.bigEndian) "BE" else "LE",
                                item.score, item.horizontal, item.vertical, item.low, item.high
                            )
                        }.joinToString("\n")
                    }
                }) { Text("Найти кандидаты") }
            }
            report?.let {
                Text(it, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 15.sp)
            }
        }
    }
}
