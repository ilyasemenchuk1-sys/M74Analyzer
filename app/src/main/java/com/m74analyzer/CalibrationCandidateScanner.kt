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
    val score: Double,
    val min: Int,
    val max: Int
)

private fun scanCalibrationCandidates(bytes: ByteArray): List<MapCandidate> {
    val found = ArrayList<MapCandidate>()
    val dimensions = intArrayOf(8, 16)
    for (width in intArrayOf(1, 2)) {
        for (dimension in dimensions) {
            val cells = dimension * dimension
            val byteCount = cells * width
            val step = 16
            var offset = 0
            while (offset + byteCount <= bytes.size) {
                val values = IntArray(cells)
                var minValue = Int.MAX_VALUE
                var maxValue = Int.MIN_VALUE
                var index = 0
                while (index < cells) {
                    val p = offset + index * width
                    val value = if (width == 1) {
                        bytes[p].toInt() and 0xFF
                    } else {
                        (bytes[p].toInt() and 0xFF) or
                            ((bytes[p + 1].toInt() and 0xFF) shl 8)
                    }
                    values[index] = value
                    minValue = minOf(minValue, value)
                    maxValue = maxOf(maxValue, value)
                    index++
                }
                val range = maxValue - minValue
                if (range > 3) {
                    var deltaSum = 0L
                    var edges = 0
                    for (r in 0 until dimension) {
                        for (c in 0 until dimension) {
                            val i = r * dimension + c
                            if (c + 1 < dimension) {
                                deltaSum += abs(values[i] - values[i + 1])
                                edges++
                            }
                            if (r + 1 < dimension) {
                                deltaSum += abs(values[i] - values[i + dimension])
                                edges++
                            }
                        }
                    }
                    val averageDelta = deltaSum.toDouble() / max(1, edges)
                    val smoothness = 1.0 - (averageDelta / range.toDouble())
                    if (smoothness >= 0.72) {
                        found.add(MapCandidate(offset, width, dimension, smoothness, minValue, maxValue))
                    }
                }
                offset += step
            }
        }
    }
    return found.sortedByDescending { it.score }.take(12)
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
                "Эвристический поиск плавных матриц 8×8 и 16×16 в 8- и 16-битных данных. Результаты — только кандидаты, не подтверждённые карты топлива или зажигания.",
                color = Color(0xFFFFC078),
                fontSize = 11.sp
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = {
                    val candidates = scanCalibrationCandidates(bytes)
                    report = if (candidates.isEmpty()) {
                        "Подходящих матриц по текущему критерию не найдено."
                    } else {
                        candidates.mapIndexed { i, item ->
                            "%02d  0x%06X  %dx%d  %d-бит  плавность %.2f  диапазон %d..%d".format(
                                i + 1, item.offset, item.dimension, item.dimension,
                                item.width * 8, item.score, item.min, item.max
                            )
                        }.joinToString("\n")
                    }
                }) { Text("Найти кандидаты") }
            }
            report?.let {
                Text(it, fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 16.sp)
            }
        }
    }
}
