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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.math.abs

private data class AxisSequence(
    val offset: Int,
    val width: Int,
    val count: Int,
    val bigEndian: Boolean,
    val ascending: Boolean,
    val values: IntArray,
    val monotonicity: Double,
    val distinct: Int,
    val span: Int,
    val score: Double
)

private fun readAxisValue(bytes: ByteArray, offset: Int, width: Int, bigEndian: Boolean): Int {
    val first = bytes[offset].toInt() and 0xFF
    if (width == 1) return first
    val second = bytes[offset + 1].toInt() and 0xFF
    return if (bigEndian) (first shl 8) or second else first or (second shl 8)
}

/**
 * Finds monotonic one-dimensional sequences that may be calibration axes.
 * The search deliberately starts after the first 0x1000 bytes to reduce
 * header/vector/code noise; this is a heuristic, not a proven M74 boundary.
 */
private fun detectAxisSequences(bytes: ByteArray): List<AxisSequence> {
    if (bytes.size < 0x1010) return emptyList()
    val found = ArrayList<AxisSequence>()
    val startOffset = 0x1000
    val configurations = listOf(
        Triple(1, false, 8),
        Triple(1, false, 16),
        Triple(2, false, 8),
        Triple(2, false, 16),
        Triple(2, true, 8),
        Triple(2, true, 16)
    )

    for ((width, bigEndian, count) in configurations) {
        val byteCount = width * count
        var offset = startOffset
        val step = width
        while (offset + byteCount <= bytes.size) {
            val values = IntArray(count) { i -> readAxisValue(bytes, offset + i * width, width, bigEndian) }
            var up = 0
            var down = 0
            var nonEqual = 0
            var distinct = 1
            var minValue = values[0]
            var maxValue = values[0]
            for (i in 1 until values.size) {
                val previous = values[i - 1]
                val current = values[i]
                if (current > previous) up++
                if (current < previous) down++
                if (current != previous) {
                    nonEqual++
                    distinct++
                }
                if (current < minValue) minValue = current
                if (current > maxValue) maxValue = current
            }
            val ascending = up >= down
            val monotonicSteps = maxOf(up, down)
            val monotonicity = monotonicSteps.toDouble() / (count - 1)
            val span = maxValue - minValue
            val minSpan = if (width == 1) 8 else 64
            if (monotonicity >= 0.875 && nonEqual >= count - 2 && span >= minSpan) {
                val uniqueness = (distinct.toDouble() / count).coerceIn(0.0, 1.0)
                val rangeScore = (span.toDouble() / if (width == 1) 255.0 else 4095.0).coerceIn(0.0, 1.0)
                val score = monotonicity * 0.65 + uniqueness * 0.20 + rangeScore * 0.15
                found.add(
                    AxisSequence(
                        offset, width, count, bigEndian, ascending, values,
                        monotonicity, distinct, span, score
                    )
                )
            }
            offset += step
        }
    }

    val selected = ArrayList<AxisSequence>()
    for (candidate in found.sortedByDescending { it.score }) {
        val duplicate = selected.any { prior ->
            prior.width == candidate.width &&
                prior.count == candidate.count &&
                prior.bigEndian == candidate.bigEndian &&
                abs(prior.offset - candidate.offset) < candidate.width * candidate.count
        }
        if (!duplicate) selected.add(candidate)
        if (selected.size >= 80) break
    }
    return selected
}

private fun axisDetectionReport(files: List<Firmware>, results: Map<String, List<AxisSequence>>): String = buildString {
    appendLine("M74 ANALYZER — ПОИСК КАНДИДАТОВ ОСЕЙ")
    appendLine("Файлов: ${files.size}")
    appendLine("Проверены последовательности: 8 и 16 значений; 8/16 бит; LE/BE.")
    appendLine("Начало сканирования: 0x001000 (эвристический отсев начальной служебной области).")
    appendLine()
    for (file in files) {
        val candidates = results[file.name].orEmpty()
        appendLine("${file.name}: найдено ${candidates.size} кандидатов")
        candidates.take(12).forEachIndexed { index, axis ->
            val direction = if (axis.ascending) "возрастание" else "убывание"
            val values = axis.values.joinToString(",")
            appendLine(
                "#${index + 1}  0x${axis.offset.toString(16).uppercase().padStart(6, '0')}  " +
                    "${axis.count} знач.  ${axis.width * 8}-бит  ${if (axis.bigEndian) "BE" else "LE"}  " +
                    "$direction  монотонность ${"%.2f".format(java.util.Locale.US, axis.monotonicity)}  " +
                    "размах ${axis.span}  score ${"%.2f".format(java.util.Locale.US, axis.score)}"
            )
            appendLine("    $values")
        }
        if (candidates.isEmpty()) appendLine("  Последовательности, прошедшие фильтр, не найдены.")
        appendLine()
    }
    appendLine("ИНТЕРПРЕТАЦИЯ")
    appendLine("Это только монотонные последовательности, которые МОГУТ быть осями таблиц.")
    appendLine("Score — эвристический балл, не вероятность. Сырые значения не переведены в RPM, %, °C или другие единицы.")
    appendLine("Для подтверждения оси нужно связать её с конкретной матрицей, проверить соседние данные, повторяемость между прошивками и формат масштабирования.")
    appendLine("Начальный диапазон 0x000000–0x000FFF пропущен только для снижения ложных срабатываний; это не утверждение о структуре всех BIN.")
    appendLine("Исходные файлы не изменяются; калибровка и файл для записи не создаются.")
}

@Composable
internal fun AxisDetectorCard(files: List<Firmware>, panel: Color, accent: Color) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var report by remember(files) { mutableStateOf<String?>(null) }
    var scanning by remember(files) { mutableStateOf(false) }

    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("РАСПОЗНАВАНИЕ КАНДИДАТОВ ОСЕЙ", color = accent)
            Text(
                "Ищет монотонные последовательности из 8 или 16 значений, которые могут использоваться как оси X/Y. Проверяются 8- и 16-битные числа, LE и BE.",
                color = Color.LightGray,
                fontSize = 12.sp
            )
            Text("Загружено прошивок: ${files.size}")
            Button(
                enabled = files.isNotEmpty() && !scanning,
                onClick = {
                    scanning = true
                    report = "Идёт поиск последовательностей…"
                    scope.launch {
                        val result = withContext(Dispatchers.Default) {
                            val detected = files.associate { it.name to detectAxisSequences(it.bytes) }
                            axisDetectionReport(files, detected)
                        }
                        report = result
                        scanning = false
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text(if (scanning) "Сканирование…" else "Найти возможные оси") }

            report?.let { result ->
                Text(result, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 14.sp)
                OutlinedButton(
                    onClick = {
                        val intent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "M74 Analyzer — кандидаты осей")
                            putExtra(Intent.EXTRA_TEXT, result)
                        }
                        context.startActivity(Intent.createChooser(intent, "Сохранить или отправить отчёт"))
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Экспортировать отчёт осей") }
            }
            Text(
                "Обнаружение монотонной последовательности не доказывает, что это обороты, нагрузка или температура. Физические единицы появятся только после подтверждения формулы пересчёта.",
                color = Color(0xFFFFC078),
                fontSize = 11.sp
            )
        }
    }
}
