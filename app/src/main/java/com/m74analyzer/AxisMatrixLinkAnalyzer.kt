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
import kotlin.math.abs

private data class LinkedAxis(
    val offset: Int,
    val width: Int,
    val count: Int,
    val bigEndian: Boolean,
    val ascending: Boolean,
    val values: List<Int>
)

private data class LinkedMatrix(
    val offset: Int,
    val rows: Int,
    val columns: Int,
    val bytesPerCell: Int,
    val diversity: Int,
    val fillRatio: Double
)

private data class AxisMatrixRelation(
    val file: String,
    val axis: LinkedAxis,
    val matrix: LinkedMatrix,
    val distance: Int,
    val score: Int,
    val reasons: List<String>
)

private fun linkedRead(bytes: ByteArray, offset: Int, width: Int, big: Boolean): Int {
    val a = bytes[offset].toInt() and 255
    if (width == 1) return a
    val b = bytes[offset + 1].toInt() and 255
    return if (big) (a shl 8) or b else a or (b shl 8)
}

private fun linkedAxes(bytes: ByteArray): List<LinkedAxis> {
    val result = ArrayList<LinkedAxis>()
    val configs = listOf(Triple(1, false, 8), Triple(1, false, 16),
        Triple(2, false, 8), Triple(2, false, 16), Triple(2, true, 8), Triple(2, true, 16))
    for ((width, big, count) in configs) {
        val size = width * count
        var offset = 0x1000
        while (offset + size <= bytes.size) {
            val values = (0 until count).map { linkedRead(bytes, offset + it * width, width, big) }
            val up = values.zipWithNext().count { it.second > it.first }
            val down = values.zipWithNext().count { it.second < it.first }
            val equal = values.zipWithNext().count { it.second == it.first }
            val span = (values.maxOrNull() ?: 0) - (values.minOrNull() ?: 0)
            val monotonic = maxOf(up, down).toDouble() / (count - 1)
            val distinct = values.distinct().size
            val obviousRamp = width == 1 && values.first() == 0 && values.last() == 255 &&
                values.zipWithNext().all { it.second - it.first == 17 }
            val suspiciousFullRange = width == 2 && span > 50000 && values.count { it > 60000 } >= 2
            if (monotonic >= 0.875 && equal <= 1 && distinct >= count - 2 &&
                span >= (if (width == 1) 8 else 64) && !obviousRamp && !suspiciousFullRange &&
                result.size < 240) {
                result.add(LinkedAxis(offset, width, count, big, up >= down, values))
            }
            offset += width
        }
    }
    return result.sortedBy { it.offset }.distinctBy { "${it.offset}:${it.width}:${it.count}:${it.bigEndian}" }
}

private fun linkedMatrix(bytes: ByteArray, offset: Int, rows: Int, columns: Int, cell: Int): LinkedMatrix? {
    val length = rows * columns * cell
    if (offset < 0 || offset + length > bytes.size) return null
    val seen = BooleanArray(256)
    var distinct = 0
    var fill = 0
    for (i in offset until offset + length) {
        val value = bytes[i].toInt() and 255
        if (!seen[value]) { seen[value] = true; distinct++ }
        if (value == 0 || value == 255) fill++
    }
    val ratio = fill.toDouble() / length
    if (distinct < 12 || ratio > 0.70) return null
    return LinkedMatrix(offset, rows, columns, cell, distinct, ratio)
}

private fun findAxisMatrixRelations(files: List<Firmware>): List<AxisMatrixRelation> {
    val all = ArrayList<AxisMatrixRelation>()
    for (file in files) {
        val bytes = file.bytes
        val axes = linkedAxes(bytes)
        for (axis in axes) {
            val axisEnd = axis.offset + axis.width * axis.count
            val shapes = listOf(8 to 8, 8 to 16, 16 to 8, 16 to 16)
                .filter { (r, c) -> axis.count == r || axis.count == c }
            for ((rows, columns) in shapes) for (cell in listOf(1, 2)) {
                val length = rows * columns * cell
                val offsets = linkedSetOf<Int>()
                for (gap in listOf(0, 1, 2, 4, 8, 16, 32, 64, 128, 256)) {
                    offsets.add(axisEnd + gap)
                    offsets.add(axis.offset - gap - length)
                }
                for (matrixOffset in offsets) {
                    val matrix = linkedMatrix(bytes, matrixOffset, rows, columns, cell) ?: continue
                    val distance = when {
                        matrixOffset >= axisEnd -> matrixOffset - axisEnd
                        matrixOffset + length <= axis.offset -> axis.offset - (matrixOffset + length)
                        else -> 0
                    }
                    if (distance > 256) continue
                    val reasons = mutableListOf<String>()
                    reasons.add("Размерность оси совпадает с одной из сторон матрицы")
                    reasons.add("Матрица содержит разнообразные данные")
                    if (distance <= 8) reasons.add("Ось расположена непосредственно рядом с матрицей")
                    if (axis.width == cell) reasons.add("Ширина элемента оси совпадает с шириной ячейки")
                    val score = (if (distance <= 8) 35 else if (distance <= 32) 25 else 10) +
                        (if (axis.width == cell) 20 else 0) +
                        (matrix.diversity.coerceAtMost(64) * 25 / 64) +
                        ((1.0 - matrix.fillRatio) * 20).toInt()
                    all.add(AxisMatrixRelation(file.name, axis, matrix, distance, score, reasons))
                }
            }
        }
    }
    return all.sortedWith(compareByDescending<AxisMatrixRelation> { it.score }
        .thenBy { it.distance }).distinctBy {
        "${it.file}:${it.axis.offset}:${it.matrix.offset}:${it.matrix.rows}:${it.matrix.columns}:${it.matrix.bytesPerCell}"
    }.take(120)
}

private fun axisMatrixReport(files: List<Firmware>, relations: List<AxisMatrixRelation>): String = buildString {
    appendLine("M74 ANALYZER — СВЯЗЬ КАНДИДАТОВ ОСЕЙ С МАТРИЦАМИ")
    appendLine("Файлов: ${files.size}; найдено связей-кандидатов: ${relations.size}")
    appendLine("Ищутся матрицы 8×8, 8×16, 16×8 и 16×16 с 8-/16-битными ячейками в пределах 256 байт от оси.")
    appendLine("Оценка — эвристический рейтинг структурного соседства, не вероятность и не подтверждение назначения.")
    appendLine()
    for (file in files) {
        val rows = relations.filter { it.file == file.name }.take(12)
        appendLine(file.name + ": " + rows.size + " показано")
        for ((i, item) in rows.withIndex()) {
            val axis = item.axis
            val matrix = item.matrix
            appendLine("#${i + 1} score ${item.score}/100")
            appendLine("  Ось: 0x${axis.offset.toString(16).uppercase()} • ${axis.count} знач. • ${axis.width * 8}-бит ${if (axis.bigEndian) "BE" else "LE"} • ${if (axis.ascending) "↑" else "↓"}")
            appendLine("  Значения: ${axis.values.joinToString(",")}")
            appendLine("  Матрица: 0x${matrix.offset.toString(16).uppercase()} • ${matrix.rows}×${matrix.columns} • ячейка ${matrix.bytesPerCell * 8}-бит")
            appendLine("  Расстояние: ${item.distance} байт • уникальных байтов: ${matrix.diversity} • 00/FF: ${"%.0f".format(java.util.Locale.US, matrix.fillRatio * 100)}%")
            appendLine("  Признаки: ${item.reasons.joinToString("; ")}")
        }
        if (rows.isEmpty()) appendLine("  Подходящих соседних пар не найдено.")
        appendLine()
    }
    appendLine("ОГРАНИЧЕНИЯ")
    appendLine("Соседство и подходящая размерность могут возникать случайно. Значения матрицы не интерпретируются как топливо, зажигание или нагрузка.")
    appendLine("Межфайловое соответствие адресов пока не считается доказанным: для него нужны структурное выравнивание и проверка содержимого.")
    appendLine("Исходные BIN не изменяются; калибровка и файл для записи не создаются.")
}

@Composable
internal fun AxisMatrixLinkCard(files: List<Firmware>, panel: Color, accent: Color) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var report by remember(files) { mutableStateOf<String?>(null) }
    var scanning by remember(files) { mutableStateOf(false) }
    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("СВЯЗЬ ОСЕЙ С МАТРИЦАМИ", color = accent)
            Text("Сопоставляет монотонные последовательности с соседними матрицами по размерности, формату и расстоянию.", color = Color.LightGray, fontSize = 12.sp)
            Text("Загружено прошивок: ${files.size}")
            Button(enabled = files.isNotEmpty() && !scanning, onClick = {
                scanning = true
                report = "Идёт поиск связей…"
                scope.launch {
                    try {
                        val result = withContext(Dispatchers.Default) {
                            val relations = findAxisMatrixRelations(files)
                            axisMatrixReport(files, relations)
                        }
                        report = result
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (error: Exception) {
                        report = "АНАЛИЗ НЕ ЗАВЕРШЁН\\nПричина: ${error::class.java.simpleName}: ${error.message ?: \"нет подробностей\"}\\nИсходные BIN не изменены."
                    } finally {
                        scanning = false
                    }
                }
            }, modifier = Modifier.fillMaxWidth()) { Text(if (scanning) "Анализ…" else "Найти связи осей и матриц") }
            report?.let { output ->
                Text(output, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 14.sp)
                OutlinedButton(onClick = {
                    val intent = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(Intent.EXTRA_SUBJECT, "M74 Analyzer — связь осей с матрицами")
                        putExtra(Intent.EXTRA_TEXT, output)
                    }
                    context.startActivity(Intent.createChooser(intent, "Экспортировать отчёт"))
                }, modifier = Modifier.fillMaxWidth()) { Text("Экспортировать отчёт") }
            }
            Text("Рейтинг не подтверждает физический смысл таблицы. Не используйте результаты для изменения прошивки без проверки формата и масштабирования.", color = Color(0xFFFFC078), fontSize = 11.sp)
        }
    }
}
