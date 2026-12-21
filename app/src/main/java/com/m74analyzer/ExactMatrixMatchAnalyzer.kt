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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private data class ExactMatrixMatch(
    val fileA: String,
    val fileB: String,
    val offsetA: Int,
    val offsetB: Int,
    val rows: Int,
    val columns: Int,
    val bytesPerCell: Int,
    val distinctBytes: Int,
    val score: Int
)

private data class MatrixShape(val rows: Int, val columns: Int) {
    val cells: Int get() = rows * columns
}

private val exactMatrixShapes = listOf(
    MatrixShape(8, 8),
    MatrixShape(8, 16),
    MatrixShape(16, 16)
)

/**
 * Finds byte-identical windows having common calibration-table dimensions.
 * This deliberately reports candidates, not confirmed maps: executable code,
 * constants and other data can also contain identical windows.
 */
private fun findExactMatrixCandidates(files: List<Firmware>): List<ExactMatrixMatch> {
    if (files.size < 2) return emptyList()
    val found = ArrayList<ExactMatrixMatch>()
    val interpretations = mapOf(
        64 to listOf(Triple(8, 8, 1)),
        128 to listOf(Triple(8, 16, 1), Triple(8, 8, 2)),
        256 to listOf(Triple(16, 16, 1), Triple(8, 16, 2)),
        512 to listOf(Triple(16, 16, 2))
    )

    // Build one compact index per file and window length, then reuse it for
    // every file pair. This avoids repeating expensive sorts for each pair.
    for ((length, layouts) in interpretations) {
        val indexes = files.map { file ->
            if (file.bytes.size < length) null else buildPackedIndex(file.bytes, length)
        }
        for (aIndex in 0 until files.lastIndex) {
            val a = files[aIndex]
            if (a.bytes.size < length) continue
            for (bIndex in aIndex + 1 until files.size) {
                val b = files[bIndex]
                val packed = indexes[bIndex] ?: continue
                var pairCount = 0
                val power = rollingPower(length)
                var hash = initialRollingHash(a.bytes, length)
                val aCount = a.bytes.size - length + 1
                for (offsetA in 0 until aCount) {
                    if (offsetA > 0) {
                        hash = nextRollingHash(hash, a.bytes[offsetA - 1], a.bytes[offsetA + length - 1], power)
                    }
                    val lower = lowerBoundPacked(packed, hash)
                    val upper = upperBoundPacked(packed, hash)
                    var cursor = lower
                    var checked = 0
                    while (cursor < upper && checked < 8) {
                        val offsetB = (packed[cursor] and 0xFFFFFFFFL).toInt()
                        if (sameBytes(a.bytes, offsetA, b.bytes, offsetB, length)) {
                            val diversity = byteDiversity(a.bytes, offsetA, length)
                            if (diversity >= 10) {
                                for (layout in layouts) {
                                    val (rows, columns, bytesPerCell) = layout
                                    val score = diversity * 3 +
                                        (if (bytesPerCell == 2) 2 else 0) +
                                        (if (rows == columns) 2 else 0)
                                    found.add(
                                        ExactMatrixMatch(
                                            a.name, b.name, offsetA, offsetB,
                                            rows, columns, bytesPerCell, diversity, score
                                        )
                                    )
                                }
                                pairCount++
                            }
                        }
                        cursor++
                        checked++
                    }
                    if (pairCount >= 120) break
                }
            }
        }
    }

    // Collapse heavily overlapping windows so one repeated code/data region
    // does not flood the report with nearly identical offsets.
    val selected = ArrayList<ExactMatrixMatch>()
    for (candidate in found.sortedByDescending { it.score }) {
        val duplicate = selected.any { prior ->
            prior.fileA == candidate.fileA && prior.fileB == candidate.fileB &&
                prior.rows == candidate.rows && prior.columns == candidate.columns &&
                prior.bytesPerCell == candidate.bytesPerCell &&
                kotlin.math.abs(prior.offsetA - candidate.offsetA) < candidate.rows * candidate.columns * candidate.bytesPerCell &&
                kotlin.math.abs(prior.offsetB - candidate.offsetB) < candidate.rows * candidate.columns * candidate.bytesPerCell
        }
        if (!duplicate) selected.add(candidate)
    }
    return selected.sortedByDescending { it.score }.take(100)
}

private fun buildPackedIndex(bytes: ByteArray, length: Int): LongArray {
    val count = bytes.size - length + 1
    val packed = LongArray(count)
    val power = rollingPower(length)
    var hash = initialRollingHash(bytes, length)
    packed[0] = packHashOffset(hash, 0)
    for (offset in 1 until count) {
        hash = nextRollingHash(hash, bytes[offset - 1], bytes[offset + length - 1], power)
        packed[offset] = packHashOffset(hash, offset)
    }
    java.util.Arrays.sort(packed)
    return packed
}

private const val ROLLING_BASE = 257L
private const val ROLLING_MASK = 0x7FFFFFFFL

private fun rollingPower(length: Int): Long {
    var value = 1L
    repeat((length - 1).coerceAtLeast(0)) {
        value = (value * ROLLING_BASE) and ROLLING_MASK
    }
    return value
}

private fun initialRollingHash(bytes: ByteArray, length: Int): Long {
    var hash = 0L
    for (i in 0 until length) {
        hash = (hash * ROLLING_BASE + (bytes[i].toInt() and 0xFF)) and ROLLING_MASK
    }
    return hash
}

private fun nextRollingHash(hash: Long, outgoing: Byte, incoming: Byte, power: Long): Long {
    val removed = ((outgoing.toInt() and 0xFF) * power) and ROLLING_MASK
    return (((hash - removed) and ROLLING_MASK) * ROLLING_BASE +
        (incoming.toInt() and 0xFF)) and ROLLING_MASK
}

private fun packHashOffset(hash: Long, offset: Int): Long =
    ((hash and ROLLING_MASK) shl 32) or (offset.toLong() and 0xFFFFFFFFL)

private fun lowerBoundPacked(values: LongArray, hash: Long): Int {
    val target = hash and ROLLING_MASK
    var low = 0
    var high = values.size
    while (low < high) {
        val mid = (low + high) ushr 1
        val current = values[mid] ushr 32
        if (current < target) low = mid + 1 else high = mid
    }
    return low
}

private fun upperBoundPacked(values: LongArray, hash: Long): Int {
    val target = hash and ROLLING_MASK
    var low = 0
    var high = values.size
    while (low < high) {
        val mid = (low + high) ushr 1
        val current = values[mid] ushr 32
        if (current <= target) low = mid + 1 else high = mid
    }
    return low
}

private fun sameBytes(a: ByteArray, offsetA: Int, b: ByteArray, offsetB: Int, length: Int): Boolean {
    for (i in 0 until length) if (a[offsetA + i] != b[offsetB + i]) return false
    return true
}

private fun byteDiversity(bytes: ByteArray, offset: Int, length: Int): Int {
    val seen = BooleanArray(256)
    var count = 0
    var zero = 0
    var ff = 0
    for (i in offset until offset + length) {
        val value = bytes[i].toInt() and 0xFF
        if (!seen[value]) {
            seen[value] = true
            count++
        }
        if (value == 0) zero++
        if (value == 0xFF) ff++
    }
    if (zero > length * 3 / 4 || ff > length * 3 / 4) return 0
    return count
}

private fun exactMatrixReport(files: List<Firmware>, matches: List<ExactMatrixMatch>): String = buildString {
    appendLine("M74 ANALYZER — ПОИСК ПОБАЙТНО ОДИНАКОВЫХ МАТРИЦ")
    appendLine("Файлов: ${files.size}; сравнений: ${files.size * (files.size - 1) / 2}")
    appendLine("Проверены формы: 8x8, 8x16, 16x16; ширина элемента: 8 и 16 бит.")
    appendLine("Найдено кандидатов после фильтрации и объединения перекрытий: ${matches.size}")
    appendLine()
    if (matches.isEmpty()) {
        appendLine("Совпадающих матриц-кандидатов не найдено.")
        appendLine("Это не доказывает отсутствие одинаковых калибровок: таблица может иметь другую форму, кодировку, масштабирование или быть разделена на части.")
    } else {
        matches.forEachIndexed { index, item ->
            appendLine("#${index + 1} ${item.rows}x${item.columns}, ${item.bytesPerCell * 8}-бит")
            appendLine("  ${item.fileA} @ 0x${item.offsetA.toString(16).uppercase().padStart(6, '0')}")
            appendLine("  ${item.fileB} @ 0x${item.offsetB.toString(16).uppercase().padStart(6, '0')}")
            appendLine("  Совпадение: ${item.rows * item.columns * item.bytesPerCell} байт; разных байтовых значений: ${item.distinctBytes}")
        }
    }
    appendLine()
    appendLine("ВАЖНО: побайтное совпадение подтверждает только идентичность найденного фрагмента.")
    appendLine("Оно не доказывает, что фрагмент является топливной картой: совпадать могут код, константы и другие данные.")
    appendLine("Смещения указаны внутри BIN, не являются абсолютными адресами памяти ЭБУ.")
    appendLine("Исходные файлы не изменяются; прошивка не создаётся.")
}

@Composable
internal fun ExactMatrixMatchCard(files: List<Firmware>, panel: Color, accent: Color) {
    val context = LocalContext.current
    var report by remember(files) { mutableStateOf<String?>(null) }
    Card(colors = CardDefaults.cardColors(containerColor = panel)) {
        Column(
            Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text("ПОИСК ОДИНАКОВЫХ МАТРИЦ", color = accent)
            Text(
                "Ищет побайтно одинаковые фрагменты типичных размеров таблиц между всеми загруженными BIN, даже если они находятся по разным смещениям.",
                color = Color.LightGray,
                fontSize = 12.sp
            )
            Text("Загружено файлов: ${files.size}")
            Button(
                onClick = {
                    val matches = findExactMatrixCandidates(files)
                    report = exactMatrixReport(files, matches)
                },
                enabled = files.size >= 2,
                modifier = Modifier.fillMaxWidth()
            ) { Text("Найти одинаковые матрицы") }
            if (files.size < 2) {
                Text("Добавьте минимум две прошивки в пакетный анализ.", color = Color(0xFFFFC078), fontSize = 12.sp)
            }
            report?.let { result ->
                Text(result, fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 15.sp)
                OutlinedButton(
                    onClick = {
                        val intent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "M74 Analyzer — одинаковые матрицы")
                            putExtra(Intent.EXTRA_TEXT, result)
                        }
                        context.startActivity(Intent.createChooser(intent, "Сохранить или отправить отчёт"))
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Экспортировать отчёт") }
            }
            Text(
                "Это поиск кандидатов, а не автоматическое распознавание топливных карт. Назначение каждой таблицы требует отдельной проверки.",
                color = Color(0xFFFFC078),
                fontSize = 12.sp
            )
        }
    }
}
