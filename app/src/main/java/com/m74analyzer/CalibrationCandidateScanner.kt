package com.m74analyzer

import android.content.Intent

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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.platform.LocalContext
import java.security.MessageDigest
import java.util.zip.CRC32
import kotlin.math.abs
import kotlin.math.max
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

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
    // Merge duplicate windows even when the detector found the same byte region
    // using a different matrix dimension or 16-bit byte order.
    val deduplicated = ArrayList<MapCandidate>()
    for (candidate in found.sortedByDescending { it.score }) {
        val candidateEnd = candidate.offset + candidate.byteCount
        val duplicate = deduplicated.any { kept ->
            if (kept.width != candidate.width) {
                false
            } else {
                val keptEnd = kept.offset + kept.byteCount
                val overlap = (minOf(keptEnd, candidateEnd) - max(kept.offset, candidate.offset)).coerceAtLeast(0)
                val smallerSize = minOf(kept.byteCount, candidate.byteCount)
                val overlapRatio = if (smallerSize == 0) 0.0 else overlap.toDouble() / smallerSize
                // Require near-total containment of the smaller window: adjacent
                // tables are retained, while shifted/alternate interpretations collapse.
                overlapRatio >= 0.90
            }
        }
        if (!duplicate) deduplicated.add(candidate)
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


private fun buildCandidateAnalysisReport(
    first: ByteArray,
    second: ByteArray?,
    secondName: String?,
    candidates: List<MapCandidate>
): String {
    fun crc(bytes: ByteArray) = CRC32().apply { update(bytes) }.value.toString(16).uppercase().padStart(8, '0')
    fun sha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it) }
    fun markers(bytes: ByteArray): String {
        val content = bytes.toString(Charsets.ISO_8859_1)
        val id = Regex("I\\d{3}[A-Z]{2}\\d{2}").find(content)?.value ?: "не найден"
        val date = Regex("\\d{2}-\\d{2}-\\d{4}").find(content)?.value ?: "не найдена"
        return "${id}; дата ${date}"
    }
    val otherCandidates = second?.let { scanCalibrationCandidates(it) }.orEmpty()
    val common = second?.let { minOf(first.size, it.size) } ?: 0
    val changedBytes = second?.let { b -> (0 until common).count { first[it] != b[it] } }
    return buildString {
        appendLine("M74 ANALYZER — ОТЧЁТ АНАЛИЗА BIN")
        appendLine("Дата формирования: ${java.time.LocalDateTime.now()}")
        appendLine()
        appendLine("ПЕРВАЯ ПРОШИВКА")
        appendLine("Размер: ${first.size} байт")
        appendLine("CRC32: ${crc(first)}")
        appendLine("SHA-256: ${sha(first)}")
        appendLine("Маркеры: ${markers(first)}")
        appendLine()
        if (second != null) {
            appendLine("ВТОРАЯ ПРОШИВКА: ${secondName ?: "second.bin"}")
            appendLine("Размер: ${second.size} байт")
            appendLine("CRC32: ${crc(second)}")
            appendLine("SHA-256: ${sha(second)}")
            appendLine("Маркеры: ${markers(second)}")
            appendLine("Различающихся байт в общей области: $changedBytes из $common")
            appendLine("Разница размера: ${second.size - first.size} байт")
            appendLine("Кандидатов во второй прошивке: ${otherCandidates.size}")
            appendLine()
        }
        appendLine("НАЙДЕННЫЕ КАНДИДАТЫ ПЕРВОЙ ПРОШИВКИ: ${candidates.size}")
        candidates.forEachIndexed { index, item ->
            appendLine("%02d  смещение 0x%06X  %dx%d  %d бит  %s  score %.3f  горизонталь %.3f  вертикаль %.3f  P5..P95 %d..%d".format(
                index + 1, item.offset, item.dimension, item.dimension, item.width * 8,
                if (item.bigEndian) "BE" else "LE", item.score, item.horizontal,
                item.vertical, item.low, item.high
            ))
        }
        if (second != null) {
            appendLine()
            appendLine("СОПОСТАВЛЕНИЕ ПОХОЖИХ КАНДИДАТОВ")
            candidates.forEach { a ->
                val match = otherCandidates.filter {
                    it.width == a.width && it.dimension == a.dimension && it.bigEndian == a.bigEndian
                }.minByOrNull { abs(it.offset - a.offset) }
                    ?.takeIf { abs(it.offset - a.offset) <= max(a.byteCount, 256) }
                appendLine(if (match == null) {
                    "0x%06X — соответствие не найдено".format(a.offset)
                } else {
                    "0x%06X → 0x%06X; score %.3f → %.3f".format(
                        a.offset, match.offset, a.score, match.score
                    )
                })
            }
        }
        appendLine()
        appendLine("ОГРАНИЧЕНИЯ")
        appendLine("Кандидаты найдены статистической эвристикой. Score не является вероятностью.")
        appendLine("Размерность, адрес и сходство данных не подтверждают назначение таблицы.")
        appendLine("Значения не пересчитаны в физические единицы. Отчёт не изменяет BIN и не является готовой калибровкой.")
    }
}

private fun readMatrix(bytes: ByteArray, offset: Int, width: Int, dimension: Int, bigEndian: Boolean): IntArray? {
    val count = width * dimension * dimension
    if (offset < 0 || offset + count > bytes.size) return null
    return IntArray(dimension * dimension) { i -> readCell(bytes, offset + i * width, width, bigEndian) }
}

private fun buildMatrixComparisonReport(
    first: ByteArray,
    second: ByteArray,
    firstName: String?,
    secondName: String?,
    candidates: List<MapCandidate>
): String {
    val otherCandidates = scanCalibrationCandidates(second)
    return buildString {
        appendLine("M74 ANALYZER — СРАВНЕНИЕ КАНДИДАТОВ-МАТРИЦ")
        appendLine("Первый BIN: ${firstName ?: "first.bin"}")
        appendLine("Второй BIN: ${secondName ?: "second.bin"}")
        appendLine("Дата: ${java.time.LocalDateTime.now()}")
        appendLine()
        appendLine("СРАВНЕНИЕ ПО СОПОСТАВЛЕННЫМ МАТРИЦАМ")
        var matchedCount = 0
        var changedMaps = 0
        candidates.forEachIndexed { index, a ->
            val b = otherCandidates
                .filter { it.width == a.width && it.dimension == a.dimension && it.bigEndian == a.bigEndian }
                .minByOrNull { abs(it.offset - a.offset) }
                ?.takeIf { abs(it.offset - a.offset) <= max(a.byteCount, 256) }
            appendLine()
            appendLine("#${index + 1}  ${a.dimension}x${a.dimension}  ${a.width * 8}-бит  ${if (a.bigEndian) "BE" else "LE"}")
            if (b == null) {
                appendLine("Совпадающая матрица во втором BIN не найдена.")
                return@forEachIndexed
            }
            val left = readMatrix(first, a.offset, a.width, a.dimension, a.bigEndian)
            val right = readMatrix(second, b.offset, b.width, b.dimension, b.bigEndian)
            if (left == null || right == null || left.size != right.size) {
                appendLine("Не удалось прочитать обе матрицы целиком.")
                return@forEachIndexed
            }
            matchedCount++
            val deltas = left.indices.map { right[it] - left[it] }
            val changed = deltas.count { it != 0 }
            if (changed > 0) changedMaps++
            val absolute = deltas.map { abs(it) }
            appendLine("Смещение: 0x%06X → 0x%06X".format(a.offset, b.offset))
            appendLine("Изменено ячеек: $changed из ${left.size} (${"%.1f".format(java.util.Locale.US, changed * 100.0 / left.size)}%)")
            appendLine("Максимальная |Δ|: ${absolute.maxOrNull() ?: 0}")
            appendLine("Средняя |Δ|: ${"%.2f".format(java.util.Locale.US, absolute.average())}")
            appendLine("Диапазон первого BIN: ${left.minOrNull()}..${left.maxOrNull()}")
            appendLine("Диапазон второго BIN: ${right.minOrNull()}..${right.maxOrNull()}")
            if (changed > 0) {
                appendLine("Изменённые ячейки (строка, столбец: было → стало, Δ):")
                deltas.forEachIndexed { cell, delta ->
                    if (delta != 0) {
                        appendLine("  ${cell / a.dimension + 1},${cell % a.dimension + 1}: ${left[cell]} → ${right[cell]} (${if (delta > 0) "+" else ""}$delta)")
                    }
                }
            } else {
                appendLine("Значения матрицы совпадают.")
            }
        }
        appendLine()
        appendLine("ИТОГО: сопоставлено ${matchedCount} из ${candidates.size}; матриц с отличиями: $changedMaps.")
        appendLine("Важно: это сравнение сырых чисел по эвристически найденным участкам. Оно не определяет назначение таблиц, физические единицы или корректность калибровки.")
    }
}


private fun buildByteDiffReport(
    first: ByteArray,
    second: ByteArray,
    firstName: String?,
    secondName: String?
): String {
    val common = minOf(first.size, second.size)
    val changedOffsets = (0 until common).filter { first[it] != second[it] }
    val size = max(first.size, second.size)
    val allChanged = (changedOffsets + (common until size)).distinct().sorted()
    val clusters = ArrayList<MutableList<Int>>()
    allChanged.forEach { offset ->
        val last = clusters.lastOrNull()
        if (last == null || offset - last.last() > 17) clusters.add(mutableListOf(offset))
        else last.add(offset)
    }
    fun byteAt(bytes: ByteArray, offset: Int): String =
        if (offset in bytes.indices) "%02X".format(bytes[offset].toInt() and 0xFF) else "--"
    return buildString {
        appendLine("M74 ANALYZER — ПОБАЙТОВОЕ СРАВНЕНИЕ BIN")
        appendLine("Первый BIN: ${firstName ?: "first.bin"}")
        appendLine("Второй BIN: ${secondName ?: "second.bin"}")
        appendLine("Размеры: ${first.size} / ${second.size} байт")
        appendLine("Различающихся байт в общей области: ${changedOffsets.size}")
        appendLine("Разница размера: ${second.size - first.size} байт")
        appendLine("Групп различий с контекстом: ${clusters.size}")
        appendLine()
        if (allChanged.isEmpty()) {
            appendLine("Бинарные данные полностью совпадают.")
        } else {
            clusters.forEachIndexed { index, offsets ->
                val firstDiff = offsets.first()
                val lastDiff = offsets.last()
                val from = (firstDiff - 8).coerceAtLeast(0)
                val to = (lastDiff + 8).coerceAtMost(size - 1)
                val changedSet = offsets.toHashSet()
                appendLine("ГРУППА ${index + 1}: 0x%06X..0x%06X; изменённых байт: ${offsets.size}".format(firstDiff, lastDiff))
                appendLine("Смещение       BIN 1  BIN 2  Статус")
                val shownEnd = minOf(to, from + 255)
                for (offset in from..shownEnd) {
                    appendLine("0x%06X       %s     %s     %s".format(
                        offset, byteAt(first, offset), byteAt(second, offset),
                        if (offset in changedSet) "ИЗМЕНЁН" else "контекст"
                    ))
                }
                if (shownEnd < to) appendLine("… контекст сокращён; полный диапазон до 0x%06X".format(to))
                appendLine()
            }
        }
        appendLine("ОГРАНИЧЕНИЯ")
        appendLine("Отчёт показывает только различия байтов и соседний контекст. Он не определяет, являются ли байты калибровками, кодом, контрольными суммами или служебными данными.")
        appendLine("Не изменяет исходные BIN и не формирует прошивку для записи в ЭБУ.")
    }
}

private fun buildChangedRegionAnalysisReport(
    first: ByteArray,
    second: ByteArray,
    firstName: String?,
    secondName: String?
): String {
    val common = minOf(first.size, second.size)
    val changed = (0 until common).filter { first[it] != second[it] }
    val groups = mutableListOf<MutableList<Int>>()
    changed.forEach { offset ->
        val last = groups.lastOrNull()
        if (last == null || offset - last.last() > 1) groups.add(mutableListOf(offset))
        else last.add(offset)
    }
    fun u(bytes: ByteArray, offset: Int): Long =
        if (offset in bytes.indices) bytes[offset].toLong() and 0xFFL else 0L
    fun word(bytes: ByteArray, offset: Int, width: Int, big: Boolean): Long? {
        if (offset < 0 || offset + width > bytes.size) return null
        var value = 0L
        for (i in 0 until width) {
            val index = if (big) offset + i else offset + width - 1 - i
            value = (value shl 8) or u(bytes, index)
        }
        return value
    }
    fun ascii(bytes: ByteArray, from: Int, to: Int): String =
        (from until to).joinToString("") { pos ->
            val v = u(bytes, pos).toInt()
            if (v in 32..126) v.toChar().toString() else "."
        }
    fun entropy(bytes: ByteArray, from: Int, to: Int): Double {
        if (to <= from) return 0.0
        val counts = IntArray(256)
        for (i in from until to) counts[u(bytes, i).toInt()]++
        val n = (to - from).toDouble()
        return counts.filter { it > 0 }.sumOf { count ->
            val p = count / n
            -p * (kotlin.math.ln(p) / kotlin.math.ln(2.0))
        }
    }
    return buildString {
        appendLine("M74 ANALYZER — ЛОКАЛЬНЫЙ АНАЛИЗ ОБЛАСТЕЙ ИЗМЕНЕНИЙ")
        appendLine("Первый BIN: ${firstName ?: "first.bin"}")
        appendLine("Второй BIN: ${secondName ?: "second.bin"}")
        appendLine("Размеры: ${first.size} / ${second.size}; различий: ${changed.size}")
        appendLine("Метод: контекст ±32 байта; ASCII, энтропия и сырые 8/16/32-битные представления.")
        appendLine()
        if (groups.isEmpty()) appendLine("Различающихся байтов в общей области нет.")
        groups.forEachIndexed { index, offsets ->
            val start = offsets.first()
            val end = offsets.last()
            val from = (start - 32).coerceAtLeast(0)
            val to = (end + 33).coerceAtMost(common)
            appendLine("ОБЛАСТЬ ${index + 1}: 0x%06X..0x%06X".format(start, end))
            appendLine("Изменённые байты:")
            offsets.forEach { pos ->
                appendLine("  0x%06X: %02X → %02X".format(pos, u(first, pos), u(second, pos)))
            }
            appendLine("ASCII BIN 1: ${ascii(first, from, to)}")
            appendLine("ASCII BIN 2: ${ascii(second, from, to)}")
            appendLine("Энтропия окна BIN 1 / BIN 2: %.2f / %.2f бит/байт".format(
                entropy(first, from, to), entropy(second, from, to)
            ))
            appendLine("Числовые представления с начала изменённого участка:")
            for (width in intArrayOf(1, 2, 4)) {
                for (big in if (width == 1) listOf(false) else listOf(false, true)) {
                    val label = when (width) {
                        1 -> "8-bit"
                        2 -> if (big) "16-bit BE" else "16-bit LE"
                        else -> if (big) "32-bit BE" else "32-bit LE"
                    }
                    val a = word(first, start, width, big)
                    val b = word(second, start, width, big)
                    if (a != null && b != null) {
                        appendLine("  ${label}: ${a} → ${b}; Δ ${b - a}")
                    }
                }
            }
            appendLine("Контекст HEX (BIN 1 / BIN 2):")
            var pos = from
            while (pos < to) {
                val lineEnd = minOf(pos + 16, to)
                val left = (pos until lineEnd).joinToString(" ") { "%02X".format(u(first, it)) }
                val right = (pos until lineEnd).joinToString(" ") { "%02X".format(u(second, it)) }
                appendLine("  %06X  %s".format(pos, left))
                appendLine("         %s".format(right))
                pos = lineEnd
            }
            appendLine()
        }
        appendLine("ИНТЕРПРЕТАЦИЯ")
        appendLine("Числа показаны как возможные беззнаковые 8/16/32-битные значения в двух порядках байтов. Это не доказывает, что они являются параметрами двигателя.")
        appendLine("Энтропия и ASCII помогают отличать текстовые/структурные участки от разнообразных данных, но не распознают код или калибровку.")
        appendLine("Проверка контрольной суммы требует знания алгоритма, охвата данных и расположения поля; по одному дампу её нельзя достоверно подтвердить.")
        appendLine("BIN не изменяются. Отчёт не создаёт файл для записи в ЭБУ.")
    }
}


private data class ComplementPair(val offset: Int, val littleValue: Int, val littleInverse: Int, val isPlaceholder: Boolean)

private fun findComplementPairs(bytes: ByteArray): List<ComplementPair> {
    val result = ArrayList<ComplementPair>()
    fun u(pos: Int) = bytes[pos].toInt() and 0xFF
    for (offset in 0 until (bytes.size - 3).coerceAtLeast(0)) {
        val a = u(offset) or (u(offset + 1) shl 8)
        val b = u(offset + 2) or (u(offset + 3) shl 8)
        if (b == (a xor 0xFFFF)) {
            val filler = a == 0x0000 || a == 0xFFFF || a == 0x00FF || a == 0xFF00
            result.add(ComplementPair(offset, a, b, filler))
        }
    }
    return result
}

private fun buildStructuralPatternReport(first: ByteArray, second: ByteArray?): String {
    fun u16(bytes: ByteArray, offset: Int) =
        (bytes[offset].toInt() and 255) or ((bytes[offset + 1].toInt() and 255) shl 8)
    data class RepeatedWord(val value: Int, val count: Int, val offsets: List<Int>)
    fun repeatedWords(bytes: ByteArray): List<RepeatedWord> {
        val counts = HashMap<Int, Int>()
        val samples = HashMap<Int, MutableList<Int>>()
        var pos = 0
        while (pos + 1 < bytes.size) {
            val value = u16(bytes, pos)
            if (value != 0x0000 && value != 0xFFFF && value != 0x00FF && value != 0xFF00) {
                counts[value] = (counts[value] ?: 0) + 1
                val addresses = samples.getOrPut(value) { ArrayList() }
                if (addresses.size < 8) addresses.add(pos)
            }
            pos += 2
        }
        return counts.entries.asSequence().filter { it.value >= 4 }
            .sortedByDescending { it.value }.take(12)
            .map { RepeatedWord(it.key, it.value, samples[it.key].orEmpty()) }.toList()
    }

    val allPairs = findComplementPairs(first)
    val pairs = allPairs.filterNot { it.isPlaceholder }
    val secondPairs = second?.let { findComplementPairs(it) }.orEmpty()
    val secondByOffset = secondPairs.associateBy { it.offset }
    val changedPairs = pairs.mapNotNull { a ->
        val b = secondByOffset[a.offset]
        if (b != null && (a.littleValue != b.littleValue || a.littleInverse != b.littleInverse)) a to b else null
    }
    val repeats = repeatedWords(first)
    return buildString {
        appendLine("M74 ANALYZER — СТРУКТУРНЫЕ ПАРЫ И ПОВТОРЫ")
        appendLine("Первый BIN: ${first.size} байт")
        if (second != null) appendLine("Второй BIN: ${second.size} байт")
        appendLine()
        appendLine("ПАРЫ «16-БИТНОЕ ЗНАЧЕНИЕ + ИНВЕРСИЯ»")
        appendLine("Уникальных физических пар в первом BIN: ${allPairs.size}")
        appendLine("После исключения заполнителей: ${pairs.size}")
        if (second != null) {
            appendLine("Уникальных физических пар во втором BIN: ${secondPairs.size}")
            appendLine("Заполнителей 0000/FFFF/00FF/FF00 в первом BIN: ${allPairs.count { it.isPlaceholder }}")
        }
        if (pairs.isEmpty()) appendLine("Незаполненные пары не найдены.")
        pairs.take(30).forEach { p ->
            val beA = ((p.littleValue and 255) shl 8) or (p.littleValue ushr 8)
            val beB = ((p.littleInverse and 255) shl 8) or (p.littleInverse ushr 8)
            val other = secondByOffset[p.offset]
            val suffix = if (other != null && (other.littleValue != p.littleValue || other.littleInverse != p.littleInverse))
                " | второй BIN: %04X/%04X".format(other.littleValue, other.littleInverse)
            else if (second != null && other == null) " | пара во втором BIN не найдена" else ""
            appendLine("0x%06X  LE %04X/%04X  BE %04X/%04X%s".format(p.offset, p.littleValue, p.littleInverse, beA, beB, suffix))
        }
        if (pairs.size > 30) appendLine("… показаны первые 30 из ${pairs.size}")
        if (second != null) {
            appendLine()
            appendLine("ИЗМЕНЁННЫЕ ПАРЫ НА ТОМ ЖЕ СМЕЩЕНИИ: ${changedPairs.size}")
            changedPairs.take(20).forEach { (a, b) ->
                appendLine("0x%06X LE: %04X/%04X → %04X/%04X".format(a.offset, a.littleValue, a.littleInverse, b.littleValue, b.littleInverse))
            }
            appendLine("Пар первого BIN без совпадения во втором на том же смещении: ${pairs.count { secondByOffset[it.offset] == null }}")
        }
        appendLine()
        appendLine("ПОВТОРЯЮЩИЕСЯ 16-БИТНЫЕ LE-ЗНАЧЕНИЯ")
        appendLine("Частота считается по всему файлу; ограничено только число выводимых адресов (до 8).")
        if (repeats.isEmpty()) appendLine("Значений с частотой 4 и более не найдено.")
        repeats.forEach { item ->
            appendLine("0x%04X  всего %d раз; адреса: %s".format(item.value, item.count, item.offsets.joinToString(", ") { "0x%06X".format(it) }))
        }
        appendLine()
        appendLine("ДИАГНОСТИКА ОБЛАСТИ 0x08A28A (±64 БАЙТА)")
        val focus = 0x08A28A
        val from = (focus - 64).coerceAtLeast(0)
        val to = minOf(first.size, focus + 68)
        if (focus + 3 >= first.size) appendLine("Область выходит за границы первого BIN.")
        else {
            val localPairs = pairs.filter { it.offset in (focus - 64)..(focus + 64) }
            if (localPairs.isEmpty()) appendLine("В этом окне незаполненные пары не найдены.")
            localPairs.forEach { p ->
                val b = secondByOffset[p.offset]
                appendLine("0x%06X: %04X/%04X".format(p.offset, p.littleValue, p.littleInverse) +
                    if (b != null && (b.littleValue != p.littleValue || b.littleInverse != p.littleInverse))
                        " → %04X/%04X".format(b.littleValue, b.littleInverse) else "")
            }
            appendLine("Контекст первого BIN:")
            var pos = from
            while (pos < to) {
                val lineEnd = minOf(pos + 16, to)
                appendLine("  %06X  %s".format(pos, (pos until lineEnd).joinToString(" ") { "%02X".format(first[it].toInt() and 255) }))
                pos = lineEnd
            }
            if (second != null && focus + 3 < second.size) {
                appendLine("Контекст второго BIN:")
                pos = from
                val secondTo = minOf(second.size, focus + 68)
                while (pos < secondTo) {
                    val lineEnd = minOf(pos + 16, secondTo)
                    appendLine("  %06X  %s".format(pos, (pos until lineEnd).joinToString(" ") { "%02X".format(second[it].toInt() and 255) }))
                    pos = lineEnd
                }
            }
        }
        appendLine()
        appendLine("КЛАССИФИКАЦИЯ И ОГРАНИЧЕНИЯ")
        appendLine("• LE и BE показаны в одной строке: это два прочтения одной физической последовательности байтов, не две независимые пары.")
        appendLine("• Заполнители 0000, FFFF, 00FF и FF00 исключены из основного списка.")
        appendLine("• Повторы считаются полностью; ограничено только число отображаемых адресов.")
        appendLine("• Область 0x08A28A выделена для изучения; назначение структуры неизвестно.")
        appendLine("• Подозрение на служебную/контрольную структуру не подтверждает checksum: нужны алгоритм, диапазон расчёта и адрес поля.")
        appendLine("BIN не изменяются. Отчёт не создаёт прошивку для записи в ЭБУ.")
    }
}

@Composable
internal fun StructuralPatternCard(
    bytes: ByteArray,
    secondBytes: ByteArray? = null,
    panel: Color,
    accent: Color
) {
    val context = LocalContext.current
    val report = remember(bytes, secondBytes) { buildStructuralPatternReport(bytes, secondBytes) }
    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("СТРУКТУРНЫЕ ПАРЫ И ПОВТОРЯЮЩИЕСЯ ЗНАЧЕНИЯ", color = accent)
            Text(
                "Поиск точных пар 16-битное значение + побитовая инверсия, а также повторов слов. Результат — структурная подсказка, не автоматическое распознавание checksum или карты.",
                color = Color(0xFFFFC078), fontSize = 11.sp
            )
            Text(report, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 14.sp)
            Button(onClick = {
                val intent = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_SUBJECT, "M74 Analyzer — структурный анализ")
                    putExtra(Intent.EXTRA_TEXT, report)
                }
                context.startActivity(Intent.createChooser(intent, "Сохранить или отправить структурный отчёт"))
            }) { Text("Экспортировать структурный отчёт") }
        }
    }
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


private data class RelatedMapMatch(
    val left: MapCandidate,
    val right: MapCandidate,
    val correlation: Double,
    val orientation: String
)

private fun pearsonSimilarity(a: IntArray, b: IntArray): Double {
    if (a.size != b.size || a.isEmpty()) return 0.0
    val meanA = a.average()
    val meanB = b.average()
    var numerator = 0.0
    var sumA = 0.0
    var sumB = 0.0
    for (i in a.indices) {
        val da = a[i] - meanA
        val db = b[i] - meanB
        numerator += da * db
        sumA += da * da
        sumB += db * db
    }
    val denominator = kotlin.math.sqrt(sumA * sumB)
    return if (denominator < 1e-9) 0.0 else (numerator / denominator).coerceIn(-1.0, 1.0)
}

private fun relatedMatrixSimilarity(
    a: ByteArray, ca: MapCandidate, b: ByteArray, cb: MapCandidate
): Pair<Double, String> {
    if (ca.dimension != cb.dimension || ca.width != cb.width || ca.bigEndian != cb.bigEndian) return 0.0 to "несовместимый формат"
    val left = readMatrix(a, ca.offset, ca.width, ca.dimension, ca.bigEndian) ?: return 0.0 to "ошибка чтения"
    val right = readMatrix(b, cb.offset, cb.width, cb.dimension, cb.bigEndian) ?: return 0.0 to "ошибка чтения"
    val n = ca.dimension
    val direct = pearsonSimilarity(left, right)
    val transposed = IntArray(right.size) { i -> right[(i % n) * n + i / n] }
    val transposeScore = pearsonSimilarity(left, transposed)
    return if (transposeScore > direct) transposeScore to "транспонирование" else direct to "прямое"
}

private fun findRelatedMapMatches(first: ByteArray, second: ByteArray): Pair<List<MapCandidate>, List<RelatedMapMatch>> {
    val left = scanCalibrationCandidates(first)
    val right = scanCalibrationCandidates(second)
    val possible = ArrayList<RelatedMapMatch>()
    for (a in left) for (b in right) {
        if (a.dimension != b.dimension || a.width != b.width || a.bigEndian != b.bigEndian) continue
        if (kotlin.math.abs(a.offset - b.offset) < 16) continue
        val result = relatedMatrixSimilarity(first, a, second, b)
        if (result.first >= 0.50) possible.add(RelatedMapMatch(a, b, result.first, result.second))
    }
    val selected = ArrayList<RelatedMapMatch>()
    val usedLeft = HashSet<Int>()
    val usedRight = HashSet<Int>()
    possible.sortedByDescending { it.correlation }.forEach { match ->
        if (selected.size < 20 && match.left.offset !in usedLeft && match.right.offset !in usedRight) {
            selected.add(match)
            usedLeft.add(match.left.offset)
            usedRight.add(match.right.offset)
        }
    }
    return left to selected
}

private fun relatedMapReport(
    firstName: String, secondName: String, first: ByteArray, second: ByteArray,
    leftCandidates: List<MapCandidate>, matches: List<RelatedMapMatch>
): String = buildString {
    appendLine("M74 ANALYZER — ПОИСК РОДСТВЕННЫХ КАЛИБРОВОЧНЫХ МАТРИЦ")
    appendLine("Первый BIN: " + firstName + " (" + first.size + " байт)")
    appendLine("Второй BIN: " + secondName + " (" + second.size + " байт)")
    appendLine("Кандидатов первого BIN: " + leftCandidates.size)
    appendLine("Найдено пар со сходством не ниже 0.50: " + matches.size)
    appendLine()
    if (matches.isEmpty()) appendLine("Пары с заданным порогом сходства не найдены.")
    matches.forEachIndexed { index, m ->
        val a = readMatrix(first, m.left.offset, m.left.width, m.left.dimension, m.left.bigEndian)
        val b = readMatrix(second, m.right.offset, m.right.width, m.right.dimension, m.right.bigEndian)
        val changed = if (a != null && b != null && m.orientation == "прямое") a.indices.count { a[it] != b[it] } else null
        val level = when {
            m.correlation >= 0.90 -> "сильное структурное сходство"
            m.correlation >= 0.75 -> "заметное сходство"
            m.correlation >= 0.60 -> "возможное сходство"
            else -> "слабый кандидат"
        }
        appendLine("#" + (index + 1) + "  " + m.left.dimension + "x" + m.left.dimension + "  " + (m.left.width * 8) + "-бит  " + if (m.left.bigEndian) "BE" else "LE")
        appendLine("  BIN 1: 0x%06X → BIN 2: 0x%06X".format(m.left.offset, m.right.offset))
        appendLine("  Корреляция формы: %.3f; %s; %s".format(m.correlation, m.orientation, level))
        if (changed != null && a != null) appendLine("  Различающихся ячеек в исходном порядке: " + changed + " из " + a.size)
        appendLine("  Эвристический score кандидатов: %.2f / %.2f".format(m.left.score, m.right.score))
    }
    appendLine()
    appendLine("МЕТОД")
    appendLine("Кандидаты ищутся отдельно в каждом BIN; адреса не обязаны совпадать.")
    appendLine("Сравниваются матрицы одинаковой размерности, разрядности и порядка байтов.")
    appendLine("Корреляция Пирсона оценивает сходство формы после нормализации масштаба и смещения значений.")
    appendLine("Дополнительно проверяется транспонированное расположение ячеек.")
    appendLine()
    appendLine("ОГРАНИЧЕНИЯ")
    appendLine("Это ранжирование структурно похожих матриц, а не распознавание назначения.")
    appendLine("Похожие формы могут встречаться у несвязанных таблиц или фрагментов машинного кода.")
    appendLine("Совпадение не доказывает, что обе матрицы являются топливными, зажигательными или температурными картами.")
    appendLine("Для определения назначения нужны оси, единицы, масштаб, адресные ссылки и проверенные эталонные данные.")
    appendLine("Исходные BIN не изменяются; файл для записи в ЭБУ не создаётся.")
}

@Composable
internal fun CalibrationRelationCard(
    firstBytes: ByteArray, firstName: String, secondBytes: ByteArray?, secondName: String?,
    panel: Color, accent: Color
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember(firstBytes, secondBytes) { mutableStateOf(false) }
    var report by remember(firstBytes, secondBytes) { mutableStateOf<String?>(null) }
    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("АНАЛИЗ РАЗЛИЧИЙ КАЛИБРОВОК", color = accent)
            Text("Поиск родственных матриц по форме значений, даже если они расположены по разным адресам. Поддерживаются 8x8 и 16x16, 8/16 бит, LE/BE.", color = Color.LightGray, fontSize = 11.sp)
            if (secondBytes == null) {
                Text("Выбери второй BIN в блоке «Сравнение прошивок», чтобы начать сопоставление.", color = Color(0xFFFFC078), fontSize = 12.sp)
            } else {
                Text(firstName + "  ↔  " + (secondName ?: "second.bin"), fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                Button(enabled = !busy, onClick = {
                    busy = true
                    report = "Выполняется поиск родственных матриц…"
                    scope.launch {
                        val output = withContext(Dispatchers.Default) {
                            val result = findRelatedMapMatches(firstBytes, secondBytes)
                            relatedMapReport(firstName, secondName ?: "second.bin", firstBytes, secondBytes, result.first, result.second)
                        }
                        report = output
                        busy = false
                    }
                }) { Text(if (busy) "Идёт анализ…" else "Найти родственные таблицы") }
                report?.let { output ->
                    Text(output, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 14.sp)
                    Button(onClick = {
                        val intent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "M74 Analyzer — родственные калибровочные матрицы")
                            putExtra(Intent.EXTRA_TEXT, output)
                        }
                        context.startActivity(Intent.createChooser(intent, "Экспортировать отчёт"))
                    }) { Text("Экспортировать отчёт сопоставления") }
                }
            }
            Text("Важно: одинаковые адреса или похожие значения не доказывают одинаковое назначение таблиц. Оценка сходства — подсказка для дальнейшей проверки, не вероятность.", color = Color(0xFFFFC078), fontSize = 10.sp)
        }
    }
}

@Composable
internal fun CalibrationCandidateCard(
    bytes: ByteArray,
    panel: Color,
    accent: Color,
    secondBytes: ByteArray? = null,
    secondName: String? = null
) {
    val context = LocalContext.current
    var report by remember(bytes, secondBytes) { mutableStateOf<String?>(null) }
    var candidates by remember(bytes) { mutableStateOf<List<MapCandidate>>(emptyList()) }
    var selected by remember(bytes) { mutableIntStateOf(0) }
    var displayWidth by remember(bytes) { mutableIntStateOf(1) }
    var displayDimension by remember(bytes) { mutableIntStateOf(8) }
    var bigEndian by remember(bytes) { mutableStateOf(false) }
    var scanning by remember(bytes, secondBytes) { mutableStateOf(false) }
    val scanScope = rememberCoroutineScope()

    val candidate = candidates.getOrNull(selected)
    val matrix = candidate?.let { readMatrix(bytes, it.offset, displayWidth, displayDimension, bigEndian) }
    val matchedCandidate = remember(candidate, secondBytes) {
        candidate?.let { current ->
            secondBytes?.let { other ->
                scanCalibrationCandidates(other)
                    .filter { it.width == current.width && it.dimension == current.dimension && it.bigEndian == current.bigEndian }
                    .minByOrNull { abs(it.offset - current.offset) }
                    ?.takeIf { abs(it.offset - current.offset) <= max(current.byteCount, 256) }
            }
        }
    }
    val comparison = matchedCandidate?.let { match ->
        secondBytes?.let { other -> readMatrix(other, match.offset, displayWidth, displayDimension, bigEndian) }
    }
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
            Button(enabled = !scanning, onClick = {
                scanning = true
                report = "Идёт поиск матриц…"
                scanScope.launch {
                    val result = withContext(Dispatchers.Default) {
                        scanCalibrationCandidates(bytes) to candidateReport(bytes, secondBytes)
                    }
                    candidates = result.first
                    selected = 0
                    result.first.firstOrNull()?.let {
                        displayWidth = it.width
                        displayDimension = it.dimension
                        bigEndian = it.bigEndian
                    }
                    report = result.second
                    scanning = false
                }
            }) { Text(if (scanning) "Сканирование…" else "Найти и показать кандидаты") }
            report?.let { Text(it, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 15.sp) }

            if (candidates.isNotEmpty()) {
                Button(onClick = {
                    val text = buildCandidateAnalysisReport(bytes, secondBytes, secondName, candidates)
                    val intent = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(Intent.EXTRA_SUBJECT, "M74 Analyzer — отчёт анализа BIN")
                        putExtra(Intent.EXTRA_TEXT, text)
                    }
                    context.startActivity(Intent.createChooser(intent, "Сохранить или отправить отчёт"))
                }) { Text("Экспортировать отчёт анализа") }
                if (secondBytes != null) {
                    Button(onClick = {
                        val comparisonText = buildMatrixComparisonReport(
                            bytes, secondBytes, null, secondName, candidates
                        )
                        val intent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "M74 Analyzer — сравнение матриц")
                            putExtra(Intent.EXTRA_TEXT, comparisonText)
                        }
                        context.startActivity(Intent.createChooser(intent, "Сохранить или отправить сравнение"))
                    }) { Text("Экспортировать сравнение матриц") }
                    Button(onClick = {
                        val diffText = buildByteDiffReport(bytes, secondBytes, null, secondName)
                        val intent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "M74 Analyzer — побайтовое сравнение BIN")
                            putExtra(Intent.EXTRA_TEXT, diffText)
                        }
                        context.startActivity(Intent.createChooser(intent, "Сохранить или отправить побайтовый отчёт"))
                    }) { Text("Экспортировать побайтовые различия") }
                    Button(onClick = {
                        val analysisText = buildChangedRegionAnalysisReport(bytes, secondBytes, null, secondName)
                        val intent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "M74 Analyzer — анализ областей изменений")
                            putExtra(Intent.EXTRA_TEXT, analysisText)
                        }
                        context.startActivity(Intent.createChooser(intent, "Сохранить или отправить анализ областей"))
                    }) { Text("Анализировать области изменений") }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(enabled = selected > 0, onClick = {
                        selected--
                        candidates.getOrNull(selected)?.let {
                            displayWidth = it.width; displayDimension = it.dimension; bigEndian = it.bigEndian
                        }
                    }) { Text("Предыдущий") }
                    Button(enabled = selected < candidates.lastIndex, onClick = {
                        selected++
                        candidates.getOrNull(selected)?.let {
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
