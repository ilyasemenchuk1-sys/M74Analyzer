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
import androidx.compose.runtime.*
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
import kotlin.math.max

private data class SimilarMatrix(
    val fileA: String,
    val fileB: String,
    val offset: Int,
    val length: Int,
    val rows: Int,
    val columns: Int,
    val cellBytes: Int,
    val changed: Int,
    val diversity: Int
) {
    val similarity: Int get() = 100 - changed * 100 / length
}

private data class MatrixWindowShape(val rows: Int, val columns: Int, val cellBytes: Int) {
    val length: Int get() = rows * columns * cellBytes
}

private val crossMatrixShapes = listOf(
    MatrixWindowShape(8, 8, 1),
    MatrixWindowShape(8, 16, 1),
    MatrixWindowShape(16, 16, 1),
    MatrixWindowShape(8, 8, 2),
    MatrixWindowShape(8, 16, 2),
    MatrixWindowShape(16, 16, 2)
)

/**
 * Conservative same-offset matcher. It looks for highly similar windows
 * between firmware files. This is complementary to the exact cross-offset
 * matcher; it does not claim that a window is a calibration map.
 */
private fun findSimilarMatrices(files: List<Firmware>): List<SimilarMatrix> {
    if (files.size < 2) return emptyList()
    val found = ArrayList<SimilarMatrix>()
    val start = 0x1000
    val stride = 16
    for (aIndex in 0 until files.lastIndex) {
        val a = files[aIndex]
        for (bIndex in aIndex + 1 until files.size) {
            val b = files[bIndex]
            val common = minOf(a.bytes.size, b.bytes.size)
            for (shape in crossMatrixShapes) {
                val length = shape.length
                if (common < start + length) continue
                val maxChanges = max(1, length / 100)
                var offset = start
                var inspected = 0
                while (offset + length <= common && inspected < 60000) {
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
                        found.add(
                            SimilarMatrix(
                                a.name, b.name, offset, length, shape.rows,
                                shape.columns, shape.cellBytes, changed, diversity
                            )
                        )
                    }
                    offset += stride
                    inspected++
                }
            }
        }
    }

    val selected = ArrayList<SimilarMatrix>()
    for (candidate in found.sortedWith(compareBy<SimilarMatrix> { it.changed }
        .thenByDescending { it.diversity })) {
        val duplicate = selected.any { prior ->
            val overlap = minOf(prior.offset + prior.length, candidate.offset + candidate.length) -
                maxOf(prior.offset, candidate.offset)
            prior.fileA == candidate.fileA && prior.fileB == candidate.fileB &&
                overlap > 0 && overlap * 2 >= minOf(prior.length, candidate.length)
        }
        if (!duplicate) selected.add(candidate)
        if (selected.size >= 100) break
    }
    return selected
}

private fun similarMatrixReport(files: List<Firmware>, matches: List<SimilarMatrix>): String = buildString {
    appendLine("M74 ANALYZER — МЕЖФАЙЛОВОЕ СОПОСТАВЛЕНИЕ ПОХОЖИХ ОБЛАСТЕЙ")
    appendLine("Файлов: ${files.size}; попарных сравнений: ${files.size * (files.size - 1) / 2}")
    appendLine("Проверены окна 8×8, 8×16 и 16×16 с 8-/16-битными ячейками.")
    appendLine("Сканирование начинается с 0x001000, шаг 16 байт; сравниваются одинаковые смещения.")
    appendLine("Найдено высокосходных структурных кандидатов: ${matches.size}")
    appendLine()
    if (matches.isEmpty()) {
        appendLine("Кандидатов с заданным порогом сходства не найдено.")
        appendLine("Это не доказывает отсутствие похожих таблиц: адреса, размеры, формат или выравнивание могут отличаться.")
    } else {
        for ((index, item) in matches.withIndex()) {
            appendLine("#${index + 1} ${item.rows}×${item.columns}, ${item.cellBytes * 8}-бит")
            appendLine("  ${item.fileA} ↔ ${item.fileB}")
            appendLine("  Общее смещение BIN: 0x${item.offset.toString(16).uppercase().padStart(6, '0')}")
            appendLine("  Длина: ${item.length} байт; отличий: ${item.changed}; сходство: ${item.similarity}%")
            appendLine("  Уникальных значений в первом окне: ${item.diversity}")
        }
    }
    appendLine()
    appendLine("ВАЖНО")
    appendLine("Это сопоставление только одинаковых смещений, а не поиск перемещённых таблиц.")
    appendLine("Высокое сходство может относиться к коду, константам или служебным данным.")
    appendLine("Для разных адресов используйте отдельный модуль поиска побайтно одинаковых фрагментов.")
    appendLine("Размерность и сходство не подтверждают назначение карты, единицы измерения или масштабирование.")
    appendLine("Исходные BIN не изменяются; калибровка и файл для записи не создаются.")
}


private data class FirmwareStructureGroup(
    val offset: Int,
    val length: Int,
    val rows: Int,
    val columns: Int,
    val cellBytes: Int,
    val files: List<String>,
    val pairCount: Int,
    val maxChanged: Int
)

private fun buildFirmwareStructureGroups(matches: List<SimilarMatrix>): List<FirmwareStructureGroup> {
    return matches
        .groupBy { listOf(it.offset, it.length, it.rows, it.columns, it.cellBytes) }
        .map { (_, items) ->
            val fileNames = items.flatMap { listOf(it.fileA, it.fileB) }.distinct().sorted()
            FirmwareStructureGroup(
                offset = items.first().offset,
                length = items.first().length,
                rows = items.first().rows,
                columns = items.first().columns,
                cellBytes = items.first().cellBytes,
                files = fileNames,
                pairCount = items.map { it.fileA + "|" + it.fileB }.distinct().size,
                maxChanged = items.maxOf { it.changed }
            )
        }
        .sortedWith(
            compareByDescending<FirmwareStructureGroup> { it.files.size }
                .thenByDescending { it.pairCount }
                .thenBy { it.maxChanged }
                .thenBy { it.offset }
        )
}

private fun firmwareStructureGroupsReport(files: List<Firmware>, matches: List<SimilarMatrix>): String = buildString {
    val groups = buildFirmwareStructureGroups(matches)
    appendLine("M74 ANALYZER — ГРУППЫ СТРУКТУР ПРОШИВОК")
    appendLine("Исходных BIN: ${files.size}; попарных сравнений: ${files.size * (files.size - 1) / 2}")
    appendLine("Кандидатов после первичного отбора: ${matches.size}")
    appendLine("Сгруппировано областей: ${groups.size}")
    appendLine("Группы объединяются по одинаковому адресу, длине и формату окна.")
    appendLine()
    if (groups.isEmpty()) {
        appendLine("Группы не найдены. Это не доказывает отсутствие общих структур.")
    } else {
        for ((index, group) in groups.withIndex()) {
            appendLine("#${index + 1} 0x${group.offset.toString(16).uppercase().padStart(6, '0')}")
            appendLine("  Окно: ${group.rows}×${group.columns}, ${group.cellBytes * 8}-бит; ${group.length} байт")
            appendLine("  Найдено в прошивках: ${group.files.size} из ${files.size}")
            appendLine("  Совпавших пар: ${group.pairCount}; максимум отличий в паре: ${group.maxChanged}")
            appendLine("  Файлы: ${group.files.joinToString(", ")}")
        }
    }
    appendLine()
    appendLine("ОГРАНИЧЕНИЯ")
    appendLine("Группировка объединяет результаты одного адреса и формата окна; это не доказательство одинакового функционального назначения.")
    appendLine("Окна могут перекрываться и описывать одну более крупную область. Разные размеры окна могут представлять один участок.")
    appendLine("Список строится по кандидатам первичного сопоставления, ограниченным его лимитом вывода; отсутствие файла в группе не доказывает отличие всей области.")
    appendLine("Найденные структуры могут быть кодом, константами или служебными данными, а не калибровочными картами.")
    appendLine("Исходные BIN не изменяются; файл прошивки для записи не создаётся.")
}

@Composable
internal fun FirmwareStructureGroupsCard(files: List<Firmware>, panel: Color, accent: Color) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var report by remember(files) { mutableStateOf<String?>(null) }
    var scanning by remember(files) { mutableStateOf(false) }
    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("ГРУППЫ СТРУКТУР ПРОШИВОК", color = accent)
            Text(
                "Объединяет повторные попарные совпадения по адресу и размеру окна, показывает охват по BIN.",
                color = Color.LightGray, fontSize = 12.sp
            )
            Text("Загружено прошивок: ${files.size}")
            Button(
                enabled = files.size >= 2 && !scanning,
                onClick = {
                    scanning = true
                    report = "Группировка структур…"
                    scope.launch {
                        try {
                            val output = withContext(Dispatchers.Default) {
                                val matches = findSimilarMatrices(files)
                                firmwareStructureGroupsReport(files, matches)
                            }
                            report = output
                        } catch (cancelled: CancellationException) {
                            throw cancelled
                        } catch (error: Exception) {
                            report = "ГРУППИРОВКА НЕ ЗАВЕРШЕНА\nПричина: ${error::class.java.simpleName}: ${error.message ?: "нет подробностей"}\nИсходные BIN не изменены."
                        } finally {
                            scanning = false
                        }
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text(if (scanning) "Группировка…" else "Сформировать группы структур") }
            if (files.size < 2) Text("Добавьте минимум две прошивки.", color = Color(0xFFFFC078), fontSize = 12.sp)
            report?.let { output ->
                Text(output, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 14.sp)
                OutlinedButton(onClick = {
                    val intent = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(Intent.EXTRA_SUBJECT, "M74 Analyzer — группы структур")
                        putExtra(Intent.EXTRA_TEXT, output)
                    }
                    context.startActivity(Intent.createChooser(intent, "Экспортировать отчёт"))
                }, modifier = Modifier.fillMaxWidth()) { Text("Экспортировать отчёт") }
            }
            Text(
                "Группа — это объединение структурных совпадений, а не подтверждённая карта двигателя.",
                color = Color(0xFFFFC078), fontSize = 11.sp
            )
        }
    }
}

@Composable
internal fun CrossFirmwareMatrixMatcherCard(files: List<Firmware>, panel: Color, accent: Color) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var report by remember(files) { mutableStateOf<String?>(null) }
    var scanning by remember(files) { mutableStateOf(false) }
    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("МЕЖФАЙЛОВОЕ СОПОСТАВЛЕНИЕ МАТРИЦ", color = accent)
            Text(
                "Ищет почти одинаковые окна типичных размеров на одинаковых смещениях в разных прошивках. Дополняет поиск точных совпадений.",
                color = Color.LightGray, fontSize = 12.sp
            )
            Text("Загружено прошивок: ${files.size}")
            Button(
                enabled = files.size >= 2 && !scanning,
                onClick = {
                    scanning = true
                    report = "Идёт сопоставление областей…"
                    scope.launch {
                        try {
                            val result = withContext(Dispatchers.Default) {
                                similarMatrixReport(files, findSimilarMatrices(files))
                            }
                            report = result
                        } catch (cancelled: CancellationException) {
                            throw cancelled
                        } catch (error: Exception) {
                            report = "АНАЛИЗ НЕ ЗАВЕРШЁН\nПричина: ${error::class.java.simpleName}: ${error.message ?: "нет подробностей"}\nИсходные BIN не изменены."
                        } finally {
                            scanning = false
                        }
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text(if (scanning) "Сопоставление…" else "Сопоставить матрицы между BIN") }
            if (files.size < 2) Text("Добавьте минимум две прошивки.", color = Color(0xFFFFC078), fontSize = 12.sp)
            report?.let { output ->
                Text(output, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 14.sp)
                OutlinedButton(onClick = {
                    val intent = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(Intent.EXTRA_SUBJECT, "M74 Analyzer — межфайловое сопоставление")
                        putExtra(Intent.EXTRA_TEXT, output)
                    }
                    context.startActivity(Intent.createChooser(intent, "Экспортировать отчёт"))
                }, modifier = Modifier.fillMaxWidth()) { Text("Экспортировать отчёт") }
            }
            Text(
                "Похожесть байтов не доказывает, что найденная область является топливной или иной калибровочной картой.",
                color = Color(0xFFFFC078), fontSize = 11.sp
            )
        }
    }
}
