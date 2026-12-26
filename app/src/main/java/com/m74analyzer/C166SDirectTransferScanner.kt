package com.m74analyzer

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val C166S_V2_FLASH_BASE = 0xC00000
private const val C166S_V2_TARGET_SEGMENT = 0xC8
private const val C166S_V2_TARGET_START = 0xA240
private const val C166S_V2_TARGET_END = 0xA2CF

private data class DirectTransferHit(
    val sourceOffset: Int,
    val mnemonic: String,
    val targetSegment: Int,
    val targetOffset: Int,
    val encoding: String,
    val bytes: String
)

private fun findC166SDirectTransfers(bytes: ByteArray): List<DirectTransferHit> {
    if (bytes.size < 4) return emptyList()
    val hits = ArrayList<DirectTransferHit>()

    fun u(index: Int) = bytes[index].toInt() and 0xFF

    // C166S V2 instructions are word based. Scan only even image offsets.
    // CALLS = DA SS addrLo addrHi; JMPS = FA SS addrLo addrHi.
    // CALLA = CA condition/address flags addrLo addrHi; JMPA = EA condition addrLo addrHi.
    // PCALL = E2 register addrLo addrHi.
    for (pos in 0..(bytes.size - 4) step 2) {
        val opcode = u(pos)
        val currentSegment = (C166S_V2_FLASH_BASE + pos) ushr 16
        val mnemonic: String
        val targetSegment: Int
        val targetOffset: Int
        val encoding: String

        when (opcode) {
            0xDA, 0xFA -> {
                mnemonic = if (opcode == 0xDA) "CALLS" else "JMPS"
                targetSegment = u(pos + 1)
                targetOffset = u(pos + 2) or (u(pos + 3) shl 8)
                encoding = "explicit segment + 16-bit offset"
            }
            0xCA, 0xEA -> {
                mnemonic = if (opcode == 0xCA) "CALLA" else "JMPA"
                targetSegment = currentSegment
                targetOffset = u(pos + 2) or (u(pos + 3) shl 8)
                encoding = "current code segment + 16-bit offset"
            }
            0xE2 -> {
                mnemonic = "PCALL"
                targetSegment = currentSegment
                targetOffset = u(pos + 2) or (u(pos + 3) shl 8)
                encoding = "current code segment + 16-bit offset"
            }
            else -> continue
        }

        if (targetSegment == C166S_V2_TARGET_SEGMENT &&
            targetOffset in C166S_V2_TARGET_START..C166S_V2_TARGET_END
        ) {
            val raw = (pos until pos + 4).joinToString(" ") { "%02X".format(u(it)) }
            hits.add(
                DirectTransferHit(
                    sourceOffset = pos,
                    mnemonic = mnemonic,
                    targetSegment = targetSegment,
                    targetOffset = targetOffset,
                    encoding = encoding,
                    bytes = raw
                )
            )
        }
    }
    return hits
}

private fun c166sDirectTransferReport(files: List<Firmware>, hitsByFile: Map<String, List<DirectTransferHit>>): String = buildString {
    appendLine("M74 ANALYZER — ПРЯМЫЕ ПЕРЕХОДЫ И ВЫЗОВЫ C166S V2")
    appendLine("Цель: CPU C8:A240–C8:A2CF (BIN 0x08A240–0x08A2CF при базе C00000).")
    appendLine("Проверены CALLS, JMPS, CALLA, JMPA и PCALL на чётных смещениях BIN.")
    appendLine("Для CALLA/JMPA/PCALL сегмент назначения принят равным сегменту исходной команды.")
    appendLine("Это поиск прямых команд передачи управления, не полный дизассемблер и не анализ графа выполнения.")
    appendLine()

    for (file in files) {
        val hits = hitsByFile[file.name].orEmpty()
        appendLine("${file.name} • размер ${file.bytes.size} байт • кандидатов: ${hits.size}")
        if (file.bytes.size != 0xC0000 && file.bytes.size != 0xD0000) {
            appendLine("  ПРЕДУПРЕЖДЕНИЕ: необычный размер BIN; отображение C00000 + offset требует отдельной проверки.")
        }
        if (hits.isEmpty()) {
            appendLine("  Прямые команды перехода/вызова в заданную область не найдены.")
        } else {
            hits.take(100).forEach { hit ->
                appendLine(
                    "  BIN+0x%06X  %s  [%s]  → CPU %02X:%04X  (%s)".format(
                        hit.sourceOffset,
                        hit.mnemonic,
                        hit.bytes,
                        hit.targetSegment,
                        hit.targetOffset,
                        hit.encoding
                    )
                )
            }
            if (hits.size > 100) appendLine("  ... показано 100 из ${hits.size}")
        }
        appendLine()
    }

    appendLine("ОГРАНИЧЕНИЯ")
    appendLine("Совпадение opcode и адресного поля ещё не доказывает, что байты находятся в исполняемом коде: таблицы данных тоже могут совпасть.")
    appendLine("Отсутствие прямых переходов не исключает косвенные вызовы, указатели в таблицах, MOV/EXTP/EXTS-доступы или вычисление адреса через регистры.")
    appendLine("Нужны подтверждённая точка входа, последовательное декодирование C166S V2 и проверка потока управления.")
    appendLine("BIN не изменяются. Калибровочные значения и файл для записи не создаются.")
}

@Composable
internal fun C166SDirectTransferScanCard(files: List<Firmware>, panel: Color, accent: Color) {
    val scope = rememberCoroutineScope()
    var report by remember(files) { mutableStateOf<String?>(null) }
    var scanning by remember(files) { mutableStateOf(false) }

    Card(colors = CardDefaults.cardColors(containerColor = panel), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("ПРЯМЫЕ ССЫЛКИ ИЗ КОДА (C166S V2)", color = accent)
            Text(
                "Проверяет команды CALLS/JMPS/CALLA/JMPA/PCALL, которые могут передавать управление в область 0x08A240–0x08A2CF.",
                color = Color.LightGray,
                fontSize = 12.sp
            )
            Text("Загружено прошивок: ${files.size}")
            Button(
                enabled = files.isNotEmpty() && !scanning,
                onClick = {
                    scanning = true
                    report = "Проверяются прямые команды передачи управления…"
                    scope.launch {
                        try {
                            val result = withContext(Dispatchers.Default) {
                                val map = files.associate { it.name to findC166SDirectTransfers(it.bytes) }
                                c166sDirectTransferReport(files, map)
                            }
                            report = result
                        } catch (cancelled: CancellationException) {
                            throw cancelled
                        } catch (error: Exception) {
                            report = "АНАЛИЗ НЕ ЗАВЕРШЁН\nПричина: ${error::class.java.simpleName}: ${error.message ?: "нет подробностей"}\nBIN не изменены."
                        } finally {
                            scanning = false
                        }
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text(if (scanning) "Проверка…" else "Найти прямые переходы и вызовы") }

            report?.let {
                Text(it, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 14.sp)
            }
            Text(
                "Важно: это ограниченный поиск прямых команд C166S V2, а не полноценный дизассемблер. Результаты требуют проверки контекста кода.",
                color = Color(0xFFFFC078),
                fontSize = 11.sp
            )
        }
    }
}
