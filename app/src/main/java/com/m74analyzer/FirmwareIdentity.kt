package com.m74analyzer

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.security.MessageDigest

private data class FirmwareIdentity(
    val firmwareId: String,
    val date: String,
    val engine: String,
    val calibrationNumber: String,
    val controllerNumber: String,
    val exactBaseline: String
)

private fun identifyFirmware(bytes: ByteArray): FirmwareIdentity {
    val text = bytes.toString(Charsets.ISO_8859_1)
    val firmwareId = Regex("I\\d{3}[A-Z]{2}\\d{2}[A-Za-z0-9]*")
        .find(text)?.value ?: "не найден"
    val date = Regex("\\d{2}-\\d{2}-\\d{4}")
        .findAll(text).map { it.value }.firstOrNull() ?: "не найдена"
    val engine = Regex("SAMARA-[^\\u0000]{3,40}")
        .find(text)?.value ?: "не определён"
    val calibrationNumber = Regex("(?<!\\d)\\d{7}(?!\\d)")
        .find(text)?.value ?: "не найден"
    val controllerNumber = Regex("\\d{7}-\\d{2}")
        .find(text)?.value ?: "не найден"
    val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it) }
    val baseline = when (digest) {
        "3cf4415339abd6d43d30c61842a6375813a3b151a4a9d3285adcfae3a6aa65c2" -> "Точное совпадение с загруженной I414DE06"
        "ba2b85ec2db5797645b952af8e7a7be4c30e7f2b854ad689b0688617fc5e5d1f" -> "Точное совпадение с загруженной I414DE07"
        else -> "Не совпадает побайтно с эталонами I414DE06/I414DE07"
    }
    return FirmwareIdentity(firmwareId, date, engine, calibrationNumber, controllerNumber, baseline)
}

@Composable
internal fun FirmwareIdentityCard(bytes: ByteArray, panel: Color, accent: Color) {
    val identity = identifyFirmware(bytes)
    Card(
        colors = CardDefaults.cardColors(containerColor = panel),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text("РАСПОЗНАВАНИЕ ПРОШИВКИ", color = accent)
            Text("Идентификатор: ${identity.firmwareId}", fontFamily = FontFamily.Monospace, fontSize = 12.sp)
            Text("Дата из файла: ${identity.date}")
            Text("Описание двигателя: ${identity.engine}")
            Text("Номер калибровки: ${identity.calibrationNumber}")
            Text("Номер ПО/контроллера: ${identity.controllerNumber}")
            Text(
                identity.exactBaseline,
                color = if (identity.exactBaseline.startsWith("Точное")) Color(0xFF75D6A8) else Color(0xFFFFC078),
                fontSize = 12.sp
            )
            Text(
                "Распознавание основано на встроенных строках и SHA-256. Оно определяет идентификатор файла, но не доказывает назначение отдельных карт и параметров.",
                color = Color(0xFFFFC078),
                fontSize = 11.sp
            )
        }
    }
}
