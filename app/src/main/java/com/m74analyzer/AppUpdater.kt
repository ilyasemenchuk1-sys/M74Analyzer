package com.m74analyzer

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

private data class AppRelease(
    val versionCode: Long,
    val versionName: String,
    val downloadUrl: String,
    val sha256: String?
)

private object AppUpdater {
    private const val RELEASE_API =
        "https://api.github.com/repos/ilyasemenchuk1-sys/M74Analyzer/releases/latest"
    private const val APK_NAME = "M74Analyzer.apk"

    fun latestRelease(): AppRelease {
        val connection = URL(RELEASE_API).openConnection() as HttpURLConnection
        connection.connectTimeout = 15000
        connection.readTimeout = 15000
        connection.setRequestProperty("Accept", "application/vnd.github+json")
        connection.setRequestProperty("User-Agent", "M74Analyzer-Android")
        try {
            val json = JSONObject(connection.inputStream.bufferedReader().use { it.readText() })
            val tag = json.optString("tag_name")
            val code = Regex("\\d+").find(tag)?.value?.toLongOrNull()
                ?: error("Неверный номер версии в GitHub Release: $tag")
            val assets = json.getJSONArray("assets")
            var selected: JSONObject? = null
            for (i in 0 until assets.length()) {
                val asset = assets.getJSONObject(i)
                if (asset.optString("name") == APK_NAME) {
                    selected = asset
                    break
                }
            }
            val asset = selected ?: error("В релизе нет файла $APK_NAME")
            val digest = asset.optString("digest").takeIf { it.startsWith("sha256:") }
                ?.removePrefix("sha256:")
            return AppRelease(
                code,
                json.optString("name").ifBlank { tag },
                asset.getString("browser_download_url"),
                digest
            )
        } finally {
            connection.disconnect()
        }
    }

    fun downloadAndInstall(context: Context, release: AppRelease) {
        val connection = URL(release.downloadUrl).openConnection() as HttpURLConnection
        connection.connectTimeout = 20000
        connection.readTimeout = 30000
        connection.setRequestProperty("User-Agent", "M74Analyzer-Android")
        val file = File(context.cacheDir, APK_NAME)
        try {
            connection.inputStream.use { input ->
                file.outputStream().use { output -> input.copyTo(output) }
            }
        } finally {
            connection.disconnect()
        }
        val actual = MessageDigest.getInstance("SHA-256")
            .digest(file.readBytes()).joinToString("") { "%02x".format(it) }
        if (release.sha256 != null && !actual.equals(release.sha256, ignoreCase = true)) {
            file.delete()
            error("Проверка SHA-256 не пройдена. APK удалён.")
        }
        val uri = FileProvider.getUriForFile(
            context, "${context.packageName}.fileprovider", file
        )
        if (!context.packageManager.canRequestPackageInstalls()) {
            val settings = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}")
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(settings)
            error("Разрешите установку приложений для M74 Analyzer и повторите загрузку.")
        }
        val install = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(install)
    }
}

@Composable
internal fun AppUpdateCard() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var release by remember { mutableStateOf<AppRelease?>(null) }
    var message by remember { mutableStateOf("При запуске проверяется последняя опубликованная версия.") }
    var busy by remember { mutableStateOf(false) }
    var isUpdate by remember { mutableStateOf(false) }

    fun check() {
        if (busy) return
        busy = true
        message = "Проверяю GitHub Releases…"
        scope.launch {
            try {
                val result = withContext(Dispatchers.IO) { AppUpdater.latestRelease() }
                val installed = context.packageManager.getPackageInfo(context.packageName, 0).longVersionCode
                release = result
                isUpdate = result.versionCode > installed
                message = if (isUpdate) {
                    "Доступна версия ${result.versionName} (код ${result.versionCode})."
                } else {
                    "Установлена последняя версия. Код: $installed."
                }
            } catch (e: Exception) {
                message = "Не удалось проверить обновление: ${e.message ?: "ошибка сети"}"
            } finally {
                busy = false
            }
        }
    }

    LaunchedEffect(Unit) { check() }

    Card(
        colors = CardDefaults.cardColors(containerColor = Color(0xFF1B2430)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text("ОБНОВЛЕНИЕ ПРОГРАММЫ", color = Color(0xFF35C7A1))
            Text(message, color = Color.LightGray, fontSize = 12.sp)
            if (isUpdate && release != null) {
                Button(
                    enabled = !busy,
                    onClick = {
                        val target = release ?: return@Button
                        busy = true
                        message = "Скачиваю APK и проверяю SHA-256…"
                        scope.launch {
                            try {
                                withContext(Dispatchers.IO) {
                                    AppUpdater.downloadAndInstall(context, target)
                                }
                                message = "APK загружен. Подтвердите установку Android."
                            } catch (e: Exception) {
                                message = "Не удалось установить обновление: ${e.message ?: "ошибка"}"
                            } finally {
                                busy = false
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Скачать и установить") }
            }
            Button(
                enabled = !busy,
                onClick = { check() },
                modifier = Modifier.fillMaxWidth()
            ) { Text(if (busy) "Подождите…" else "Проверить обновления") }
            Text(
                "Установка подтверждается Android. Обновление должно быть подписано тем же ключом, что и установленное приложение.",
                color = Color(0xFFFFC078),
                fontSize = 11.sp
            )
        }
    }
}