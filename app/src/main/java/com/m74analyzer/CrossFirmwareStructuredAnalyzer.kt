package com.m74analyzer

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private data class StructuredRun(val offset:Int,val width:Int,val endian:String,val step:Long,val count:Int) {
    val endExclusive: Int get() = offset + width * count
}

private fun structuredValue(data:ByteArray,pos:Int,width:Int,little:Boolean):Long {
    var value=0L
    for(i in 0 until width) {
        val index=if(little) pos+width-1-i else pos+i
        value=(value shl 8) or (data[index].toLong() and 0xFF)
    }
    return value
}

private fun structuredRuns(data:ByteArray,start:Int,end:Int):List<StructuredRun> {
    val result=mutableListOf<StructuredRun>()
    // 8-bit values have no byte order; scan them once. 16-bit values are checked in both byte orders.
    for(width in listOf(1,2)) for(little in (if(width==1) listOf(true) else listOf(true,false))) {
        var p=start
        while(p+width*5<=end) {
            val first=structuredValue(data,p,width,little)
            val second=structuredValue(data,p+width,width,little)
            val step=second-first
            val limit=if(width==1) 32L else 2048L
            if(step==0L || kotlin.math.abs(step)>limit) { p++; continue }
            var count=2
            var previous=second
            while(p+(count+1)*width<=end && count<48) {
                val current=structuredValue(data,p+count*width,width,little)
                if(current-previous!=step) break
                previous=current
                count++
            }
            if(count>=5) {
                val candidateEnd = p + count * width
                // Keep every reported run wholly inside the requested half-open window and file.
                if(candidateEnd <= end && candidateEnd <= data.size) {
                    result.add(StructuredRun(p,width,if(little)"LE" else "BE",step,count))
                    p = candidateEnd
                } else {
                    p++
                }
            } else p++
        }
    }
    return result.distinctBy { "${it.offset}:${it.width}:${it.endian}:${it.step}:${it.count}" }
}

private fun crossStructuredReport(files:List<Firmware>):String {
    val start=0x08A240
    val end=0x08A2D0
    return buildString {
        appendLine("M74 ANALYZER — МЕЖФАЙЛОВЫЙ АНАЛИЗ СТРУКТУР")
        appendLine("Файлов: ${files.size}; исследуемое окно: 0x%06X–0x%06X".format(start,end-1))
        appendLine("Проверка выполняется только для чтения; BIN не меняются.")
        if(files.isEmpty()) { appendLine("Сначала загрузите пакет BIN."); return@buildString }
        val valid=files.filter { it.bytes.size>=end }
        appendLine("Файлов с полным окном: ${valid.size}/${files.size}")
        if(valid.isEmpty()) { appendLine("Ни один файл не содержит весь заданный диапазон."); return@buildString }
        appendLine()
        appendLine("1. СОСТОЯНИЕ ОКНА ПО КАЖДОМУ BIN")
        valid.forEach { fw ->
            val w=fw.bytes.copyOfRange(start,end)
            val distinct=w.toSet().size
            val zeros=w.count { it.toInt()==0 }
            val ff=w.count { (it.toInt() and 255)==255 }
            appendLine("${fw.name}: ${w.size} байт; уникальных значений ${distinct}; 00=${zeros}; FF=${ff}")
            val runs=structuredRuns(fw.bytes,start,end).take(8)
            if(runs.isEmpty()) appendLine("  Ряды с постоянным шагом: не найдены")
            else runs.forEach { r -> appendLine("  0x%06X–0x%06X: %d-bit %s, count=%d, step=%+d".format(r.offset,r.endExclusive-1,r.width*8,r.endian,r.count,r.step)) }
        }
        appendLine()
        appendLine("2. ПОБАЙТОВОЕ СОПОСТАВЛЕНИЕ ОКНА")
        for(i in valid.indices) for(j in i+1 until valid.size) {
            val a=valid[i]; val b=valid[j]
            var changed=0
            var firstDiff=-1
            var lastDiff=-1
            for(p in start until end) if(a.bytes[p]!=b.bytes[p]) {
                changed++
                if(firstDiff<0) firstDiff=p
                lastDiff=p
            }
            appendLine("${a.name} ↔ ${b.name}: отличий ${changed}/${end-start}" +
                if(firstDiff>=0) "; первое 0x%06X, последнее 0x%06X".format(firstDiff,lastDiff) else "; окно идентично")
        }
        appendLine()
        appendLine("3. ПОИСК ТАКИХ ЖЕ 8-БАЙТОВЫХ ФРАГМЕНТОВ ВНУТРИ КАЖДОГО BIN")
        valid.forEach { fw ->
            val data=fw.bytes
            val index=HashMap<Long,MutableList<Int>>()
            for(p in 0..data.size-8) {
                val key=structuredValue(data,p,8,true)
                val list=index.getOrPut(key){mutableListOf()}
                if(list.size<12) list.add(p)
            }
            var found=0
            var p=start
            while(p+8<=end && found<12) {
                val key=structuredValue(data,p,8,true)
                val matches=index[key].orEmpty().filter { kotlin.math.abs(it-p)>8 }.take(3)
                if(matches.isNotEmpty()) {
                    appendLine("${fw.name}: 0x%06X повторяется в ${matches.joinToString { "0x%06X".format(it) }}".format(p))
                    found++
                }
                p+=8
            }
            if(found==0) appendLine("${fw.name}: повторяющиеся фрагменты в этом окне не обнаружены.")
        }
        appendLine()
        appendLine("4. ИНТЕРПРЕТАЦИЯ")
        appendLine("Совпадение окна между версиями подтверждает только неизменность байтов, а не назначение данных.")
        appendLine("Каждый ряд выводится с конечным адресом; конечный адрес обязан оставаться внутри окна 0x08A240–0x08A2CF.")\n        appendLine("8-битные ряды выводятся один раз: LE/BE для одного байта не различаются.")\n        appendLine("Каждый ряд выводится с конечным адресом; конечный адрес обязан оставаться внутри окна 0x08A240–0x08A2CF.")
        appendLine("8-битные ряды выводятся один раз: LE/BE для одного байта не различаются.")
        appendLine("Ряды с постоянным шагом могут быть осями, индексами, константами или частью кода.")
        appendLine("Повтор фрагмента внутри BIN может указывать на копию данных, шаблон или совпадение; это не доказательство карты.")
        appendLine("Следующий критерий подтверждения: связать найденные ряды с проверенными осями, размером таблицы, масштабом и ссылками из кода.")
    }
}

@Composable
internal fun CrossFirmwareStructuredCard(files:List<Firmware>,panel:Color,accent:Color) {
    var expanded by remember(files) { mutableStateOf(false) }
    val report=remember(files) { crossStructuredReport(files) }
    val context=androidx.compose.ui.platform.LocalContext.current
    Card(colors=CardDefaults.cardColors(containerColor=panel),modifier=Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp),verticalArrangement=Arrangement.spacedBy(8.dp)) {
            Text("МЕЖФАЙЛОВЫЙ АНАЛИЗ СТРУКТУР",color=accent)
            Text("Сопоставление окна 0x08A240–0x08A2CF, поиск рядов с постоянным шагом и повторов внутри BIN.",color=Color.LightGray,fontSize=11.sp)
            Text(if(files.isEmpty()) "Пакет BIN не загружен." else "В пакете файлов: ${files.size}. Анализ не меняет исходные данные.",fontSize=12.sp)
            OutlinedButton(onClick={expanded=!expanded},enabled=files.isNotEmpty()) {
                Text(if(expanded)"Скрыть отчёт" else "Выполнить / показать отчёт")
            }
            if(expanded) {
                Text(report,fontFamily=FontFamily.Monospace,fontSize=10.sp,lineHeight=14.sp)
                Button(onClick={
                    val intent=android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                        type="text/plain"
                        putExtra(android.content.Intent.EXTRA_SUBJECT,"M74 Analyzer — межфайловые структуры")
                        putExtra(android.content.Intent.EXTRA_TEXT,report)
                    }
                    context.startActivity(android.content.Intent.createChooser(intent,"Экспорт отчёта"))
                }) { Text("Экспортировать отчёт") }
            }
        }
    }
}
