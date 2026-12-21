package com.m74analyzer

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.ln

private data class BlockStat(val start:Int,val end:Int,val entropy:Double,val distinct:Int,val zero:Int,val ff:Int,val changed:Int)
private data class Run(val offset:Int,val width:Int,val endian:String,val step:Long,val count:Int,val head:String)

private fun byteAt(b:ByteArray,i:Int)=b[i].toInt() and 255
private fun wordAt(b:ByteArray,p:Int,w:Int,le:Boolean):Long {
    var v=0L
    for(k in 0 until w){ val ix=if(le)p+w-1-k else p+k; v=(v shl 8) or byteAt(b,ix).toLong() }
    return v
}
private fun blockStats(a:ByteArray,b:ByteArray?):List<BlockStat> = a.indices.step(128).map { s ->
    val e=minOf(s+128,a.size); val c=IntArray(256); var z=0; var f=0; var d=0
    for(i in s until e){val v=byteAt(a,i);c[v]++;if(v==0)z++;if(v==255)f++;if(b!=null&&i<b.size&&v!=byteAt(b,i))d++}
    val n=(e-s).toDouble(); val h=c.filter{it>0}.sumOf{q->val p=q/n;-p*(ln(p)/ln(2.0))}
    BlockStat(s,e,h,c.count{it>0},z*100/n.toInt(),f*100/n.toInt(),d*100/n.toInt())
}
private fun runs(b:ByteArray,w:Int,le:Boolean):List<Run>{
    val out=mutableListOf<Run>();var p=0
    while(p+w*5<=b.size){
        val x=wordAt(b,p,w,le);val y=wordAt(b,p+w,w,le);val step=y-x
        if(step==0L||kotlin.math.abs(step)>if(w==1)64L else 4096L){p++;continue}
        var n=2;var prev=y
        while(p+(n+1)*w<=b.size&&n<64){val v=wordAt(b,p+n*w,w,le);if(v-prev!=step)break;prev=v;n++}
        if(n>=5){val head=(0 until minOf(n,10)).joinToString(","){wordAt(b,p+it*w,w,le).toString()};out+=Run(p,w,if(le)"LE" else "BE",step,n,head);p+=n*w}else p++
    }
    return out
}
private fun makeRegionReport(a:ByteArray,b:ByteArray?):String{
    val blocks=blockStats(a,b)
    val ranked=blocks.sortedByDescending{it.entropy*10+it.distinct/4+(100-maxOf(it.zero,it.ff))/5+it.changed/2}.take(20)
    val seq=(runs(a,1,true)+runs(a,2,true)+runs(a,2,false)).distinctBy{Triple(it.offset,it.width,it.endian)}.sortedByDescending{it.count}.take(30)
    return buildString {
        appendLine("M74 ANALYZER — СТРУКТУРНЫЕ ОБЛАСТИ")
        appendLine("Размеры BIN: ${a.size} / ${b?.size ?: "нет второго"} байт; блок статистики 128 байт")
        appendLine()
        appendLine("КАНДИДАТНЫЕ БЛОКИ (эвристика, не карты)")
        ranked.forEach{appendLine("0x%06X–0x%06X H=%.2f уник=%d 00=%d%% FF=%d%% diff=%d%%".format(it.start,it.end-1,it.entropy,it.distinct,it.zero,it.ff,it.changed))}
        appendLine()
        appendLine("ПОСЛЕДОВАТЕЛЬНОСТИ С ПОСТОЯННЫМ ШАГОМ")
        if(seq.isEmpty())appendLine("Не найдены")
        seq.forEach{appendLine("0x%06X %d-bit %s count=%d step=%+d [%s]".format(it.offset,it.width*8,it.endian,it.count,it.step,it.head))}
        if(b!=null){
            appendLine()
            appendLine("БЛОКИ С НАИБОЛЬШИМ ЧИСЛОМ ИЗМЕНЕНИЙ")
            blocks.filter{it.changed>0}.sortedByDescending{it.changed}.take(25).forEach{
                appendLine("0x%06X–0x%06X: изменено около %d%%".format(it.start,it.end-1,it.changed))
            }
        }
        appendLine()
        appendLine("ВАЖНО: регулярность, энтропия и изменения не доказывают, что участок является калибровкой.")
        appendLine("Машинный код также может содержать последовательности и таблицеподобные данные.")
        appendLine("Для подтверждения нужны известные оси, масштаб, единицы и независимые эталонные данные.")
        appendLine("BIN не изменяются; запись в ЭБУ не выполняется.")
    }
}

@Composable
internal fun StructuredRegionCard(bytes:ByteArray,secondBytes:ByteArray?,panel:Color,accent:Color){
    val report=remember(bytes,secondBytes){makeRegionReport(bytes,secondBytes)}
    var expanded by remember(bytes,secondBytes){mutableStateOf(false)}
    val context=androidx.compose.ui.platform.LocalContext.current
    Card(colors=CardDefaults.cardColors(containerColor=panel),modifier=Modifier.fillMaxWidth()){
        Column(Modifier.padding(14.dp),verticalArrangement=Arrangement.spacedBy(8.dp)){
            Text("АНАЛИЗ СТРУКТУРИРОВАННЫХ ОБЛАСТЕЙ",color=accent)
            Text("Статистика блоков, поиск числовых рядов с постоянным шагом и сравнение областей двух BIN. Это поиск кандидатов, а не автоматическое распознавание карт.",color=Color(0xFFFFC078),fontSize=11.sp)
            OutlinedButton(onClick={expanded=!expanded}){Text(if(expanded)"Скрыть отчёт" else "Показать полный отчёт")}
            if(expanded){
                Text(report,fontFamily=FontFamily.Monospace,fontSize=10.sp,lineHeight=14.sp)
                Button(onClick={
                    val intent=android.content.Intent(android.content.Intent.ACTION_SEND).apply{
                        type="text/plain";putExtra(android.content.Intent.EXTRA_SUBJECT,"M74 Analyzer — структурные области");putExtra(android.content.Intent.EXTRA_TEXT,report)
                    }
                    context.startActivity(android.content.Intent.createChooser(intent,"Экспорт отчёта"))
                }){Text("Экспортировать отчёт")}
            }
        }
    }
}