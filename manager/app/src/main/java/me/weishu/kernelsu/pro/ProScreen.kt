package me.weishu.kernelsu.pro

import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/** KernelSU Pro 功能页：安检透视 / 防冲突 / 环境检测 / 一键隐藏 / 白名单 / 救砖说明 */
@Composable
fun ProScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var report by remember { mutableStateOf<ModuleReport?>(null) }
    var status by remember { mutableStateOf("") }
    var envItems by remember { mutableStateOf<List<EnvItem>>(emptyList()) }
    var snow by remember { mutableStateOf(ProPrefs.snowEnabled(ctx)) }
    var hideMode by remember { mutableStateOf(ProPrefs.hideMode(ctx)) }
    var whitelist by remember { mutableStateOf(WhitelistLogic.prune(ProPrefs.whitelist(ctx), System.currentTimeMillis())) }
    var wlSubject by remember { mutableStateOf("") }
    var wlPath by remember { mutableStateOf("/system/app") }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            status = "正在安检扫描…"
            scope.launch {
                val r = withContext(Dispatchers.IO) {
                    runCatching {
                        ctx.contentResolver.openInputStream(uri)?.use { ModuleInspector.inspectZip(it) }
                    }.getOrNull()
                }
                report = r
                status = if (r == null) "读取失败，请确认选的是模块 zip 包" else ""
            }
        }
    }

    Box(Modifier.fillMaxSize()) {
        ProBackground()
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Spacer(Modifier.height(36.dp))
            Text("KernelSU Pro 安全中心", color = ProColors.TextMain, fontSize = 24.sp, fontWeight = FontWeight.Bold)
            Text("非官方改版，基于 KernelSU 开源项目 · 内测预览版，未真机测试", color = ProColors.TextSub, fontSize = 13.sp)

            ProGlassCard {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("🛡 模块安检 · 透视报告", color = ProColors.TextMain, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    Text("选一个模块 zip，装之前先透视：改什么、要什么权限、联不联网、有没有格机风险。只静态扫描，不运行包内代码。", color = ProColors.TextSub, fontSize = 13.sp)
                    Button(onClick = { picker.launch(arrayOf("application/zip", "application/octet-stream")) }) { Text("选择模块包安检") }
                    if (status.isNotBlank()) Text(status, color = ProColors.TextSub, fontSize = 13.sp)
                    report?.let { Text(it.plainReport(), color = ProColors.TextMain, fontSize = 13.sp) }
                }
            }

            ProGlassCard {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("环境检测（一键体检）", color = ProColors.TextMain, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    Button(onClick = {
                        envItems = EnvCheckLogic.evaluate(collectEnv())
                    }) { Text("开始体检") }
                    envItems.forEach { item ->
                        val mark = when (item.level) { RiskLevel.PASS -> "✅"; RiskLevel.WARN -> "⚠️"; RiskLevel.BLOCK -> "⛔" }
                        Text("$mark ${item.title}：${item.plain}", color = ProColors.TextMain, fontSize = 13.sp)
                    }
                }
            }

            ProGlassCard {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("一键隐藏", color = ProColors.TextMain, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    Text("基于上游 kernel_umount / SELinux 隐藏 / App Profile 按应用隔离。完美隐藏不存在，硬件强完整性解锁状态下无法伪造。", color = ProColors.TextSub, fontSize = 13.sp)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("日常模式", "强力模式").forEach { mode ->
                            Button(
                                onClick = { hideMode = mode; ProPrefs.setHideMode(ctx, mode) },
                                enabled = hideMode != mode,
                            ) { Text(mode) }
                        }
                    }
                    Text("当前：$hideMode。到「授权」页逐个应用套用隐藏配置；风险应用（银行/游戏/支付）建议强力模式。", color = ProColors.TextSub, fontSize = 13.sp)
                }
            }

            ProGlassCard {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("白名单管理（临时放行）", color = ProColors.TextMain, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    Text("删除 system 一律拦截；白名单按「应用/模块 + 路径」临时放行 10 分钟，到期自动收回，不给永久通行证。内核强制拦截属阶段 B。", color = ProColors.TextSub, fontSize = 13.sp)
                    OutlinedTextField(wlSubject, { wlSubject = it }, label = { Text("应用包名或模块 id") }, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(wlPath, { wlPath = it }, label = { Text("允许的路径范围") }, modifier = Modifier.fillMaxWidth())
                    Button(onClick = {
                        if (wlSubject.isNotBlank()) {
                            val list = whitelist + WhitelistEntry(wlSubject.trim(), wlPath.trim(), System.currentTimeMillis() + 10 * 60 * 1000)
                            whitelist = list; ProPrefs.saveWhitelist(ctx, list)
                        }
                    }) { Text("临时放行 10 分钟") }
                    whitelist.forEach { e ->
                        val left = ((e.expiresAtMillis - System.currentTimeMillis()) / 60000).coerceAtLeast(0)
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text("${e.subject} → ${e.pathPrefix}（剩 $left 分钟）", color = ProColors.TextMain, fontSize = 13.sp)
                            Button(onClick = {
                                val list = whitelist - e; whitelist = list; ProPrefs.saveWhitelist(ctx, list)
                            }) { Text("收回") }
                        }
                    }
                }
            }

            ProGlassCard {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("防模块冲突 · 救砖模式", color = ProColors.TextMain, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    Text("装新模块前用上方安检透视，并与已装模块比对文件覆盖/属性/Zygisk/metamodule/隐藏叠加冲突。开机异常时上游安全模式会跳过模块脚本；连续启动失败请进安全模式禁用问题模块。刷机前务必完整备份。", color = ProColors.TextSub, fontSize = 13.sp)
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("雪花飘落动效", color = ProColors.TextMain, fontSize = 15.sp)
                        Switch(checked = snow, onCheckedChange = { snow = it; ProPrefs.setSnow(ctx, it) })
                    }
                }
            }
            Spacer(Modifier.height(80.dp))
        }
        if (snow) Snowfall()
    }
}

private fun getProp(key: String): String? = runCatching {
    val cls = Class.forName("android.os.SystemProperties")
    val m = cls.getMethod("get", String::class.java)
    (m.invoke(null, key) as? String)?.ifBlank { null }
}.getOrNull()

private fun collectEnv(): EnvInput {
    val locked = getProp("ro.boot.flash.locked")?.let { it == "1" }
    val vb = getProp("ro.boot.verifiedbootstate")
    val selinux = runCatching { File("/sys/fs/selinux/enforce").readText().trim() == "1" }.getOrNull()
    val traces = mutableListOf<String>()
    if (File("/data/adb/modules").exists()) traces += "模块目录可见"
    if (getProp("ro.debuggable") == "1") traces += "ro.debuggable=1"
    return EnvInput(
        bootloaderLocked = locked,
        verifiedBootState = vb,
        selinuxEnforcing = selinux,
        kernelVersion = "${System.getProperty("os.version") ?: ""} · ${Build.MODEL}",
        managerPaired = null,
        tracesExposed = traces,
    )
}
