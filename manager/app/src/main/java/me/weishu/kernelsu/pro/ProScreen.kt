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
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInParent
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
fun ProScreen(section: String = "inspect") {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var report by remember { mutableStateOf<ModuleReport?>(null) }
    var status by remember { mutableStateOf("") }
    var envItems by remember { mutableStateOf<List<EnvItem>>(emptyList()) }
    var snow by remember { mutableStateOf(ProPrefs.snowEnabled(ctx)) }
    var hideStatus by remember { mutableStateOf("") }
    var whitelist by remember { mutableStateOf(WhitelistLogic.prune(ProPrefs.whitelist(ctx), System.currentTimeMillis())) }
    var wlSubject by remember { mutableStateOf("") }
    var wlPath by remember { mutableStateOf("/system/app") }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            status = "正在安检扫描…"
            scope.launch {
                val r = withContext(Dispatchers.IO) {
                    runCatching {
                        ctx.contentResolver.openInputStream(uri)?.use { ModuleInspector.inspectFile("picked-file", it) }
                    }.getOrNull()
                }
                report = r
                status = if (r == null) "读取失败，请确认选的是模块 zip 包" else ""
            }
        }
    }

    val scrollState = rememberScrollState()
    val sectionOffsets = remember { mutableMapOf<String, Int>() }
    LaunchedEffect(section) {
        kotlinx.coroutines.delay(350)
        sectionOffsets[section]?.let { scrollState.animateScrollTo((it - 60).coerceAtLeast(0)) }
    }
    Box(Modifier.fillMaxSize()) {
        ProBackground()
        Column(
            Modifier.fillMaxSize().verticalScroll(scrollState).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Spacer(Modifier.height(36.dp))
            Text("KernelSU Pro 安全中心", color = ProColors.TextMain, fontSize = 24.sp, fontWeight = FontWeight.Bold)
            Text("非官方改版，基于 KernelSU 开源项目 · 内测预览版，未真机测试", color = ProColors.TextSub, fontSize = 13.sp)

            ProGlassCard(modifier = Modifier.onGloballyPositioned { sectionOffsets["inspect"] = it.positionInParent().y.toInt() }, highlighted = section == "inspect") {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("🛡 模块安检 · 透视报告", color = ProColors.TextMain, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    Text("选一个模块 zip，装之前先透视：改什么、要什么权限、联不联网、有没有格机风险。只静态扫描，不运行包内代码。", color = ProColors.TextSub, fontSize = 13.sp)
                    Button(onClick = { picker.launch(arrayOf("application/zip", "application/octet-stream")) }) { Text("选择模块包安检") }
                    if (status.isNotBlank()) Text(status, color = ProColors.TextSub, fontSize = 13.sp)
                    report?.let { Text(it.plainReport(), color = ProColors.TextMain, fontSize = 13.sp) }
                }
            }

            ProGlassCard(modifier = Modifier.onGloballyPositioned { sectionOffsets["env"] = it.positionInParent().y.toInt() }, highlighted = section == "env") {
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

            ProGlassCard(modifier = Modifier.onGloballyPositioned { sectionOffsets["hide"] = it.positionInParent().y.toInt() }, highlighted = section == "hide") {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("一键隐藏", color = ProColors.TextMain, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    Text("不分档，点一下直接套用我们能做到的最强配置：内核卸载挂载隐藏 + SELinux 隐藏。再到「授权」页给银行/游戏/支付等应用逐个开隔离。把能做好的环境做到最好，但完美隐藏不存在，硬件强完整性解锁状态下无法伪造，不承诺过所有检测。", color = ProColors.TextSub, fontSize = 13.sp)
                    ProGradientButton(text = "一键隐藏（最强配置）", enabled = true) {
                        hideStatus = try {
                            val umount = me.weishu.kernelsu.Natives.setKernelUmountEnabled(true)
                            val selinux = me.weishu.kernelsu.Natives.setSelinuxHideEnabled(true)
                            if (umount && selinux == 0) "已套用最强隐藏配置。再去「授权」页给风险应用开隔离，然后跑一次环境检测看还缺哪层。"
                            else "没套用成功：多半是 Pro 内核还没装或没配对。先装好内核，再回来点；文件安检不受影响。"
                        } catch (e: Throwable) {
                            "没套用成功：Pro 内核未安装或未配对。先装好内核再试。"
                        }
                    }
                    if (hideStatus.isNotBlank()) Text(hideStatus, color = ProColors.TextSub, fontSize = 13.sp)
                }
            }

            ProGlassCard(modifier = Modifier.onGloballyPositioned { sectionOffsets["whitelist"] = it.positionInParent().y.toInt() }, highlighted = section == "whitelist") {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("白名单管理（临时放行）", color = ProColors.TextMain, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    Text("删除 system 一律拦截；白名单按「应用/模块 + 路径」临时放行 10 分钟，到期自动收回，不给永久通行证。内核强制拦截属阶段 B。", color = ProColors.TextSub, fontSize = 13.sp)
                    OutlinedTextField(wlSubject, { wlSubject = it }, label = { Text("应用包名或模块 id") }, modifier = Modifier.fillMaxWidth(), colors = proTextFieldColors())
                    OutlinedTextField(wlPath, { wlPath = it }, label = { Text("允许的路径范围") }, modifier = Modifier.fillMaxWidth(), colors = proTextFieldColors())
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

            ProGlassCard(modifier = Modifier.onGloballyPositioned { sectionOffsets["conflict"] = it.positionInParent().y.toInt() }, highlighted = section == "conflict") {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("防模块冲突 · 救砖模式", color = ProColors.TextMain, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    Text("装新模块前用上方安检透视，并与已装模块比对文件覆盖/属性/Zygisk/metamodule/隐藏叠加冲突。开机异常时上游安全模式会跳过模块脚本；连续启动失败请进安全模式禁用问题模块。刷机前务必完整备份。", color = ProColors.TextSub, fontSize = 13.sp)
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("雪花飘落动效", color = ProColors.TextMain, fontSize = 15.sp)
                        Switch(checked = ProPrefs.snowState.value, onCheckedChange = { snow = it; ProPrefs.setSnow(ctx, it) })
                    }
                }
            }
            ProGlassCard(
                modifier = Modifier.onGloballyPositioned { sectionOffsets["rescue"] = it.positionInParent().y.toInt() },
                highlighted = section == "rescue",
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("🧯 救砖模式", color = ProColors.TextMain, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    Text("刷之前先备后路，砖了照步骤救。", color = ProColors.TextSub, fontSize = 13.sp)
                    var rescueStatus by remember { mutableStateOf("") }
                    ProGradientButton(text = "生成救砖包（步骤卡+模块清单）", enabled = true) {
                        rescueStatus = generateRescueKit(ctx)
                    }
                    Button(onClick = { rescueStatus = disableAllModules() }) { Text("禁用全部模块（下次开机生效）") }
                    Text(
                        "步骤卡：1 卡开机先长按音量下+电源进 Recovery；2 选安全模式/禁用模块后重启；3 能进系统后到模块页逐个启用排查；4 进不去就刷回备份的 boot/init_boot 原镜像；5 还不行再考虑双清（会丢数据，最后手段）。刷机前务必完整备份。",
                        color = ProColors.TextSub, fontSize = 13.sp,
                    )
                    if (rescueStatus.isNotBlank()) Text(rescueStatus, color = ProColors.TextMain, fontSize = 13.sp)
                }
            }
            Spacer(Modifier.height(80.dp))
        }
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

@androidx.compose.runtime.Composable
fun proTextFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedTextColor = androidx.compose.ui.graphics.Color.White,
    unfocusedTextColor = androidx.compose.ui.graphics.Color.White,
    focusedLabelColor = androidx.compose.ui.graphics.Color(0xFFD8CCFF),
    unfocusedLabelColor = androidx.compose.ui.graphics.Color(0xFFD8CCFF),
    focusedPlaceholderColor = androidx.compose.ui.graphics.Color(0xB3D8CCFF),
    unfocusedPlaceholderColor = androidx.compose.ui.graphics.Color(0xB3D8CCFF),
    focusedBorderColor = androidx.compose.ui.graphics.Color(0xFFB39DDB),
    unfocusedBorderColor = androidx.compose.ui.graphics.Color(0x99B39DDB),
    cursorColor = androidx.compose.ui.graphics.Color.White,
    focusedContainerColor = androidx.compose.ui.graphics.Color(0x663B1D7A),
    unfocusedContainerColor = androidx.compose.ui.graphics.Color(0x663B1D7A),
)

private fun rootShell(cmd: String): Pair<Boolean, String> = try {
    val r = com.topjohnwu.superuser.Shell.cmd(cmd).exec()
    r.isSuccess to (r.out.joinToString("\n") + r.err.joinToString("\n")).trim()
} catch (e: Throwable) { false to (e.message ?: "shell 失败") }

private fun generateRescueKit(ctx: android.content.Context): String {
    val (ok, modules) = rootShell("ls /data/adb/modules 2>/dev/null")
    val text = buildString {
        appendLine("KernelSU Pro 救砖包")
        appendLine("生成时间：${java.util.Date()}")
        appendLine("已装模块：")
        appendLine(if (ok && modules.isNotBlank()) modules else "（读不到，内核未装或未授权）")
        appendLine()
        appendLine("救砖步骤：")
        appendLine("1 卡开机：长按音量下+电源进 Recovery")
        appendLine("2 选安全模式/禁用全部模块后重启")
        appendLine("3 能进系统后到模块页逐个启用排查问题模块")
        appendLine("4 进不去：刷回备份的 boot/init_boot 原镜像")
        appendLine("5 最后手段才是双清（会丢数据）")
        appendLine("提醒：刷机前完整备份 boot/init_boot/vbmeta 到电脑或云盘")
    }
    return try {
        val dir = android.os.Environment.getExternalStoragePublicDirectory(android.os.Environment.DIRECTORY_DOWNLOADS)
        val f = java.io.File(dir, "KernelSUPro-救砖包.txt")
        f.writeText(text)
        "救砖包已生成：下载目录/KernelSUPro-救砖包.txt。建议再拷一份到云盘或电脑，手机砖了也能看。"
    } catch (e: Throwable) {
        "生成失败：${e.message}。先给存储权限，或截图保存本页步骤卡。"
    }
}

private fun disableAllModules(): String {
    val (ok, out) = rootShell("for d in /data/adb/modules/*/; do touch \"\$d/disable\"; done; ls /data/adb/modules 2>/dev/null | wc -l")
    return if (ok) "已禁用全部模块（共 ${out.trim()} 个），重启后生效。能开机后到模块页逐个启用排查。"
    else "禁用失败：多半是内核未装或没给 Root。卡开机时走 Recovery 安全模式禁用。"
}
