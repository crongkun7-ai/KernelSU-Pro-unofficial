package me.weishu.kernelsu.pro

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.zip.ZipInputStream

/**
 * KernelSU Pro 模块安检 / 透视 / 冲突引擎（纯逻辑，无 Android 依赖，可桌面单测）。
 * 只做静态分析：读模块 zip 条目与文本，绝不执行包内任何代码。
 * 内核执行层守关属阶段 B，本引擎只负责装前文件层安检与透视报告。
 */
enum class RiskLevel { PASS, WARN, BLOCK }

data class Finding(val level: RiskLevel, val title: String, val detail: String, val where: String = "")

data class ModuleEntryData(val name: String, val size: Long, val text: String? = null, val head: ByteArray = ByteArray(0))

data class ModuleReport(
    val id: String = "",
    val name: String = "",
    val version: String = "",
    val author: String = "",
    val description: String = "",
    val level: RiskLevel = RiskLevel.PASS,
    val findings: List<Finding> = emptyList(),
    val changedPaths: List<String> = emptyList(),
    val scripts: List<String> = emptyList(),
    val binaries: List<String> = emptyList(),
    val networkHosts: List<String> = emptyList(),
    val props: Map<String, String> = emptyMap(),
    val hasZygisk: Boolean = false,
    val isMetamodule: Boolean = false,
    val hideLike: Boolean = false,
    val entryCount: Int = 0,
) {
    /** 大白话透视报告 */
    fun plainReport(): String = buildString {
        appendLine("模块：${name.ifBlank { id.ifBlank { "未知" } }} ${version}")
        if (author.isNotBlank()) appendLine("作者：$author")
        if (description.isNotBlank()) appendLine("简介：$description")
        appendLine(
            "安检结论：" + when (level) {
                RiskLevel.PASS -> "通过，没发现明显危险"
                RiskLevel.WARN -> "警告，有可疑点，确认后再装"
                RiskLevel.BLOCK -> "拦截，发现格机类危险指令，不建议安装"
            }
        )
        appendLine("包内文件：$entryCount 个；开机脚本：${scripts.size} 个；二进制程序：${binaries.size} 个")
        if (changedPaths.isNotEmpty()) appendLine("会改动/覆盖的系统路径（${changedPaths.size} 处）：${changedPaths.take(12).joinToString("、")}")
        if (networkHosts.isNotEmpty()) appendLine("会联网到：${networkHosts.joinToString("、")}")
        if (hasZygisk) appendLine("包含 Zygisk 注入组件（权限很高）")
        if (isMetamodule) appendLine("这是 metamodule（挂载型模块，同一时间只能启用一个）")
        if (hideLike) appendLine("看起来是隐藏/伪装类模块，和其他隐藏模块叠加容易冲突")
        if (findings.isEmpty()) appendLine("未命中风险规则。注意：加密/加壳内容无法完全看清，内核守关（阶段 B）上线前仍要谨慎。")
        findings.forEach { f ->
            appendLine("- [${when (f.level) { RiskLevel.BLOCK -> "拦截"; RiskLevel.WARN -> "警告"; RiskLevel.PASS -> "提示" }}] ${f.title}：${f.detail}" + if (f.where.isNotBlank()) "（${f.where}）" else "")
        }
    }
}

object ModuleInspector {
    private val scriptNames = setOf("customize.sh", "post-fs-data.sh", "service.sh", "uninstall.sh", "action.sh", "metauninstall.sh")
    private val systemRoots = listOf("system/", "vendor/", "product/", "system_ext/", "odm/")

    private data class Rule(val level: RiskLevel, val title: String, val detail: String, val regex: Regex)

    private val rules = listOf(
        Rule(RiskLevel.BLOCK, "删除系统分区文件", "脚本里有批量删除 system/vendor/product 等系统目录的指令，命中删除 system 硬规则",
            Regex("""rm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+/(system|vendor|product|system_ext|odm)(/|\s|$)""")),
        Rule(RiskLevel.BLOCK, "格式化/写块设备", "有格式化分区或往块设备裸写的指令，可能直接格机变砖",
            Regex("""(mkfs\.|mke2fs|make_ext4fs|dd\s+[^|]*of=/dev/block|blkdiscard|wipefs)""")),
        Rule(RiskLevel.BLOCK, "恢复出厂指令", "有触发恢复出厂/清除数据的指令",
            Regex("""(--wipe_data|wipe-data|cmd\s+recovery|recovery\s+--|MASTER_CLEAR|factory[_ ]?reset|format\s+/data)""", RegexOption.IGNORE_CASE)),
        Rule(RiskLevel.BLOCK, "清空用户数据", "有批量删除 /data 的指令，会清掉全部应用数据",
            Regex("""rm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+/data(\s|$|/\*|/\s)""")),
        Rule(RiskLevel.WARN, "下载后执行", "联网下载东西后直接运行，下载内容无法安检",
            Regex("""(curl|wget)[^\n]*(\|\s*(sh|bash)|&&[^\n]*(chmod\s+\+x|sh\s|exec))""")),
        Rule(RiskLevel.WARN, "编码混淆执行", "有解码后执行的写法，真实意图被藏起来了",
            Regex("""(base64\s+-d|openssl\s+enc\s+-d|xxd\s+-r)[^\n]*(\|\s*(sh|bash)|eval)""")),
        Rule(RiskLevel.WARN, "动态拼接命令", "用 eval 动态拼命令执行，静态安检看不清",
            Regex("""\beval\s+["'$]""")),
        Rule(RiskLevel.WARN, "关闭 SELinux", "把 SELinux 改成宽容模式，系统防护会被削弱",
            Regex("""setenforce\s+0""")),
        Rule(RiskLevel.WARN, "伪装引导锁状态", "改引导锁/校验启动属性（伪回锁类行为），检测方可能识别",
            Regex("""resetprop\s+ro\.boot\.(flash\.locked|verifiedbootstate|vbmeta)""")),
        Rule(RiskLevel.WARN, "证明伪装相关", "涉及密钥证明/keybox 伪装，密钥可能被吊销且来源需谨慎",
            Regex("""(keybox|keymint|keystore2|attestation)""", RegexOption.IGNORE_CASE)),
        Rule(RiskLevel.WARN, "进程注入", "有注入其他进程的痕迹，权限面很大",
            Regex("""(ptrace|inject|zygisk)""", RegexOption.IGNORE_CASE)),
        Rule(RiskLevel.WARN, "放宽文件权限", "把文件权限开到 777，任何应用都可能读写",
            Regex("""chmod\s+(-R\s+)?777""")),
        Rule(RiskLevel.WARN, "删除其他模块/管理器", "会删其他模块或管理器文件，可能破坏现有环境",
            Regex("""rm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+/data/adb/(modules|ksu)""")),
        Rule(RiskLevel.WARN, "通用批量删除", "有批量删除文件的指令，请确认删的是什么",
            Regex("""rm\s+-[a-zA-Z]*rf""")),
    )

    fun inspectZip(input: InputStream): ModuleReport {
        val entries = mutableListOf<ModuleEntryData>()
        ZipInputStream(input).use { zip ->
            var e = zip.nextEntry
            var guard = 0
            while (e != null && guard < 4000) {
                guard++
                val name = e.name.replace('\\', '/').trimStart('/')
                if (!e.isDirectory && !name.contains("..")) {
                    val buf = ByteArrayOutputStream()
                    val chunk = ByteArray(8192)
                    var total = 0L
                    while (true) {
                        val n = zip.read(chunk)
                        if (n <= 0) break
                        total += n
                        if (buf.size() < 512 * 1024) buf.write(chunk, 0, minOf(n, 512 * 1024 - buf.size()))
                        if (total > 64L * 1024 * 1024) break
                    }
                    val bytes = buf.toByteArray()
                    val isText = name.endsWith(".sh") || name.endsWith(".prop") || name.endsWith(".rule") ||
                        name.endsWith(".txt") || name.endsWith(".json") || name.endsWith(".toml") || name.endsWith(".html")
                    entries += ModuleEntryData(
                        name = name,
                        size = if (e.size >= 0) e.size else total,
                        text = if (isText) bytes.toString(Charsets.UTF_8) else null,
                        head = bytes.copyOf(minOf(bytes.size, 4096)),
                    )
                }
                zip.closeEntry()
                e = zip.nextEntry
            }
        }
        return inspect(entries)
    }

    fun inspect(entries: List<ModuleEntryData>): ModuleReport {
        val findings = mutableListOf<Finding>()
        var id = ""; var name = ""; var version = ""; var author = ""; var desc = ""
        var metamodule = false
        val props = mutableMapOf<String, String>()

        entries.firstOrNull { it.name == "module.prop" }?.text?.lineSequence()?.forEach { line ->
            val kv = line.split("=", limit = 2)
            if (kv.size == 2) when (kv[0].trim()) {
                "id" -> id = kv[1].trim()
                "name" -> name = kv[1].trim()
                "version" -> version = kv[1].trim()
                "author" -> author = kv[1].trim()
                "description" -> desc = kv[1].trim()
                "metamodule" -> metamodule = kv[1].trim() == "1"
            }
        }
        if (id.isBlank()) findings += Finding(RiskLevel.WARN, "缺少模块信息", "包里没有标准 module.prop，来历和版本说不清")

        val scripts = entries.filter { it.name.substringAfterLast('/') in scriptNames || it.name.endsWith(".sh") }.map { it.name }
        val binaries = entries.filter { e ->
            val h = e.head
            (h.size >= 4 && h[0] == 0x7f.toByte() && h[1] == 'E'.code.toByte()) || e.name.endsWith(".so")
        }.map { it.name }

        val changed = entries.map { it.name }.filter { n -> systemRoots.any { n.startsWith(it) } }
        val hosts = sortedSetOf<String>()
        val urlRegex = Regex("""https?://([A-Za-z0-9.\-]+)""")

        for (e in entries) {
            val text = e.text ?: continue
            urlRegex.findAll(text).forEach { hosts += it.groupValues[1] }
            if (e.name.endsWith("system.prop")) {
                text.lineSequence().forEach { line ->
                    val kv = line.split("=", limit = 2)
                    if (kv.size == 2 && !line.trimStart().startsWith("#")) props[kv[0].trim()] = kv[1].trim()
                }
            }
            for (rule in rules) {
                if (rule.regex.containsMatchIn(text)) {
                    // 通用批量删除已被更具体的拦截规则覆盖时不重复报
                    if (rule.title == "通用批量删除" && findings.any { it.level == RiskLevel.BLOCK && it.where == e.name }) continue
                    findings += Finding(rule.level, rule.title, rule.detail, e.name)
                }
            }
            if (text.length > 20000 && text.count { it.isLetterOrDigit() || it in "+/=" } > text.length * 0.9) {
                findings += Finding(RiskLevel.WARN, "疑似加密载荷", "脚本里有一大段编码文本，真实内容安检看不清", e.name)
            }
        }

        for (e in entries) {
            val headText = e.head.toString(Charsets.ISO_8859_1)
            if (headText.contains("UPX!")) {
                findings += Finding(RiskLevel.WARN, "加壳二进制", "程序被 UPX 加壳，内部行为无法静态审查", e.name)
            }
        }
        if (binaries.isNotEmpty() && scripts.any { it.endsWith("customize.sh") }) {
            val customize = entries.firstOrNull { it.name.endsWith("customize.sh") }?.text.orEmpty()
            if (binaries.any { customize.contains(it.substringAfterLast('/')) }) {
                findings += Finding(RiskLevel.WARN, "安装时运行二进制", "安装脚本会直接以 Root 运行包内程序，装之前务必确认来源", "customize.sh")
            }
        }
        if (hosts.isNotEmpty()) {
            findings += Finding(RiskLevel.WARN, "会联网", "模块会连接：${hosts.joinToString("、")}，上传什么内容静态看不清")
        }

        val hasZygisk = entries.any { it.name.startsWith("zygisk/") }
        val hideLike = listOf(name, desc, id).joinToString(" ").lowercase().let {
            listOf("hide", "隐藏", "safetynet", "play integrity", "attestation", "keymint", "伪装").any { k -> it.contains(k) }
        } || findings.any { it.title == "伪装引导锁状态" || it.title == "证明伪装相关" }

        val level = when {
            findings.any { it.level == RiskLevel.BLOCK } -> RiskLevel.BLOCK
            findings.any { it.level == RiskLevel.WARN } -> RiskLevel.WARN
            else -> RiskLevel.PASS
        }
        return ModuleReport(
            id = id, name = name, version = version, author = author, description = desc,
            level = level, findings = findings.distinctBy { it.title },
            changedPaths = changed, scripts = scripts, binaries = binaries,
            networkHosts = hosts.toList(), props = props,
            hasZygisk = hasZygisk, isMetamodule = metamodule, hideLike = hideLike,
            entryCount = entries.size,
        )
    }

    /** 防模块冲突预检：新模块 vs 已装模块 */
    fun conflicts(newModule: ModuleReport, installed: List<ModuleReport>): List<Finding> {
        val out = mutableListOf<Finding>()
        for (old in installed) {
            if (newModule.id.isNotBlank() && newModule.id == old.id) {
                out += Finding(RiskLevel.WARN, "模块 id 重复", "和已装的「${old.name}」是同一个 id，安装会覆盖旧版", old.id)
            }
            val overlap = newModule.changedPaths.intersect(old.changedPaths.toSet())
            if (overlap.isNotEmpty()) {
                out += Finding(RiskLevel.WARN, "改同一批系统文件", "和「${old.name}」都改 ${overlap.take(5).joinToString("、")}，后装的会盖掉先装的", old.id)
            }
            val propClash = newModule.props.keys.intersect(old.props.keys).filter { newModule.props[it] != old.props[it] }
            if (propClash.isNotEmpty()) {
                out += Finding(RiskLevel.WARN, "系统属性打架", "和「${old.name}」对 ${propClash.joinToString("、")} 写了不同的值，最终听谁的看加载顺序", old.id)
            }
            if (newModule.hasZygisk && old.hasZygisk && newModule.id != old.id) {
                out += Finding(RiskLevel.WARN, "多个 Zygisk 组件", "和「${old.name}」都有 Zygisk 注入，可能互相干扰甚至卡开机", old.id)
            }
            if (newModule.isMetamodule && old.isMetamodule && newModule.id != old.id) {
                out += Finding(RiskLevel.BLOCK, "多个 metamodule", "同一时间只能启用一个 metamodule，和「${old.name}」冲突，必须先禁用一个", old.id)
            }
            if (newModule.hideLike && old.hideLike && newModule.id != old.id) {
                out += Finding(RiskLevel.WARN, "隐藏类模块叠加", "和「${old.name}」都是隐藏/伪装类，叠加容易互相露馅，建议二选一", old.id)
            }
        }
        return out
    }
}

/** 白名单：应用/模块 + 路径范围，默认临时放行，到期自动收回 */
data class WhitelistEntry(val subject: String, val pathPrefix: String, val expiresAtMillis: Long) {
    fun isActive(nowMillis: Long): Boolean = nowMillis < expiresAtMillis
    fun serialize(): String = "$subject\t$pathPrefix\t$expiresAtMillis"
    companion object {
        fun parse(line: String): WhitelistEntry? {
            val p = line.split("\t")
            if (p.size != 3) return null
            val exp = p[2].toLongOrNull() ?: return null
            return WhitelistEntry(p[0], p[1], exp)
        }
    }
}

object WhitelistLogic {
    fun prune(entries: List<WhitelistEntry>, nowMillis: Long): List<WhitelistEntry> =
        entries.filter { it.isActive(nowMillis) }

    /** 删除 system 硬规则判定：白名单临时放行才允许（阶段 B 内核强制，管理器层同口径） */
    fun isDeleteAllowed(path: String, subject: String, entries: List<WhitelistEntry>, nowMillis: Long): Boolean {
        val protectedRoots = listOf("/system", "/vendor", "/product", "/system_ext", "/odm")
        if (protectedRoots.none { path == it || path.startsWith("$it/") }) return true
        return entries.any {
            it.subject == subject && it.isActive(nowMillis) &&
                (path == it.pathPrefix || path.startsWith(it.pathPrefix.trimEnd('/') + "/"))
        }
    }
}

/** 环境检测八项的判定逻辑（输入由界面层采集，逻辑可单测） */
data class EnvInput(
    val bootloaderLocked: Boolean? = null,
    val verifiedBootState: String? = null,
    val selinuxEnforcing: Boolean? = null,
    val kernelVersion: String = "",
    val managerPaired: Boolean? = null,
    val moduleIssues: List<String> = emptyList(),
    val tracesExposed: List<String> = emptyList(),
    val integrityNote: String = "",
)

data class EnvItem(val title: String, val level: RiskLevel, val plain: String)

object EnvCheckLogic {
    fun evaluate(input: EnvInput): List<EnvItem> = listOf(
        EnvItem("引导锁", when (input.bootloaderLocked) {
            true -> RiskLevel.PASS; false -> RiskLevel.WARN; null -> RiskLevel.WARN
        }, when (input.bootloaderLocked) {
            true -> "引导锁已锁定，原厂状态"
            false -> "引导锁已解锁（Root 前提），部分银行/支付应用可能因此拒绝服务"
            null -> "读不到引导锁状态，无法确认"
        }),
        EnvItem("校验启动", when (input.verifiedBootState?.lowercase()) {
            "green" -> RiskLevel.PASS; "yellow", "orange" -> RiskLevel.WARN; "red" -> RiskLevel.BLOCK; else -> RiskLevel.WARN
        }, "校验启动状态：${input.verifiedBootState ?: "未知"}。green 是原厂未篡改，yellow/orange 说明系统被改过"),
        EnvItem("SELinux", when (input.selinuxEnforcing) {
            true -> RiskLevel.PASS; false -> RiskLevel.BLOCK; null -> RiskLevel.WARN
        }, when (input.selinuxEnforcing) {
            true -> "SELinux 强制执行中，系统防护正常"
            false -> "SELinux 被改成宽容模式，防护被削弱，建议恢复强制"
            null -> "读不到 SELinux 状态"
        }),
        EnvItem("内核匹配", if (input.kernelVersion.isNotBlank()) RiskLevel.PASS else RiskLevel.WARN,
            "当前内核：${input.kernelVersion.ifBlank { "未知" }}。管理器需与配对内核同源工作，官方内核不认本管理器签名"),
        EnvItem("签名配对", when (input.managerPaired) {
            true -> RiskLevel.PASS; false -> RiskLevel.WARN; null -> RiskLevel.WARN
        }, when (input.managerPaired) {
            true -> "管理器与内核签名配对"
            else -> "未确认与内核配对（内测期正常，阶段 B 配对内核后复查）"
        }),
        EnvItem("模块健康", if (input.moduleIssues.isEmpty()) RiskLevel.PASS else RiskLevel.WARN,
            if (input.moduleIssues.isEmpty()) "没发现模块冲突或危险模块" else "发现问题：${input.moduleIssues.joinToString("；")}"),
        EnvItem("痕迹暴露", if (input.tracesExposed.isEmpty()) RiskLevel.PASS else RiskLevel.WARN,
            if (input.tracesExposed.isEmpty()) "常见 Root 痕迹未明显暴露" else "可能被应用检测到的痕迹：${input.tracesExposed.joinToString("、")}，可用一键隐藏改善"),
        EnvItem("完整性证明", RiskLevel.WARN,
            input.integrityNote.ifBlank { "Play Integrity 强完整性需硬件证明，解锁状态下无法伪造；基本/设备档靠隐藏环境尽量改善，不承诺完美隐藏" }),
    )
}
