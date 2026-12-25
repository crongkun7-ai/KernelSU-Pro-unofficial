package me.weishu.kernelsu.pro

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.GZIPInputStream
import java.util.zip.ZipInputStream
import kotlin.math.ln

/**
 * KernelSU Pro 模块安检 / 透视 / 冲突引擎（纯逻辑，无 Android 依赖，可桌面单测）。
 * 只做静态分析：读模块 zip 条目与文本，绝不执行包内任何代码。
 * 内核执行层守关属阶段 B，本引擎只负责装前文件层安检与透视报告。
 */
enum class RiskLevel { PASS, WARN, BLOCK }

data class Finding(val level: RiskLevel, val title: String, val detail: String, val where: String = "")

data class ModuleEntryData(val name: String, val size: Long, val text: String? = null, val head: ByteArray = ByteArray(0), val bytes: ByteArray = ByteArray(0))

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
    val encryptedPayload: Boolean = false,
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
        if (encryptedPayload) appendLine("注意：包内有加密/加壳载荷，安检看不清其真实行为，已按高危处理；内核块设备写拦截属阶段 B，尚未生效。")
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
            Regex("""rm\s+(?:--?[a-zA-Z][a-zA-Z-]*\s+)*/(system|vendor|product|system_ext|odm)(/|\s|$)""")),
        Rule(RiskLevel.BLOCK, "格式化/写块设备", "有格式化分区或往块设备裸写的指令，可能直接格机变砖",
            Regex("""(mkfs\.|mke2fs|make_ext4fs|dd\s+[^|]*of=/dev/block|blkdiscard|wipefs)""")),
        Rule(RiskLevel.BLOCK, "恢复出厂指令", "有触发恢复出厂/清除数据的指令",
            Regex("""(--wipe_data|wipe-data|cmd\s+recovery|recovery\s+--|MASTER_CLEAR|factory[_ ]?reset|format\s+/data)""", RegexOption.IGNORE_CASE)),
        Rule(RiskLevel.BLOCK, "清空用户数据", "有批量删除 /data 的指令，会清掉全部应用数据",
            Regex("""rm\s+(?:--?[a-zA-Z][a-zA-Z-]*\s+)*/data(\s|$|/\*|/\s)""")),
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
            Regex("""rm\s+(?:--?[a-zA-Z][a-zA-Z-]*\s+)*/data/adb/(modules|ksu)""")),
        Rule(RiskLevel.WARN, "通用批量删除", "有批量删除文件的指令，请确认删的是什么",
            Regex("""rm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+)+""")),
        Rule(RiskLevel.WARN, "自动 su 提权", "脚本会自己申请 Root。授权弹窗出现时务必确认来源，不认识的脚本不要给 Root",
            Regex("""(?m)(^|[;&|]\s*)(exec\s+)?(su\b|/system/bin/su\b|su\s+-c\b)""") ),
        Rule(RiskLevel.WARN, "自清理痕迹", "运行后删除自身/临时文件，像是在掩盖痕迹",
            Regex("""(rm\s+[^\n]*\$0|trap\s+[^\n]*rm|sleep\s+\d+[^\n]*rm\s)""") ),
        Rule(RiskLevel.BLOCK, "擦除分区特征", "出现块设备/分区擦除相关指令或字符串，可能直接擦除分区格机",
            Regex("""(/dev/block/(by-name/)?(super|userdata|metadata|boot|init_boot|vendor_boot|vbmeta|system|vendor|product)|blkdiscard|擦除分区|格机|块设备擦除)""") ),
    )

    /** 已知恶意样本哈希黑名单（只存 SHA256 哈希，不存样本内容；随版本登记更新） */
    val knownBadHashes: Set<String> = emptySet()

    private const val MAX_DEPTH = 3
    private const val MAX_ENTRY_BYTES = 48L * 1024 * 1024
    private const val MAX_TOTAL_BYTES = 128L * 1024 * 1024
    private const val MAX_ENTRIES = 4000

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun readCapped(input: InputStream, cap: Long): Pair<ByteArray, Boolean> {
        val buf = ByteArrayOutputStream()
        val chunk = ByteArray(65536)
        var truncated = false
        while (true) {
            val n = input.read(chunk)
            if (n <= 0) break
            if (buf.size() + n <= cap) buf.write(chunk, 0, n) else {
                val room = (cap - buf.size()).toInt()
                if (room > 0) buf.write(chunk, 0, room)
                truncated = true
                break
            }
        }
        return buf.toByteArray() to truncated
    }

    private fun entryOf(name: String, bytes: ByteArray, declaredSize: Long = bytes.size.toLong()): ModuleEntryData {
        val lower = name.lowercase()
        val isText = listOf(".sh", ".prop", ".rule", ".txt", ".json", ".toml", ".html", ".xml", ".md")
            .any { lower.endsWith(it) } || lower.substringAfterLast('/') in scriptNames
        // 无扩展名但像脚本（shebang）也按文本扫
        val shebang = bytes.size >= 2 && bytes[0] == '#'.code.toByte() && bytes[1] == '!'.code.toByte()
        // 解包出的无扩展名载荷若基本是可打印文本，也按脚本扫
        val sample = bytes.copyOf(minOf(bytes.size, 4096))
        val printable = sample.isNotEmpty() && sample.count { it in 9..13 || it in 32..126 } > sample.size * 0.95
        val textBytes = bytes.copyOf(minOf(bytes.size, 1024 * 1024))
        return ModuleEntryData(
            name = name, size = declaredSize,
            text = if (isText || shebang || printable) textBytes.toString(Charsets.UTF_8) else null,
            head = bytes.copyOf(minOf(bytes.size, 4096)), bytes = bytes,
        )
    }

    private fun parseZip(bytes: ByteArray, prefix: String, findings: MutableList<Finding>): List<ModuleEntryData> {
        val out = mutableListOf<ModuleEntryData>()
        var total = 0L
        try {
            ZipInputStream(ByteArrayInputStream(bytes)).use { zip ->
                var e = zip.nextEntry
                while (e != null && out.size < MAX_ENTRIES) {
                    val name = e.name.replace('\\', '/').trimStart('/')
                    if (!e.isDirectory && !name.contains("..")) {
                        val (data, truncated) = readCapped(zip, MAX_ENTRY_BYTES)
                        total += data.size
                        if (truncated) findings += Finding(RiskLevel.WARN, "文件过大无法全扫", "条目超过安检读取上限，剩余内容看不清，按可疑处理", prefix + name)
                        if (total > MAX_TOTAL_BYTES) {
                            findings += Finding(RiskLevel.BLOCK, "解压体积异常", "解压后体积过大，疑似 zip 炸弹或藏匿大载荷，已停止展开并拦截", prefix + name)
                            break
                        }
                        out += entryOf(prefix + name, data, if (e.size >= 0) e.size else data.size.toLong())
                    }
                    zip.closeEntry()
                    e = zip.nextEntry
                }
            }
        } catch (ex: Exception) {
            findings += Finding(RiskLevel.WARN, "压缩包解析失败", "包结构异常，安检无法看清全部内容", prefix)
        }
        return out
    }

    private fun gunzip(bytes: ByteArray, offset: Int = 0): Pair<ByteArray, Boolean>? = try {
        GZIPInputStream(ByteArrayInputStream(bytes, offset, bytes.size - offset)).use { readCapped(it, MAX_ENTRY_BYTES) }
    } catch (ex: Exception) { null }

    private fun entropy(bytes: ByteArray): Double {
        if (bytes.isEmpty()) return 0.0
        val counts = LongArray(256)
        val step = maxOf(1, bytes.size / (1024 * 1024))
        var n = 0L
        var i = 0
        while (i < bytes.size) { counts[bytes[i].toInt() and 0xff]++; n++; i += step }
        var h = 0.0
        for (c in counts) if (c > 0) { val pr = c.toDouble() / n; h -= pr * (ln(pr) / ln(2.0)) }
        return h
    }

    private fun isElf(b: ByteArray) = b.size >= 4 && b[0] == 0x7f.toByte() && b[1] == 'E'.code.toByte() && b[2] == 'L'.code.toByte() && b[3] == 'F'.code.toByte()
    private fun isZip(b: ByteArray) = b.size >= 4 && b[0] == 'P'.code.toByte() && b[1] == 'K'.code.toByte()
    private fun isGzipAt(b: ByteArray, off: Int) = off + 2 < b.size && b[off] == 0x1f.toByte() && b[off + 1] == 0x8b.toByte()

    /** 递归展开 zip/gzip/gzexe 自解压（静态只读，限深度与体积防炸弹），返回展开条目+展开期发现+是否加密载荷 */
    private fun expand(entries: List<ModuleEntryData>, depth: Int, findings: MutableList<Finding>): Pair<List<ModuleEntryData>, Boolean> {
        var encrypted = false
        val out = mutableListOf<ModuleEntryData>()
        for (e in entries) {
            out += e
            val b = if (e.bytes.isNotEmpty()) e.bytes else e.head
            if (b.isEmpty()) continue
            // 哈希黑名单
            if (e.bytes.isNotEmpty() && sha256Hex(e.bytes) in knownBadHashes) {
                findings += Finding(RiskLevel.BLOCK, "已知恶意样本", "文件哈希命中已知格机/恶意样本黑名单，直接拦截", e.name)
                encrypted = true
            }
            val elf = isElf(b)
            if (elf) {
                val ent = entropy(b)
                val big = e.size >= 5L * 1024 * 1024
                if (big && ent >= 7.2) {
                    encrypted = true
                    val executableLike = !e.name.lowercase().endsWith(".so")
                    findings += Finding(
                        if (executableLike || e.size >= 20L * 1024 * 1024) RiskLevel.BLOCK else RiskLevel.WARN,
                        "高熵大体积程序载荷",
                        "程序体积 ${(e.size / 1024 / 1024)}MB、熵值 ${"%.2f".format(ent)}，明显加壳/加密，安检看不清真实行为，按高危拦截",
                        e.name,
                    )
                }
                // 二进制字符串特征（擦除分区类）
                val str = b.copyOf(minOf(b.size, 8 * 1024 * 1024)).toString(Charsets.UTF_8)
                val hits = listOf("格机", "擦除", "块设备", "/dev/block/by-name/", "blkdiscard", "userdata", "super")
                    .filter { str.contains(it) }
                if (hits.size >= 2) {
                    encrypted = true
                    findings += Finding(RiskLevel.BLOCK, "擦除分区特征", "程序内含分区擦除相关字符串（${hits.joinToString("、")}），疑似擦除分区格机程序，直接拦截", e.name)
                }
            }
            if (depth >= MAX_DEPTH) {
                if (isZip(b) || isGzipAt(b, 0)) findings += Finding(RiskLevel.WARN, "嵌套层数过深", "压缩嵌套超过安检深度，深层内容看不清", e.name)
                continue
            }
            when {
                isZip(b) -> {
                    val inner = parseZip(b, e.name + "!/", findings)
                    val (expanded, enc) = expand(inner, depth + 1, findings)
                    out += expanded; encrypted = encrypted || enc
                }
                isGzipAt(b, 0) -> {
                    val res = gunzip(b)
                    if (res == null) {
                        encrypted = true
                        findings += Finding(RiskLevel.WARN, "压缩载荷看不清", "gzip 载荷无法静态解开，真实内容未知", e.name)
                    } else {
                        val (data, truncated) = res
                        if (truncated) findings += Finding(RiskLevel.BLOCK, "解压体积异常", "gzip 解压体积过大，疑似炸弹或藏匿大载荷", e.name)
                        val inner = entryOf(e.name + "!payload", data)
                        val (expanded, enc) = expand(listOf(inner), depth + 1, findings)
                        out += expanded; encrypted = encrypted || enc
                    }
                }
                else -> {
                    // gzexe 自解压：shell 头 + 内嵌 gzip 载荷
                    val searchLimit = minOf(b.size - 2, 256 * 1024)
                    var off = -1
                    var i = 16
                    while (i < searchLimit) { if (isGzipAt(b, i)) { off = i; break }; i++ }
                    if (off > 0) {
                        val header = b.copyOf(off).toString(Charsets.UTF_8)
                        val selfExtract = listOf("skip=", "tail ", "gzip", "gunzip", "mktemp", "chmod +x", "chmod 700", "exec ").any { header.contains(it) }
                        if (selfExtract) {
                            encrypted = true
                            val autoSu = Regex("""(?m)(^|[;&|]\s*)(exec\s+)?(su\b|/system/bin/su\b)""").containsMatchIn(header)
                            findings += Finding(
                                if (autoSu) RiskLevel.BLOCK else RiskLevel.WARN,
                                if (autoSu) "自解压加自动提权" else "自解压脚本",
                                if (autoSu) "脚本会自动解包并申请 Root 运行隐藏载荷，这是格机类样本的典型形态，直接拦截"
                                else "脚本内嵌压缩载荷并自解压运行，隐藏内容安检需展开审查",
                                e.name,
                            )
                            val res = gunzip(b, off)
                            if (res == null) {
                                findings += Finding(RiskLevel.BLOCK, "加密载荷看不清", "自解压载荷无法静态解开，无法确认安全，按高危拦截", e.name)
                            } else {
                                val (data, truncated) = res
                                if (truncated) findings += Finding(RiskLevel.BLOCK, "解压体积异常", "自解压载荷体积过大，疑似藏匿大程序", e.name)
                                val inner = entryOf(e.name + "!payload", data)
                                val (expanded, enc) = expand(listOf(inner), depth + 1, findings)
                                out += expanded; encrypted = encrypted || enc
                            }
                        }
                    }
                }
            }
            if (out.size > MAX_ENTRIES) {
                findings += Finding(RiskLevel.BLOCK, "文件数量异常", "展开后文件过多，疑似炸弹或藏匿载荷", e.name)
                break
            }
        }
        return out to encrypted
    }

    fun inspectZip(input: InputStream): ModuleReport {
        val (bytes, truncated) = readCapped(input, MAX_TOTAL_BYTES)
        val findings = mutableListOf<Finding>()
        if (truncated) findings += Finding(RiskLevel.BLOCK, "文件过大", "文件超过安检上限，无法确认安全，按高危拦截")
        if (sha256Hex(bytes) in knownBadHashes) findings += Finding(RiskLevel.BLOCK, "已知恶意样本", "文件哈希命中已知格机/恶意样本黑名单，直接拦截")
        val entries = if (isZip(bytes)) parseZip(bytes, "", findings) else listOf(entryOf("file", bytes))
        return inspect(entries, standalone = !isZip(bytes), preFindings = findings)
    }

    /** 独立文件/脚本扫描入口：模块 zip、普通脚本、自解压脚本、gzip、ELF 都能扫 */
    fun inspectFile(name: String, input: InputStream): ModuleReport {
        val (bytes, truncated) = readCapped(input, MAX_TOTAL_BYTES)
        val findings = mutableListOf<Finding>()
        if (truncated) findings += Finding(RiskLevel.BLOCK, "文件过大", "文件超过安检上限，无法确认安全，按高危拦截", name)
        if (sha256Hex(bytes) in knownBadHashes) findings += Finding(RiskLevel.BLOCK, "已知恶意样本", "文件哈希命中已知格机/恶意样本黑名单，直接拦截", name)
        return if (isZip(bytes)) {
            inspect(parseZip(bytes, "", findings), standalone = false, preFindings = findings)
        } else {
            inspect(listOf(entryOf(name, bytes)), standalone = true, preFindings = findings)
        }
    }

    fun inspectScript(name: String, bytes: ByteArray): ModuleReport =
        inspect(listOf(entryOf(name, bytes)), standalone = true)

    fun inspect(
        rawEntries: List<ModuleEntryData>,
        standalone: Boolean = false,
        preFindings: List<Finding> = emptyList(),
    ): ModuleReport {
        val findings = preFindings.toMutableList()
        val (entries, encryptedPayload) = expand(rawEntries, 0, findings)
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
        if (id.isBlank() && !standalone) findings += Finding(RiskLevel.WARN, "缺少模块信息", "包里没有标准 module.prop，来历和版本说不清")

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
            entryCount = entries.size, encryptedPayload = encryptedPayload,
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
            false -> "引导锁已解锁（Root 前提），部分银行/支付应用可能因此拒绝服务。缺的这层靠隐藏痕迹+完整性改善补，锁回去会失去 Root，别乱锁"
            null -> "读不到引导锁状态，无法确认"
        }),
        EnvItem("校验启动", when (input.verifiedBootState?.lowercase()) {
            "green" -> RiskLevel.PASS; "yellow", "orange" -> RiskLevel.WARN; "red" -> RiskLevel.BLOCK; else -> RiskLevel.WARN
        }, "校验启动状态：${input.verifiedBootState ?: "未知"}。green 是原厂未篡改，yellow/orange 说明系统被改过"),
        EnvItem("SELinux", when (input.selinuxEnforcing) {
            true -> RiskLevel.PASS; false -> RiskLevel.BLOCK; null -> RiskLevel.WARN
        }, when (input.selinuxEnforcing) {
            true -> "SELinux 强制执行中，系统防护正常"
            false -> "SELinux 被改成宽容模式，防护被削弱。补法：关掉改 SELinux 的模块，恢复强制执行"
            null -> "读不到 SELinux 状态"
        }),
        EnvItem("内核匹配", if (input.kernelVersion.isNotBlank()) RiskLevel.PASS else RiskLevel.WARN,
            "当前内核：${input.kernelVersion.ifBlank { "未知" }}。管理器需与配对内核同源工作，官方内核不认本管理器签名"),
        EnvItem("签名配对", when (input.managerPaired) {
            true -> RiskLevel.PASS; false -> RiskLevel.WARN; null -> RiskLevel.WARN
        }, when (input.managerPaired) {
            true -> "管理器与内核签名配对"
            else -> "未确认与内核配对。补法：装与本管理器配对的 Pro 内核模块，官方内核不认本管理器签名"
        }),
        EnvItem("模块健康", if (input.moduleIssues.isEmpty()) RiskLevel.PASS else RiskLevel.WARN,
            if (input.moduleIssues.isEmpty()) "没发现模块冲突或危险模块" else "发现问题：${input.moduleIssues.joinToString("；")}"),
        EnvItem("痕迹暴露", if (input.tracesExposed.isEmpty()) RiskLevel.PASS else RiskLevel.WARN,
            if (input.tracesExposed.isEmpty()) "常见 Root 痕迹未明显暴露" else "可能被应用检测到的痕迹：${input.tracesExposed.joinToString("、")}。补法：点一键隐藏套最强配置，再到授权页给风险应用开隔离"),
        EnvItem("完整性证明", RiskLevel.WARN,
            input.integrityNote.ifBlank { "完整性分三档：基本/设备档靠一键隐藏+隔离尽量改善；强完整性是硬件证明，解锁状态下无法伪造，这层补不了就如实认，不承诺完美隐藏。我们把能做到的环境做到最好" }),
    )
}
