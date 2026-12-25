package me.weishu.kernelsu.pro

import android.content.Context
import android.provider.Settings
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameMillis
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.dropShadow
import androidx.compose.ui.graphics.shadow.Shadow
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.foundation.layout.fillMaxHeight
import top.yukonga.miuix.kmp.blur.LayerBackdrop
import top.yukonga.miuix.kmp.blur.blur
import top.yukonga.miuix.kmp.blur.drawBackdrop
import me.weishu.kernelsu.ui.component.liquid.lens
import me.weishu.kernelsu.ui.component.liquid.vibrancy
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.graphics.drawscope.translate
import me.weishu.kernelsu.Natives
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import me.weishu.kernelsu.R
import me.weishu.kernelsu.ui.navigation3.LocalNavigator
import me.weishu.kernelsu.ui.navigation3.Route
import kotlin.math.sin
import kotlin.random.Random

/** KernelSU Pro 紫蓝星空主题色 */
object ProColors {
    val Purple = Color(0xFF7C4DFF)
    val DeepPurple = Color(0xFF3B1D7A)
    val Blue = Color(0xFF3D6BFF)
    val Glass = Color(0xD92A1650)
    val GlassLight = Color(0xB34A2A8F)
    val Border = Color(0x80D1C4E9)
    val TextMain = Color.White
    val TextSub = Color(0xFFD8CCFF)
    val Green = Color(0xFF2ECC71)
}

/** 背景层 backdrop：卡片真毛玻璃模糊采样背景（不支持时为 null，降级压暗底色） */
val LocalProBackdrop = compositionLocalOf<LayerBackdrop?> { null }

object ProPrefs {
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("pro_prefs", Context.MODE_PRIVATE)
    /** Global observable snow switch: toggling anywhere stops/starts drawing immediately. */
    val snowState = mutableStateOf(true)
    private var snowLoaded = false
    fun snowEnabled(ctx: Context): Boolean {
        if (!snowLoaded) { snowState.value = prefs(ctx).getBoolean("snow", true); snowLoaded = true }
        return snowState.value
    }
    fun setSnow(ctx: Context, v: Boolean) {
        snowState.value = v; snowLoaded = true
        prefs(ctx).edit().putBoolean("snow", v).apply()
    }
    fun whitelist(ctx: Context): List<WhitelistEntry> =
        (prefs(ctx).getStringSet("whitelist", emptySet()) ?: emptySet())
            .mapNotNull { WhitelistEntry.parse(it) }
    fun saveWhitelist(ctx: Context, list: List<WhitelistEntry>) =
        prefs(ctx).edit().putStringSet("whitelist", list.map { it.serialize() }.toSet()).apply()
}

/** 背景：人物图只占顶部约三分之一露脸，下方渐变过渡到流动紫色+星点，
 *  卡片浮在渐变区上，文字不压人物脸。 */
@Composable
fun ProBackground(modifier: Modifier = Modifier) {
    val transition = rememberInfiniteTransition(label = "proFlow")
    val flow by transition.animateFloat(
        initialValue = 0f, targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(14000, easing = LinearEasing), RepeatMode.Reverse),
        label = "proFlowPhase",
    )
    Box(modifier.fillMaxSize().background(
        Brush.verticalGradient(listOf(Color(0xFF2A1650), Color(0xFF241047), Color(0xFF160A33)))
    )) {
        // 流动紫色：两团缓慢漂移的紫蓝光晕
        Canvas(Modifier.fillMaxSize()) {
            val w = size.width; val h = size.height
            drawCircle(
                brush = Brush.radialGradient(
                    listOf(Color(0x667C4DFF), Color.Transparent),
                    center = Offset(w * (0.15f + 0.55f * flow), h * (0.42f + 0.20f * flow)),
                    radius = w * 0.85f,
                ),
                radius = w * 0.85f,
                center = Offset(w * (0.15f + 0.55f * flow), h * (0.42f + 0.20f * flow)),
            )
            drawCircle(
                brush = Brush.radialGradient(
                    listOf(Color(0x4D3D6BFF), Color.Transparent),
                    center = Offset(w * (0.90f - 0.45f * flow), h * (0.78f - 0.18f * flow)),
                    radius = w * 0.75f,
                ),
                radius = w * 0.75f,
                center = Offset(w * (0.90f - 0.45f * flow), h * (0.78f - 0.18f * flow)),
            )
            // 星点（确定性分布，避开顶部人物区为主）
            val rnd = Random(20261225)
            repeat(90) {
                val x = rnd.nextFloat() * w
                val y = h * (0.30f + rnd.nextFloat() * 0.70f)
                drawCircle(Color.White.copy(alpha = 0.25f + rnd.nextFloat() * 0.55f), 1f + rnd.nextFloat() * 2f, Offset(x, y))
            }
        }
        // 人物图：顶部约 36% 区域，下缘渐变融入紫色
        Box(Modifier.fillMaxWidth().fillMaxHeight(0.36f)) {
            Image(
                painter = painterResource(R.drawable.pro_background),
                contentDescription = null,
                modifier = Modifier.fillMaxSize(),
                contentScale = ContentScale.Crop,
                alignment = Alignment.TopCenter,
            )
            Box(
                Modifier.fillMaxSize().background(
                    Brush.verticalGradient(
                        0f to Color(0x402A1650),
                        0.45f to Color(0x142A1650),
                        0.78f to Color(0xB3241047),
                        1f to Color(0xFF241047),
                    )
                )
            )
        }
    }
}

private data class Flake(val x: Float, val speed: Float, val radius: Float, val phase: Float, val alpha: Float)

/** 雪花飘落：明显可见、两层大小、轻量（约70片），设置可关 */
@Composable
fun Snowfall(modifier: Modifier = Modifier) {
    val flakes = remember {
        val rnd = Random(20261225)
        List(70) {
            val near = it % 3 == 0
            Flake(
                x = rnd.nextFloat(),
                speed = if (near) 0.055f + rnd.nextFloat() * 0.05f else 0.025f + rnd.nextFloat() * 0.035f,
                radius = if (near) 3.2f + rnd.nextFloat() * 2.6f else 1.4f + rnd.nextFloat() * 1.8f,
                phase = rnd.nextFloat() * 6.28f,
                alpha = if (near) 0.95f else 0.6f,
            )
        }
    }
    var tick by remember { mutableStateOf(0L) }
    LaunchedEffect(Unit) {
        val start = withFrameMillis { it }
        while (true) {
            withFrameMillis { tick = it - start }
        }
    }
    Canvas(modifier.fillMaxSize()) {
        val t = tick / 1000f
        flakes.forEach { f ->
            val y = ((f.phase + t * f.speed) % 1.05f) * size.height
            val x = f.x * size.width + sin(t * 0.9f + f.phase * 4f) * 14f
            drawCircle(Color.White.copy(alpha = f.alpha), f.radius, Offset(x, y))
        }
    }
}

/** 进场动画：全白→四碎片合体（v3 风格）→以盾牌为中心紫色渐变波纹扩张铺满→淡入主页。
 *  约1.4秒、点击跳过、系统减弱动效跳过、仅冷启动（调用方控制）。 */
@Composable
fun ProSplash(onDone: () -> Unit) {
    val ctx = LocalContext.current
    var done by remember { mutableStateOf(false) }
    val progress = remember { Animatable(0f) }
    LaunchedEffect(Unit) {
        val scale = try {
            Settings.Global.getFloat(ctx.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f)
        } catch (e: Exception) { 1f }
        if (scale == 0f) {
            if (!done) { done = true; onDone() }
            return@LaunchedEffect
        }
        progress.animateTo(1f, tween(1700, easing = LinearEasing))
        if (!done) { done = true; onDone() }
    }
    val p = progress.value
    // 阶段：0~0.50 四碎片分离→合体；0.50~0.62 合体停留；0.62~0.92 紫色波纹扩张；0.92~1 淡入主页
    val mergeRaw = (p / 0.50f).coerceIn(0f, 1f)
    val merge = 1f - (1f - mergeRaw) * (1f - mergeRaw) // easeOut
    val ripple = ((p - 0.62f) / 0.30f).coerceIn(0f, 1f)
    val fadeOut = 1f - ((p - 0.92f) / 0.08f).coerceIn(0f, 1f)
    Box(
        Modifier.fillMaxSize().alpha(fadeOut).background(Color.White)
            .clickable { if (!done) { done = true; onDone() } },
        contentAlignment = Alignment.Center,
    ) {
        // 紫色渐变波纹：以屏幕中心（盾牌位置）为圆心扩张铺满
        if (ripple > 0f) {
            Canvas(Modifier.fillMaxSize()) {
                val center = Offset(size.width / 2, size.height / 2)
                val maxR = kotlin.math.hypot(size.width, size.height) / 2f
                val r = maxR * ripple
                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0xFF7C4DFF), Color(0xFF5E35B1), Color(0xFF2A1650)),
                        center = center, radius = maxOf(r, 1f),
                    ),
                    radius = r, center = center,
                )
                // 波纹前沿亮边
                drawCircle(Color(0xFFB39DDB).copy(alpha = 0.55f * (1f - ripple)), r, center, style = Stroke(3f))
            }
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Canvas(Modifier.size(190.dp)) {
                val cx = size.width / 2; val cy = size.height / 2
                val w = size.width * 0.66f; val h = size.height * 0.80f
                // 完整盾牌路径（v3 造型），四碎片 = 同一盾牌按象限裁切后分离/合体
                val shield = Path().apply {
                    moveTo(cx - w / 2, cy - h * 0.38f)
                    quadraticBezierTo(cx, cy - h * 0.50f, cx + w / 2, cy - h * 0.38f)
                    quadraticBezierTo(cx + w * 0.52f, cy + h * 0.10f, cx, cy + h / 2)
                    quadraticBezierTo(cx - w * 0.52f, cy + h * 0.10f, cx - w / 2, cy - h * 0.38f)
                    close()
                }
                val spread = (1f - merge) * size.width * 0.30f
                val gap = 2.5f
                // 白底高对比紫阶，波纹铺开后转白
                val base = listOf(Color(0xFFB39DDB), Color(0xFF9575CD), Color(0xFF7E57C2), Color(0xFF5E35B1))
                val colors = base.map { c ->
                    Color(
                        red = c.red + (1f - c.red) * ripple,
                        green = c.green + (1f - c.green) * ripple,
                        blue = c.blue + (1f - c.blue) * ripple,
                    )
                }
                // 象限：左上/右上/左下/右下，分离方向朝四角
                val quads = listOf(
                    floatArrayOf(0f, 0f, cx - gap, cy - gap, -1f, -1f),
                    floatArrayOf(cx + gap, 0f, size.width, cy - gap, 1f, -1f),
                    floatArrayOf(0f, cy + gap, cx - gap, size.height, -1f, 1f),
                    floatArrayOf(cx + gap, cy + gap, size.width, size.height, 1f, 1f),
                )
                quads.forEachIndexed { i, q ->
                    translate(left = q[4] * spread, top = q[5] * spread) {
                        clipRect(left = q[0], top = q[1], right = q[2], bottom = q[3]) {
                            drawPath(shield, colors[i].copy(alpha = 0.35f + 0.65f * mergeRaw))
                        }
                    }
                }
                if (merge > 0.9f) {
                    val a = ((merge - 0.9f) / 0.1f).coerceIn(0f, 1f)
                    val d = w * 0.045f
                    val diamond = Path().apply {
                        moveTo(cx, cy - d); lineTo(cx + d, cy); lineTo(cx, cy + d); lineTo(cx - d, cy); close()
                    }
                    drawPath(diamond, Color.White.copy(alpha = a))
                }
            }
            Spacer(Modifier.height(16.dp))
            Text(
                "KernelSU Pro",
                color = if (ripple > 0.4f) Color.White else ProColors.DeepPurple,
                fontSize = 26.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.alpha(((p - 0.42f) / 0.15f).coerceIn(0f, 1f)),
            )
            Text(
                "安全型面具 · 非官方改版",
                color = if (ripple > 0.4f) Color(0xFFD1C4E9) else ProColors.Purple,
                fontSize = 14.sp,
                modifier = Modifier.alpha(((p - 0.50f) / 0.15f).coerceIn(0f, 1f)),
            )
        }
    }
}

/** 悬浮毛玻璃紫色卡片：真模糊采样背景（不支持时降级压暗底色），
 *  细高光描边+柔和投影+大圆角，底色压暗保证文字对比。 */
@Composable
fun ProGlassCard(
    modifier: Modifier = Modifier,
    highlighted: Boolean = false,
    onClick: (() -> Unit)? = null,
    content: @Composable () -> Unit,
) {
    val shape = RoundedCornerShape(24.dp)
    val backdrop = LocalProBackdrop.current
    val borderBrush = Brush.linearGradient(
        listOf(Color(0x99FFFFFF), ProColors.Border, Color(0x337C4DFF))
    )
    Box(
        modifier.fillMaxWidth()
            .dropShadow(shape, Shadow(radius = 18.dp, color = Color.Black, alpha = 0.45f, offset = androidx.compose.ui.unit.DpOffset(0.dp, 6.dp)))
            .clip(shape)
            .then(
                if (backdrop != null) Modifier.drawBackdrop(
                    backdrop = backdrop,
                    shape = { shape },
                    effects = { vibrancy(); blur(20.dp.toPx(), 20.dp.toPx()); lens(refractionHeight = 14.dp.toPx(), refractionAmount = 12.dp.toPx(), chromaticAberration = 0.25f) },
                    onDrawSurface = {
                        drawRect(
                            Brush.linearGradient(
                                listOf(Color(0x8C3B1D7A), Color(0xCC241047))
                            )
                        )
                    },
                ) else Modifier.background(
                    Brush.linearGradient(listOf(ProColors.Glass, ProColors.GlassLight))
                )
            )
            .border(if (highlighted) 2.dp else 1.dp, if (highlighted) Brush.linearGradient(listOf(Color(0xFFB39DDB), Color(0xFF7C4DFF))) else borderBrush, shape)
            .then(if (onClick != null) Modifier.clickable { onClick() } else Modifier)
            .padding(18.dp)
    ) { content() }
}


/** 每页不透明背景层：人物顶部1/3+流动紫渐变，导航转场不透出上一页。 */
@Composable
fun OpaqueProPage(content: @Composable () -> Unit) {
    Box(Modifier.fillMaxSize().background(Color(0xFF1D0D42))) {
        ProBackground()
        content()
    }
}

/** 液态玻璃质感（安装成功状态卡）：高透明真模糊+折射边缘+高光描边+柔和投影，
 *  底色只带淡淡紫，绿色只留小状态勾。无 backdrop 时降级半透明紫。 */
@Composable
fun Modifier.proLiquidGlass(shape: Shape = RoundedCornerShape(24.dp)): Modifier {
    val backdrop = LocalProBackdrop.current
    val edge = Brush.linearGradient(
        listOf(Color(0xCCFFFFFF), Color(0x66B39DDB), Color(0x40FFFFFF), Color(0x807C4DFF))
    )
    return this
        .dropShadow(shape, Shadow(radius = 20.dp, color = Color.Black, alpha = 0.40f, offset = androidx.compose.ui.unit.DpOffset(0.dp, 6.dp)))
        .clip(shape)
        .then(
            if (backdrop != null) Modifier.drawBackdrop(
                backdrop = backdrop,
                shape = { shape },
                effects = {
                    vibrancy()
                    blur(18.dp.toPx(), 18.dp.toPx())
                    lens(refractionHeight = 16.dp.toPx(), refractionAmount = 14.dp.toPx(), chromaticAberration = 0.3f)
                },
                onDrawSurface = {
                    drawRect(
                        Brush.linearGradient(
                            listOf(Color(0x407C4DFF), Color(0x592A1650), Color(0x333D6BFF))
                        )
                    )
                },
            ) else Modifier.background(
                Brush.linearGradient(listOf(Color(0x8C4A2A8F), Color(0xB32A1650)))
            )
        )
        .border(1.dp, edge, shape)
}

/** 主页功能卡片（双 UI 共用，首屏可见，菜单位置不动） */
@Composable
fun ProHomeCards(kernelInstalled: Boolean = false) {
    val navigator = LocalNavigator.current
    val go = { section: String -> navigator.push(Route.Pro(section)) }
    // 如实分层：只有 Pro 内核模块装好且 anti_wipe feature 开启才叫守护中
    val antiWipeOn = remember(kernelInstalled) {
        kernelInstalled && try { Natives.isAntiWipeEnabled() } catch (e: Throwable) { false }
    }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        ProGlassCard(onClick = { go("inspect") }) {
            Column {
                if (antiWipeOn) {
                    Text("🛡 防格机守护中", color = ProColors.TextMain, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                    Text("内核守关已生效：删除 system 一律拦截，白名单才放行", color = ProColors.TextSub, fontSize = 13.sp)
                } else if (kernelInstalled) {
                    Text("🛡 防格机：文件安检已生效", color = ProColors.TextMain, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                    Text("内核守关未生效（需 Pro 内核模块），装模块前安检拦截照常工作", color = ProColors.TextSub, fontSize = 13.sp)
                } else {
                    Text("🛡 防格机：文件安检已生效，内核守关未安装", color = ProColors.TextMain, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    Text("还没装内核：装模块前安检拦截可用，运行时守关装 Pro 内核后生效", color = ProColors.TextSub, fontSize = 13.sp)
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Box(Modifier.weight(1f)) {
                ProGlassCard(onClick = { go("env") }) {
                    Column {
                        Text("环境检测", color = ProColors.TextMain, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                        Text("一键体检引导锁、SELinux、模块冲突", color = ProColors.TextSub, fontSize = 12.sp)
                    }
                }
            }
            Box(Modifier.weight(1f)) {
                ProGlassCard(onClick = { go("hide") }) {
                    Column {
                        Text("一键隐藏", color = ProColors.TextMain, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                        Text("隐藏 Root 痕迹，按应用隔离配置", color = ProColors.TextSub, fontSize = 12.sp)
                    }
                }
            }
        }
        ProGlassCard {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(
                    Triple("白名单管理", "临时放行，到期自动收回", "whitelist"),
                    Triple("模块安检 · 透视报告", "装前扫描，危险模块不让装", "inspect"),
                    Triple("防模块冲突", "装前预检，冲突提前提醒", "conflict"),
                    Triple("救砖模式", "生成救砖包、禁用全部模块、步骤卡", "rescue"),
                ).forEach { (t, s, section) ->
                    Row(
                        Modifier.fillMaxWidth().clickable { go(section) }.padding(vertical = 4.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column {
                            Text(t, color = ProColors.TextMain, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                            Text(s, color = ProColors.TextSub, fontSize = 12.sp)
                        }
                        Text("›", color = ProColors.TextSub, fontSize = 20.sp)
                    }
                }
            }
        }
    }
}

/** 紫蓝渐变大圆角主按钮（安装下一步等） */
@Composable
fun ProGradientButton(text: String, enabled: Boolean, modifier: Modifier = Modifier, onClick: () -> Unit) {
    Box(
        modifier.fillMaxWidth().height(52.dp).clip(RoundedCornerShape(26.dp))
            .background(
                if (enabled) Brush.horizontalGradient(listOf(Color(0xFF7C4DFF), Color(0xFF3D6BFF)))
                else Brush.horizontalGradient(listOf(Color(0x664A4A52), Color(0x664A4A52)))
            )
            .then(if (enabled) Modifier.clickable { onClick() } else Modifier),
        contentAlignment = Alignment.Center,
    ) {
        Text(text, color = if (enabled) Color.White else Color(0xB3FFFFFF), fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
    }
}
