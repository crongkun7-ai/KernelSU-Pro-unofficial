package me.weishu.kernelsu.pro

import android.content.Context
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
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
    val Glass = Color(0xB33B1D7A)
    val GlassLight = Color(0x8C5E35B1)
    val Border = Color(0x66B39DDB)
    val TextMain = Color.White
    val TextSub = Color(0xFFD8CCFF)
    val Green = Color(0xFF2ECC71)
}

object ProPrefs {
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("pro_prefs", Context.MODE_PRIVATE)
    fun snowEnabled(ctx: Context): Boolean = prefs(ctx).getBoolean("snow", true)
    fun setSnow(ctx: Context, v: Boolean) = prefs(ctx).edit().putBoolean("snow", v).apply()
    fun hideMode(ctx: Context): String = prefs(ctx).getString("hide_mode", "日常模式") ?: "日常模式"
    fun setHideMode(ctx: Context, v: String) = prefs(ctx).edit().putString("hide_mode", v).apply()
    fun whitelist(ctx: Context): List<WhitelistEntry> =
        (prefs(ctx).getStringSet("whitelist", emptySet()) ?: emptySet())
            .mapNotNull { WhitelistEntry.parse(it) }
    fun saveWhitelist(ctx: Context, list: List<WhitelistEntry>) =
        prefs(ctx).edit().putStringSet("whitelist", list.map { it.serialize() }.toSet()).apply()
}

/** 全屏背景：用户自由素材图 + 紫蓝星空罩层，人物脸部在上部露出 */
@Composable
fun ProBackground(modifier: Modifier = Modifier) {
    Box(modifier.fillMaxSize()) {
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
                    listOf(Color(0x332B1055), Color(0x662B1055), Color(0xCC1B0B3D))
                )
            )
        )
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

/** 进场动画：全白背景，四块盾牌碎片融合，约1.2秒，点击跳过 */
@Composable
fun ProSplash(onDone: () -> Unit) {
    var done by remember { mutableStateOf(false) }
    val progress = remember { Animatable(0f) }
    LaunchedEffect(Unit) {
        progress.animateTo(1f, tween(1200, easing = LinearEasing))
        if (!done) { done = true; onDone() }
    }
    val p = progress.value
    Box(
        Modifier.fillMaxSize().background(Color.White)
            .clickable { if (!done) { done = true; onDone() } },
        contentAlignment = Alignment.Center,
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Canvas(Modifier.size(150.dp)) {
                val cx = size.width / 2; val cy = size.height / 2
                val w = size.width * 0.62f; val h = size.height * 0.78f
                // 四块碎片从四方靠拢融合
                val spread = (1f - (p / 0.8f).coerceIn(0f, 1f)) * size.width * 0.34f
                val offsets = listOf(Offset(-spread, -spread), Offset(spread, -spread), Offset(-spread, spread), Offset(spread, spread))
                val colors = listOf(ProColors.Purple, ProColors.Blue, ProColors.Blue, ProColors.DeepPurple)
                offsets.forEachIndexed { i, off ->
                    val left = i % 2 == 0; val top = i < 2
                    val path = Path().apply {
                        val x0 = cx + off.x; val y0 = cy + off.y
                        moveTo(x0, y0)
                        lineTo(x0 + if (left) -w / 2 else w / 2, y0 + if (top) -h * 0.32f else h * 0.18f)
                        if (!top) quadraticBezierTo(x0 + if (left) -w * 0.28f else w * 0.28f, y0 + h * 0.42f, x0, y0 + h / 2)
                        close()
                    }
                    drawPath(path, colors[i].copy(alpha = 0.92f))
                }
                if (p > 0.75f) {
                    val a = ((p - 0.75f) / 0.25f).coerceIn(0f, 1f)
                    // 融合后的四角星
                    val star = Path().apply {
                        val r = w * 0.30f; val r2 = r * 0.22f
                        moveTo(cx, cy - r); lineTo(cx + r2, cy - r2); lineTo(cx + r, cy); lineTo(cx + r2, cy + r2)
                        lineTo(cx, cy + r); lineTo(cx - r2, cy + r2); lineTo(cx - r, cy); lineTo(cx - r2, cy - r2); close()
                    }
                    drawPath(star, Color.White.copy(alpha = a))
                    drawPath(star, ProColors.Purple.copy(alpha = a * 0.6f), style = Stroke(2f))
                }
            }
            Spacer(Modifier.height(16.dp))
            Text(
                "KernelSU Pro",
                color = ProColors.DeepPurple,
                fontSize = 26.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.alpha(((p - 0.7f) / 0.3f).coerceIn(0f, 1f)),
            )
            Text(
                "安全型面具 · 非官方改版",
                color = ProColors.Purple,
                fontSize = 14.sp,
                modifier = Modifier.alpha(((p - 0.8f) / 0.2f).coerceIn(0f, 1f)),
            )
        }
    }
}

/** 悬浮毛玻璃紫色卡片 */
@Composable
fun ProGlassCard(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    content: @Composable () -> Unit,
) {
    val shape = RoundedCornerShape(24.dp)
    Box(
        modifier.fillMaxWidth().clip(shape)
            .background(Brush.linearGradient(listOf(ProColors.Glass, ProColors.GlassLight)))
            .border(1.dp, ProColors.Border, shape)
            .then(if (onClick != null) Modifier.clickable { onClick() } else Modifier)
            .padding(16.dp)
    ) { content() }
}

/** 主页功能卡片（双 UI 共用，首屏可见，菜单位置不动） */
@Composable
fun ProHomeCards() {
    val navigator = LocalNavigator.current
    val go = { navigator.push(Route.Pro) }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        ProGlassCard(onClick = go) {
            Column {
                Text("🛡 防格机守护中", color = ProColors.TextMain, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                Text("删除 system 一律拦截，白名单才放行（文件安检已生效，内核守关阶段 B）", color = ProColors.TextSub, fontSize = 13.sp)
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Box(Modifier.weight(1f)) {
                ProGlassCard(onClick = go) {
                    Column {
                        Text("环境检测", color = ProColors.TextMain, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                        Text("一键体检引导锁、SELinux、模块冲突", color = ProColors.TextSub, fontSize = 12.sp)
                    }
                }
            }
            Box(Modifier.weight(1f)) {
                ProGlassCard(onClick = go) {
                    Column {
                        Text("一键隐藏", color = ProColors.TextMain, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                        Text("隐藏 Root 痕迹，按应用隔离配置", color = ProColors.TextSub, fontSize = 12.sp)
                    }
                }
            }
        }
        ProGlassCard(onClick = go) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(
                    "白名单管理" to "临时放行，到期自动收回",
                    "模块安检 · 透视报告" to "装前扫描，危险模块不让装",
                    "防模块冲突" to "装前预检，冲突提前提醒",
                    "救砖模式" to "开机异常自动禁用全部模块",
                ).forEach { (t, s) ->
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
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
