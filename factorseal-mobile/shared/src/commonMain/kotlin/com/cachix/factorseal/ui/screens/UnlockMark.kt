package com.cachix.factorseal.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.unit.dp
import com.cachix.factorseal.app.UnsealMotion
import com.cachix.factorseal.ui.components.Mark
import com.cachix.factorseal.ui.theme.Theme
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.asin
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.exp
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.sin
import kotlin.math.sqrt
import kotlin.time.Duration

private const val WIDTH = 260f
private const val HEIGHT = 104f
private const val MARK_SIZE = 72f
private const val VIEWBOX = 160f
private const val FRONT = 9f
private const val KEYHOLE_Y = 65.644f - VIEWBOX / 2f
private const val FOCAL = 560f
private const val KEY_SCALE = 3.5f
private const val KEY_THICKNESS = 4.9f
private const val KEY_SHOULDER = 11f
private const val KEY_TIP = -38.4f
private val PI_F = PI.toFloat()

private data class Pose(
    val view: Float = 0f,
    val key: Float = 0f,
    val insertion: Float = 0f,
    val turn: Float = 0f,
    val shake: Float = 0f,
    val glow: Float = 0f,
)

private fun smooth(
    time: Float,
    start: Float,
    end: Float,
): Float {
    val progress = ((time - start) / (end - start)).coerceIn(0f, 1f)
    return progress * progress * (3f - 2f * progress)
}

private fun settle(
    time: Float,
    start: Float,
    end: Float,
): Float {
    val progress = ((time - start) / (end - start)).coerceIn(0f, 1f) - 1f
    return 1f + 2.4f * progress.pow(3) + 1.4f * progress.pow(2)
}

private fun Duration.seconds(): Float = inWholeMicroseconds / 1_000_000f

private fun UnsealMotion.pose(elapsed: Duration): Pair<Pose, Boolean> {
    val time = elapsed.seconds()
    val seated = UnsealMotion.SEATED.seconds()
    val arriving =
        Pose(
            view = smooth(time, 0f, 0.55f),
            key = smooth(time, 0.2f, 0.45f),
            insertion = smooth(time, 0.3f, seated),
        )
    val moment = sinceOutcome(elapsed).seconds()
    val result = outcome?.result
    return when {
        result == null -> arriving to (time < seated)

        time < seated -> arriving to true

        result == UnsealMotion.Result.Opened ->
            arriving.copy(
                turn = settle(moment, 0f, UnsealMotion.TURN.seconds()) * PI_F / 2f,
                glow = smooth(moment, 0.3f, 0.45f) - smooth(moment, 0.5f, 0.9f),
            ) to (moment < 0.9f)

        else -> {
            val rattle = if (moment in 0.12f..0.6f) sin((moment - 0.12f) * 2f * PI_F / 0.11f) * exp(-(moment - 0.12f) * 7f) else 0f
            val refused = UnsealMotion.REFUSED.seconds()
            Pose(
                view = 1f - smooth(moment, 1.05f, refused),
                key = 1f - smooth(moment, 0.95f, 1.15f),
                insertion = 1f - smooth(moment, 0.65f, 1.1f),
                turn = (smooth(moment, 0f, 0.12f) - smooth(moment, 0.45f, 0.62f)) * 0.2f + rattle * 0.08f,
                shake = rattle * 2.4f,
            ) to (moment < refused)
        }
    }
}

private data class Vertex(
    val x: Float,
    val y: Float,
    val z: Float,
) {
    operator fun minus(other: Vertex) = Vertex(x - other.x, y - other.y, z - other.z)

    fun cross(other: Vertex) = Vertex(y * other.z - z * other.y, z * other.x - x * other.z, x * other.y - y * other.x)

    fun dot(other: Vertex) = x * other.x + y * other.y + z * other.z

    fun scaled(factor: Float) = Vertex(x * factor, y * factor, z * factor)

    fun normalized() = scaled(1f / max(sqrt(dot(this)), 1e-6f))
}

private enum class Part { Chip, Key }

private enum class Side { Wall, Front, Back }

private class Face(
    val outline: List<Vertex>,
    val holes: List<List<Vertex>>,
    val normal: Vertex,
    val part: Part,
    val side: Side,
)

private typealias Outline = List<Pair<Float, Float>>

private fun arc(
    cx: Float,
    cy: Float,
    radius: Float,
    from: Float,
    to: Float,
    steps: Int,
): Outline = (0..steps).map { step ->
    val angle = from + (to - from) * step / steps
    (cx + radius * cos(angle)) to (cy + radius * sin(angle))
}

private fun area(outline: Outline): Float = outline.indices.sumOf { index ->
    val (ax, ay) = outline[index]
    val (bx, by) = outline[(index + 1) % outline.size]
    (ax * by - bx * ay).toDouble()
}.toFloat() / 2f

private fun centered(outline: Outline): Outline = outline.map { (x, y) -> (x - VIEWBOX / 2f) to (y - VIEWBOX / 2f) }

private fun prism(
    outline: Outline,
    holes: List<Outline>,
    near: Float,
    far: Float,
    part: Part,
    place: (Float, Float, Float) -> Vertex,
): List<Face> {
    val origin = place(0f, 0f, 0f)
    val handed = (place(1f, 0f, 0f) - origin).cross(place(0f, 1f, 0f) - origin).dot(place(0f, 0f, 1f) - origin).let { if (it < 0f) -1f else 1f }
    val faces = ArrayList<Face>()
    (listOf(outline to false) + holes.map { it to true }).forEach { (ring, inner) ->
        val sign = if ((area(ring) > 0f) == inner) -handed else handed
        ring.forEachIndexed { index, a ->
            val b = ring[(index + 1) % ring.size]
            val wall = listOf(place(a.first, a.second, near), place(b.first, b.second, near), place(b.first, b.second, far), place(a.first, a.second, far))
            val normal = (wall[1] - wall[0]).cross(wall[3] - wall[0]).normalized().scaled(sign)
            faces.add(Face(wall, emptyList(), normal, part, Side.Wall))
        }
    }
    val up = (place(0f, 0f, far) - place(0f, 0f, near)).normalized()
    fun cap(
        depth: Float,
        normal: Vertex,
        side: Side,
    ) = Face(
        outline.map { (a, b) -> place(a, b, depth) },
        holes.map { hole -> hole.map { (a, b) -> place(a, b, depth) } },
        normal,
        part,
        side,
    )
    faces.add(cap(far, up, Side.Front))
    faces.add(cap(near, up.scaled(-1f), Side.Back))
    return faces
}

private enum class Out(
    val direction: Vertex,
) {
    Up(Vertex(0f, -1f, 0f)),
    Down(Vertex(0f, 1f, 0f)),
    Left(Vertex(-1f, 0f, 0f)),
    Right(Vertex(1f, 0f, 0f)),
}

private val flat = { x: Float, y: Float, z: Float -> Vertex(x, y, z) }

private val body: List<Face> by lazy {
    val outline =
        centered(
            arc(123f, 37f, 5f, -PI_F / 2f, 0f, 5) + arc(123f, 123f, 5f, 0f, PI_F / 2f, 5) +
                arc(37f, 123f, 5f, PI_F / 2f, PI_F, 5) + arc(37f, 37f, 5f, PI_F, PI_F * 1.5f, 5),
        )
    val keyhole =
        centered(
            arc(80f, 65.644f, 15.644f, atan2(14.139f, 6.702f), atan2(14.384f, -6.16f) - PI_F * 2f, 32) +
                listOf(69.142f to 110f, 91.965f to 110f),
        )
    prism(outline, listOf(keyhole), -FRONT, FRONT, Part.Chip, flat)
}

private val pins: List<Pair<Vertex, List<Face>>> by lazy {
    fun pin(
        x0: Float,
        y0: Float,
        x1: Float,
        y1: Float,
        out: Out,
    ): Pair<Vertex, List<Face>> {
        val r = 2f
        val outline =
            when (out) {
                Out.Up -> listOf(x1 to y1, x0 to y1) + arc(x0 + r, y0 + r, r, PI_F, PI_F * 1.5f, 3) + arc(x1 - r, y0 + r, r, -PI_F / 2f, 0f, 3)
                Out.Down -> listOf(x0 to y0, x1 to y0) + arc(x1 - r, y1 - r, r, 0f, PI_F / 2f, 3) + arc(x0 + r, y1 - r, r, PI_F / 2f, PI_F, 3)
                Out.Left -> listOf(x1 to y0, x1 to y1) + arc(x0 + r, y1 - r, r, PI_F / 2f, PI_F, 3) + arc(x0 + r, y0 + r, r, PI_F, PI_F * 1.5f, 3)
                Out.Right -> listOf(x0 to y1, x0 to y0) + arc(x1 - r, y0 + r, r, -PI_F / 2f, 0f, 3) + arc(x1 - r, y1 - r, r, 0f, PI_F / 2f, 3)
            }
        return out.direction to prism(centered(outline), emptyList(), -FRONT * 0.55f, FRONT * 0.55f, Part.Chip, flat)
    }
    listOf(
        pin(56f, 16f, 72f, 32f, Out.Up),
        pin(88f, 16f, 104f, 32f, Out.Up),
        pin(56f, 128f, 72f, 144f, Out.Down),
        pin(88f, 128f, 104f, 144f, Out.Down),
        pin(16f, 56f, 32f, 72f, Out.Left),
        pin(16f, 88f, 32f, 104f, Out.Left),
        pin(128f, 56f, 144f, 72f, Out.Right),
        pin(128f, 88f, 144f, 104f, Out.Right),
    )
}

private val keyShape: Pair<Outline, Outline> by lazy {
    val neck = asin(5.2f / 13.5f)
    val bow = arc(0f, 23.5f, 13.5f, -PI_F / 2f - neck, -PI_F * 2.5f + neck, 40)
    val outline =
        arc(1f, KEY_TIP, 1.4f, 0f, -PI_F / 2f, 4) + arc(-1f, KEY_TIP, 1.4f, -PI_F / 2f, -PI_F, 4) +
            listOf(-2.4f to 3f, -4f to 3f, -4f to 5.2f, -2.8f to 5.2f, -2.8f to 6.6f, -5.2f to 6.6f, -5.2f to 10.4f) +
            bow.subList(1, bow.size - 1) +
            listOf(
                5.2f to 10.4f, 5.2f to 6.6f, 2.8f to 6.6f, 2.8f to 5.2f, 4f to 5.2f, 4f to 3f, 2.4f to 3f,
                2.4f to -13f, 8.8f to -13f, 8.8f to -18f, 6.2f to -18f, 6.2f to -22.5f, 8.8f to -22.5f,
                8.8f to -28.5f, 5.4f to -28.5f, 5.4f to -32.5f, 2.4f to -32.5f,
            )
    val ring = arc(0f, 23.5f, 6.8f, 0f, -2f * PI_F, 24).dropLast(1)
    fun longer(outline: Outline) = outline.map { (u, v) -> u to if (v >= 3f) v + KEY_SHOULDER - 3f else v }
    longer(outline) to longer(ring)
}

private fun clip(
    outline: List<Vertex>,
    plane: Float,
    above: Boolean,
): List<Vertex> {
    fun keep(vertex: Vertex) = if (above) vertex.z >= plane else vertex.z <= plane
    val clipped = ArrayList<Vertex>(outline.size + 2)
    outline.forEachIndexed { index, a ->
        val b = outline[(index + 1) % outline.size]
        if (keep(a)) clipped.add(a)
        if (keep(a) != keep(b)) {
            val t = (plane - a.z) / (b.z - a.z)
            clipped.add(Vertex(a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t, plane))
        }
    }
    return clipped
}

private fun key(
    pose: Pose,
    outside: Boolean,
): List<Face> {
    val travel = 6f + (KEY_SHOULDER - KEY_TIP) * KEY_SCALE - 1f
    val tip = FRONT + 6f - pose.insertion * travel
    val sin = sin(pose.turn)
    val cos = cos(pose.turn)
    fun cut(outline: List<Vertex>) = if (outside) clip(outline, FRONT, true) else clip(clip(outline, FRONT, false), -FRONT, true)
    val (outline, ring) = keyShape
    return prism(outline, listOf(ring), -KEY_THICKNESS, KEY_THICKNESS, Part.Key) { u, v, d ->
        Vertex(pose.shake + d * cos - u * KEY_SCALE * sin, KEYHOLE_Y + d * sin + u * KEY_SCALE * cos, tip + (v - KEY_TIP) * KEY_SCALE)
    }.mapNotNull { face ->
        val clipped = cut(face.outline)
        if (clipped.size < 3) null else Face(clipped, face.holes.map(::cut).filter { it.size >= 3 }, face.normal, face.part, face.side)
    }
}

private fun lift(
    color: Color,
    amount: Float,
): Color {
    val high = max(color.red, max(color.green, color.blue))
    val low = min(color.red, min(color.green, color.blue))
    val lightness = (high + low) / 2f
    val delta = high - low
    val saturation = if (delta == 0f) 0f else delta / (1f - abs(2f * lightness - 1f))
    val hue =
        when {
            delta == 0f -> 0f
            high == color.red -> 60f * (((color.green - color.blue) / delta).mod(6f))
            high == color.green -> 60f * ((color.blue - color.red) / delta + 2f)
            else -> 60f * ((color.red - color.green) / delta + 4f)
        }
    val target = (lightness + if (lightness > 0.5f) -amount else amount).coerceIn(0f, 1f)
    return Color.hsl(hue, saturation.coerceIn(0f, 1f), target, color.alpha)
}

private fun isDark(color: Color) = (max(color.red, max(color.green, color.blue)) + min(color.red, min(color.green, color.blue))) / 2f < 0.5f

private fun gradient(
    bounds: Rect,
    degrees: Float,
    from: Color,
    to: Color,
): Brush {
    val angle = degrees * PI_F / 180f
    val direction = Offset(sin(angle), -cos(angle))
    val half = (abs(bounds.width * direction.x) + abs(bounds.height * direction.y)) / 2f
    return Brush.linearGradient(listOf(from, to), bounds.center - direction * half, bounds.center + direction * half)
}

private class Camera(
    size: Size,
    view: Float,
) {
    val unit = size.width / WIDTH
    private val yawSin = sin(-0.8f * view)
    private val yawCos = cos(-0.8f * view)
    private val pitchSin = sin(-0.3f * view)
    private val pitchCos = cos(-0.3f * view)
    val scale = (MARK_SIZE - 4f * view) / VIEWBOX * (FOCAL - FRONT) / FOCAL * unit
    val origin = Offset((WIDTH / 2f + 14f * view) * unit, (HEIGHT / 2f - 4f * view) * unit)

    fun view(vertex: Vertex): Vertex {
        val x = vertex.x * yawCos + vertex.z * yawSin
        val z = -vertex.x * yawSin + vertex.z * yawCos
        return Vertex(x, vertex.y * pitchCos - z * pitchSin, vertex.y * pitchSin + z * pitchCos)
    }

    fun project(vertex: Vertex): Offset {
        val factor = FOCAL / (FOCAL - vertex.z) * scale
        return Offset(origin.x + vertex.x * factor, origin.y + vertex.y * factor)
    }

    fun visible(faces: List<Face>): List<Visible> {
        val eye = Vertex(0f, 0f, FOCAL)
        return faces
            .mapNotNull { face ->
                val center = face.outline.map(::view).reduce { sum, vertex -> Vertex(sum.x + vertex.x, sum.y + vertex.y, sum.z + vertex.z) }.scaled(1f / face.outline.size)
                val normal = view(face.normal)
                val facing = normal.dot((eye - center).normalized())
                if (facing > 0.003f) Visible(face, normal, center.z, facing) else null
            }.sortedBy { it.depth }
    }
}

private class Visible(
    val face: Face,
    val normal: Vertex,
    val depth: Float,
    val facing: Float,
)

private val LIGHT = Vertex(-0.42f, -0.7f, 0.58f).normalized()

private fun DrawScope.shadow(
    camera: Camera,
    pose: Pose,
) {
    val center = Offset(camera.origin.x + 6f * pose.view * camera.unit, camera.origin.y + 64f * camera.scale + 6f * camera.unit)
    for (ring in 0 until 6) {
        val spread = 1.3f - ring * 0.16f
        val radius = Size(52f * camera.scale * spread, 5f * camera.unit * spread)
        drawOval(Color.Black, center - Offset(radius.width, radius.height), radius * 2f, alpha = 0.035f * pose.view)
    }
}

private fun DrawScope.face(
    camera: Camera,
    item: Visible,
    pose: Pose,
    ink: Color,
    edge: Color,
    alpha: Float,
) {
    val face = item.face
    val rings = listOf(face.outline) + face.holes
    val fill =
        Path().apply {
            fillType = PathFillType.EvenOdd
            rings.forEach { ring ->
                ring.map { camera.project(camera.view(it)) }.forEachIndexed { index, point ->
                    if (index == 0) moveTo(point.x, point.y) else lineTo(point.x, point.y)
                }
                close()
            }
        }
    val dark = isDark(ink)
    val lit = max(item.normal.dot(LIGHT), 0f)
    fun shaded(
        darkAmount: Float,
        lightAmount: Float,
    ) = lift(ink, if (dark) darkAmount else lightAmount)
    val bounds = fill.getBounds()
    val (brush, stroke) =
        when {
            face.part == Part.Chip && face.side == Side.Front ->
                gradient(bounds, 135f, lift(ink, 0.12f * pose.view + 0.16f * pose.glow), ink) to
                    edge.copy(alpha = 0.16f * pose.view + 0.3f * pose.glow)

            face.part == Part.Chip -> shaded(-0.03f + 0.27f * lit.pow(1.5f), 0.38f * (1f - lit)).let { SolidColor(it) to it }

            face.side == Side.Wall -> shaded(0.04f + 0.47f * lit.pow(1.3f), 0.4f * (1f - lit)).let { SolidColor(it) to it }

            else -> gradient(bounds, 150f, lift(ink, 0.13f + 0.12f * item.facing), ink) to edge.copy(alpha = 0.38f)
        }
    drawPath(fill, brush, alpha = alpha)
    fun cut(
        a: Vertex,
        b: Vertex,
    ) = face.part == Part.Key && listOf(FRONT, -FRONT).any { z -> abs(a.z - z) < 1e-4f && abs(b.z - z) < 1e-4f }
    val outline =
        Path().apply {
            rings.forEach { ring ->
                ring.forEachIndexed { index, a ->
                    val b = ring[(index + 1) % ring.size]
                    if (!cut(a, b)) {
                        val start = camera.project(camera.view(a))
                        val end = camera.project(camera.view(b))
                        moveTo(start.x, start.y)
                        lineTo(end.x, end.y)
                    }
                }
            }
        }
    val width = if (face.side == Side.Wall) 0.5f else 0.6f
    drawPath(outline, stroke, alpha = alpha, style = Stroke(width * camera.unit))
}

private fun DrawScope.paint(
    pose: Pose,
    ink: Color,
    edge: Color,
) {
    val camera = Camera(size, pose.view)
    if (pose.view > 0f) shadow(camera, pose)
    fun pins(toward: Boolean) = camera.visible(pins.filter { (out, _) -> (camera.view(out).z > 0f) == toward }.flatMap { it.second })
    val (front, sides) = camera.visible(body).partition { it.face.side == Side.Front }
    pins(false).forEach { face(camera, it, pose, ink, edge, 1f) }
    sides.forEach { face(camera, it, pose, ink, edge, 1f) }
    if (pose.key > 0f) camera.visible(key(pose, false)).forEach { face(camera, it, pose, ink, edge, pose.key) }
    pins(true).forEach { face(camera, it, pose, ink, edge, 1f) }
    front.forEach { face(camera, it, pose, ink, edge, 1f) }
    if (pose.key > 0f) camera.visible(key(pose, true)).forEach { face(camera, it, pose, ink, edge, pose.key) }
}

@Composable
fun UnlockMark(
    motion: UnsealMotion?,
    modifier: Modifier = Modifier,
) {
    val ink = Theme.colors.foreground
    val edge = Theme.colors.background
    var elapsed by remember(motion) { mutableStateOf(motion?.elapsed() ?: Duration.ZERO) }
    LaunchedEffect(motion) {
        motion ?: return@LaunchedEffect
        do {
            withFrameNanos { }
            elapsed = motion.elapsed()
        } while (motion.pose(elapsed).second)
    }
    Box(
        modifier
            .size(width = WIDTH.dp, height = HEIGHT.dp)
            .clearAndSetSemantics {},
        contentAlignment = Alignment.Center,
    ) {
        if (motion == null || Theme.motion.reduced || motion.finished(elapsed)) {
            Mark(MARK_SIZE.dp, tint = ink)
        } else {
            val pose = motion.pose(elapsed).first
            Canvas(Modifier.size(width = WIDTH.dp, height = HEIGHT.dp)) { paint(pose, ink, edge) }
        }
    }
}
