//! The canonical mark as a 3D chip and a key that unseals it. The animation is
//! decorative: runtime snapshots still decide when unsealing starts and ends.

use std::{
    f32::consts::PI,
    sync::LazyLock,
    time::{Duration, Instant},
};

use gpui::{
    App, Background, Bounds, ColorExt as _, Hsla, IntoElement, PathBuilder, Pixels, Window, canvas,
    div, linear_color_stop, linear_gradient, point, prelude::*, px, rems, svg,
};

const WIDTH: f32 = 260.;
const HEIGHT: f32 = 104.;
const MARK_SIZE: f32 = 72.;
const VIEWBOX: f32 = 160.;
const FRONT: f32 = 9.;
const KEYHOLE_Y: f32 = 65.644 - VIEWBOX / 2.;
const FOCAL: f32 = 560.;
const KEY_SCALE: f32 = 3.5;
const KEY_THICKNESS: f32 = 4.9;
const KEY_SHOULDER: f32 = 11.;
const KEY_TIP: f32 = -38.4;

const SEATED: f32 = 0.95;
const TURN: f32 = 0.45;
const OPENED: f32 = 0.6;
const REFUSED: f32 = 1.55;

#[derive(Clone, Copy, Debug)]
pub(crate) struct UnsealMotion {
    started: Instant,
    outcome: Option<Outcome>,
    speed: f32,
}

#[derive(Clone, Copy, Debug)]
enum Outcome {
    Opened(Instant),
    Refused(Instant),
}

impl UnsealMotion {
    pub(crate) fn at_speed(speed: f32) -> Self {
        Self {
            speed,
            started: Instant::now(),
            outcome: None,
        }
    }

    pub(crate) fn open(&mut self) {
        self.outcome.get_or_insert(Outcome::Opened(Instant::now()));
    }

    pub(crate) fn refuse(&mut self) {
        self.outcome.get_or_insert(Outcome::Refused(Instant::now()));
    }

    pub(crate) fn holds_card(&self, now: Instant) -> bool {
        matches!(self.outcome, Some(Outcome::Opened(_))) && self.since_outcome(now) < OPENED
    }

    fn finished(&self, now: Instant) -> bool {
        matches!(self.outcome, Some(Outcome::Refused(_))) && self.since_outcome(now) >= REFUSED
    }

    fn since_outcome(&self, now: Instant) -> f32 {
        let Some(Outcome::Opened(at) | Outcome::Refused(at)) = self.outcome else {
            return 0.;
        };
        let seated = self.started + Duration::from_secs_f32(SEATED / self.speed);
        now.saturating_duration_since(at.max(seated)).as_secs_f32() * self.speed
    }

    fn pose(&self, now: Instant) -> (Pose, bool) {
        let elapsed = now.saturating_duration_since(self.started).as_secs_f32() * self.speed;
        let arriving = Pose {
            view: smooth(elapsed, 0., 0.55),
            key: smooth(elapsed, 0.2, 0.45),
            insertion: smooth(elapsed, 0.3, SEATED),
            ..Pose::default()
        };
        let moment = self.since_outcome(now);
        match self.outcome {
            None => (arriving, elapsed < SEATED),
            Some(_) if elapsed < SEATED => (arriving, true),
            Some(Outcome::Opened(_)) => (
                Pose {
                    turn: settle(moment, 0., TURN) * PI / 2.,
                    glow: smooth(moment, 0.3, 0.45) - smooth(moment, 0.5, 0.9),
                    ..arriving
                },
                moment < 0.9,
            ),
            Some(Outcome::Refused(_)) => {
                let rattle = if (0.12..0.6).contains(&moment) {
                    ((moment - 0.12) * 2. * PI / 0.11).sin() * (-(moment - 0.12) * 7.).exp()
                } else {
                    0.
                };
                (
                    Pose {
                        view: 1. - smooth(moment, 1.05, REFUSED),
                        key: 1. - smooth(moment, 0.95, 1.15),
                        insertion: 1. - smooth(moment, 0.65, 1.1),
                        turn: (smooth(moment, 0., 0.12) - smooth(moment, 0.45, 0.62)) * 0.2
                            + rattle * 0.08,
                        shake: rattle * 2.4,
                        glow: 0.,
                    },
                    moment < REFUSED,
                )
            }
        }
    }
}

/// Keep one logo slot in every state so the animation starts in place.
pub(crate) fn vault_mark(ink: Hsla, edge: Hsla, motion: Option<UnsealMotion>) -> impl IntoElement {
    let slot = div()
        .w(rems(WIDTH / 16.))
        .h(rems(HEIGHT / 16.))
        .flex_shrink_0();
    match motion.filter(|motion| !motion.finished(Instant::now())) {
        None => slot
            .flex()
            .items_center()
            .justify_center()
            .child(
                svg()
                    .data(include_bytes!("../../../../assets/logo/factorseal-mark.svg").as_slice())
                    .size(rems(MARK_SIZE / 16.))
                    .text_color(ink),
            )
            .into_any_element(),
        Some(motion) => slot
            .child(
                canvas(
                    |_, _, _| (),
                    move |bounds, (), window, _: &mut App| {
                        let (pose, moving) = motion.pose(Instant::now());
                        paint(bounds, pose, ink, edge, window);
                        if moving {
                            window.request_animation_frame();
                        }
                    },
                )
                .size_full(),
            )
            .into_any_element(),
    }
}

#[derive(Clone, Copy, Default)]
struct Pose {
    view: f32,
    key: f32,
    insertion: f32,
    turn: f32,
    shake: f32,
    glow: f32,
}

#[derive(Clone, Copy)]
struct Vertex {
    x: f32,
    y: f32,
    z: f32,
}

impl Vertex {
    const fn new(x: f32, y: f32, z: f32) -> Self {
        Self { x, y, z }
    }

    fn minus(self, other: Self) -> Self {
        Self::new(self.x - other.x, self.y - other.y, self.z - other.z)
    }

    fn cross(self, other: Self) -> Self {
        Self::new(
            self.y * other.z - self.z * other.y,
            self.z * other.x - self.x * other.z,
            self.x * other.y - self.y * other.x,
        )
    }

    fn dot(self, other: Self) -> f32 {
        self.x * other.x + self.y * other.y + self.z * other.z
    }

    fn normalized(self) -> Self {
        let length = self.dot(self).sqrt().max(f32::EPSILON);
        Self::new(self.x / length, self.y / length, self.z / length)
    }

    fn scaled(self, factor: f32) -> Self {
        Self::new(self.x * factor, self.y * factor, self.z * factor)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Chip,
    Key,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Wall,
    Front,
    Back,
}

#[derive(Clone)]
struct Face {
    outline: Vec<Vertex>,
    holes: Vec<Vec<Vertex>>,
    normal: Vertex,
    part: Part,
    side: Side,
}

type Outline = Vec<(f32, f32)>;

fn arc(center: (f32, f32), radius: f32, from: f32, to: f32, steps: u16) -> Outline {
    (0..=steps)
        .map(|step| {
            let angle = from + (to - from) * f32::from(step) / f32::from(steps);
            (
                center.0 + radius * angle.cos(),
                center.1 + radius * angle.sin(),
            )
        })
        .collect()
}

fn area(outline: &[(f32, f32)]) -> f32 {
    outline
        .iter()
        .zip(outline.iter().cycle().skip(1))
        .map(|(a, b)| a.0 * b.1 - b.0 * a.1)
        .sum::<f32>()
        / 2.
}

fn centered(outline: Outline) -> Outline {
    outline
        .into_iter()
        .map(|(x, y)| (x - VIEWBOX / 2., y - VIEWBOX / 2.))
        .collect()
}

fn prism(
    outline: &[(f32, f32)],
    holes: &[Outline],
    depths: (f32, f32),
    place: impl Fn(f32, f32, f32) -> Vertex,
    part: Part,
) -> Vec<Face> {
    let origin = place(0., 0., 0.);
    let handed = place(1., 0., 0.)
        .minus(origin)
        .cross(place(0., 1., 0.).minus(origin))
        .dot(place(0., 0., 1.).minus(origin))
        .signum();
    let (near, far) = depths;
    let mut faces = Vec::new();
    for (ring, inner) in
        std::iter::once((outline, false)).chain(holes.iter().map(|h| (&h[..], true)))
    {
        let sign = if (area(ring) > 0.) == inner {
            -handed
        } else {
            handed
        };
        for (a, b) in ring.iter().zip(ring.iter().cycle().skip(1)) {
            let outline = vec![
                place(a.0, a.1, near),
                place(b.0, b.1, near),
                place(b.0, b.1, far),
                place(a.0, a.1, far),
            ];
            let normal = outline[1]
                .minus(outline[0])
                .cross(outline[3].minus(outline[0]))
                .normalized()
                .scaled(sign);
            faces.push(Face {
                outline,
                holes: Vec::new(),
                normal,
                part,
                side: Side::Wall,
            });
        }
    }
    let up = place(0., 0., far).minus(place(0., 0., near)).normalized();
    let cap = |depth: f32, normal: Vertex, side: Side| Face {
        outline: outline.iter().map(|&(a, b)| place(a, b, depth)).collect(),
        holes: holes
            .iter()
            .map(|hole| hole.iter().map(|&(a, b)| place(a, b, depth)).collect())
            .collect(),
        normal,
        part,
        side,
    };
    faces.push(cap(far, up, Side::Front));
    faces.push(cap(near, up.scaled(-1.), Side::Back));
    faces
}

#[derive(Clone, Copy)]
enum Out {
    Up,
    Down,
    Left,
    Right,
}

struct Chip {
    body: Vec<Face>,
    pins: Vec<(Vertex, Vec<Face>)>,
}

static CHIP: LazyLock<Chip> = LazyLock::new(|| {
    let flat = |x, y, z| Vertex::new(x, y, z);
    let body = centered(
        [
            arc((123., 37.), 5., -PI / 2., 0., 5),
            arc((123., 123.), 5., 0., PI / 2., 5),
            arc((37., 123.), 5., PI / 2., PI, 5),
            arc((37., 37.), 5., PI, PI * 1.5, 5),
        ]
        .concat(),
    );
    let keyhole = centered(
        [
            arc(
                (80., 65.644),
                15.644,
                14.139_f32.atan2(6.702),
                14.384_f32.atan2(-6.16) - PI * 2.,
                32,
            ),
            vec![(69.142, 110.), (91.965, 110.)],
        ]
        .concat(),
    );
    let pin = |(x0, y0): (f32, f32), (x1, y1): (f32, f32), out: Out| {
        let r = 2.;
        let outline = match out {
            Out::Up => [
                vec![(x1, y1), (x0, y1)],
                arc((x0 + r, y0 + r), r, PI, PI * 1.5, 3),
                arc((x1 - r, y0 + r), r, -PI / 2., 0., 3),
            ],
            Out::Down => [
                vec![(x0, y0), (x1, y0)],
                arc((x1 - r, y1 - r), r, 0., PI / 2., 3),
                arc((x0 + r, y1 - r), r, PI / 2., PI, 3),
            ],
            Out::Left => [
                vec![(x1, y0), (x1, y1)],
                arc((x0 + r, y1 - r), r, PI / 2., PI, 3),
                arc((x0 + r, y0 + r), r, PI, PI * 1.5, 3),
            ],
            Out::Right => [
                vec![(x0, y1), (x0, y0)],
                arc((x1 - r, y0 + r), r, -PI / 2., 0., 3),
                arc((x1 - r, y1 - r), r, 0., PI / 2., 3),
            ],
        };
        let direction = match out {
            Out::Up => Vertex::new(0., -1., 0.),
            Out::Down => Vertex::new(0., 1., 0.),
            Out::Left => Vertex::new(-1., 0., 0.),
            Out::Right => Vertex::new(1., 0., 0.),
        };
        (
            direction,
            prism(
                &centered(outline.concat()),
                &[],
                (-FRONT * 0.55, FRONT * 0.55),
                flat,
                Part::Chip,
            ),
        )
    };
    Chip {
        body: prism(&body, &[keyhole], (-FRONT, FRONT), flat, Part::Chip),
        pins: vec![
            pin((56., 16.), (72., 32.), Out::Up),
            pin((88., 16.), (104., 32.), Out::Up),
            pin((56., 128.), (72., 144.), Out::Down),
            pin((88., 128.), (104., 144.), Out::Down),
            pin((16., 56.), (32., 72.), Out::Left),
            pin((16., 88.), (32., 104.), Out::Left),
            pin((128., 56.), (144., 72.), Out::Right),
            pin((128., 88.), (144., 104.), Out::Right),
        ],
    }
});

static KEY: LazyLock<(Outline, Outline)> = LazyLock::new(|| {
    let neck = (5.2_f32 / 13.5).asin();
    let bow = arc((0., 23.5), 13.5, -PI / 2. - neck, -PI * 2.5 + neck, 40);
    let outline = [
        arc((1., KEY_TIP), 1.4, 0., -PI / 2., 4),
        arc((-1., KEY_TIP), 1.4, -PI / 2., -PI, 4),
        vec![
            (-2.4, 3.),
            (-4., 3.),
            (-4., 5.2),
            (-2.8, 5.2),
            (-2.8, 6.6),
            (-5.2, 6.6),
            (-5.2, 10.4),
        ],
        bow[1..bow.len() - 1].to_vec(),
        vec![
            (5.2, 10.4),
            (5.2, 6.6),
            (2.8, 6.6),
            (2.8, 5.2),
            (4., 5.2),
            (4., 3.),
            (2.4, 3.),
            (2.4, -13.),
            (8.8, -13.),
            (8.8, -18.),
            (6.2, -18.),
            (6.2, -22.5),
            (8.8, -22.5),
            (8.8, -28.5),
            (5.4, -28.5),
            (5.4, -32.5),
            (2.4, -32.5),
        ],
    ]
    .concat();
    let ring = arc((0., 23.5), 6.8, 0., -2. * PI, 24);
    let longer = |outline: Outline| {
        outline
            .into_iter()
            .map(|(u, v)| (u, if v >= 3. { v + KEY_SHOULDER - 3. } else { v }))
            .collect()
    };
    (longer(outline), longer(ring[..ring.len() - 1].to_vec()))
});

fn clip(outline: &[Vertex], plane: f32, above: bool) -> Vec<Vertex> {
    let keep = |vertex: &Vertex| {
        if above {
            vertex.z >= plane
        } else {
            vertex.z <= plane
        }
    };
    let mut clipped = Vec::with_capacity(outline.len() + 2);
    for (a, b) in outline.iter().zip(outline.iter().cycle().skip(1)) {
        if keep(a) {
            clipped.push(*a);
        }
        if keep(a) != keep(b) {
            let t = (plane - a.z) / (b.z - a.z);
            clipped.push(Vertex::new(
                a.x + (b.x - a.x) * t,
                a.y + (b.y - a.y) * t,
                plane,
            ));
        }
    }
    clipped
}

fn key(pose: Pose, outside: bool) -> Vec<Face> {
    let travel = 6. + (KEY_SHOULDER - KEY_TIP) * KEY_SCALE - 1.;
    let tip = FRONT + 6. - pose.insertion * travel;
    let (sin, cos) = pose.turn.sin_cos();
    let place = |u: f32, v: f32, d: f32| {
        Vertex::new(
            pose.shake + d * cos - u * KEY_SCALE * sin,
            KEYHOLE_Y + d * sin + u * KEY_SCALE * cos,
            tip + (v - KEY_TIP) * KEY_SCALE,
        )
    };
    let cut = |outline: &[Vertex]| {
        if outside {
            clip(outline, FRONT, true)
        } else {
            clip(&clip(outline, FRONT, false), -FRONT, true)
        }
    };
    let (outline, ring) = &*KEY;
    prism(
        outline,
        std::slice::from_ref(ring),
        (-KEY_THICKNESS, KEY_THICKNESS),
        place,
        Part::Key,
    )
    .into_iter()
    .filter_map(|face| {
        let outline = cut(&face.outline);
        (outline.len() >= 3).then(|| Face {
            outline,
            holes: face
                .holes
                .iter()
                .map(|hole| cut(hole))
                .filter(|hole| hole.len() >= 3)
                .collect(),
            ..face
        })
    })
    .collect()
}

fn smooth(time: f32, start: f32, end: f32) -> f32 {
    let progress = ((time - start) / (end - start)).clamp(0., 1.);
    progress * progress * (3. - 2. * progress)
}

fn settle(time: f32, start: f32, end: f32) -> f32 {
    let progress = ((time - start) / (end - start)).clamp(0., 1.) - 1.;
    1. + 2.4 * progress.powi(3) + 1.4 * progress.powi(2)
}

fn lift(ink: Hsla, amount: f32) -> Hsla {
    let mut color = ink;
    color.lightness = if ink.lightness < 0.5 {
        ink.lightness + amount
    } else {
        ink.lightness - amount
    }
    .clamp(0., 1.);
    color
}

struct Camera {
    yaw: (f32, f32),
    pitch: (f32, f32),
    scale: f32,
    origin: (f32, f32),
}

impl Camera {
    fn new(bounds: Bounds<Pixels>, view: f32) -> Self {
        let unit = f32::from(bounds.size.width) / WIDTH;
        Self {
            yaw: (-0.8 * view).sin_cos(),
            pitch: (-0.3 * view).sin_cos(),
            scale: (MARK_SIZE - 4. * view) / VIEWBOX * (FOCAL - FRONT) / FOCAL * unit,
            origin: (
                f32::from(bounds.origin.x) + (WIDTH / 2. + 14. * view) * unit,
                f32::from(bounds.origin.y) + (HEIGHT / 2. - 4. * view) * unit,
            ),
        }
    }

    fn view(&self, vertex: Vertex) -> Vertex {
        let (yaw_sin, yaw_cos) = self.yaw;
        let (pitch_sin, pitch_cos) = self.pitch;
        let x = vertex.x * yaw_cos + vertex.z * yaw_sin;
        let z = -vertex.x * yaw_sin + vertex.z * yaw_cos;
        Vertex::new(
            x,
            vertex.y * pitch_cos - z * pitch_sin,
            vertex.y * pitch_sin + z * pitch_cos,
        )
    }

    fn project(&self, vertex: Vertex) -> gpui::Point<Pixels> {
        let factor = FOCAL / (FOCAL - vertex.z) * self.scale;
        point(
            px(self.origin.0 + vertex.x * factor),
            px(self.origin.1 + vertex.y * factor),
        )
    }
}

struct Visible<'a> {
    face: &'a Face,
    normal: Vertex,
    depth: f32,
    facing: f32,
}

fn visible<'a>(camera: &Camera, faces: impl IntoIterator<Item = &'a Face>) -> Vec<Visible<'a>> {
    let eye = Vertex::new(0., 0., FOCAL);
    let mut visible: Vec<_> = faces
        .into_iter()
        .filter_map(|face| {
            let count = f32::from(u16::try_from(face.outline.len()).unwrap_or(u16::MAX));
            let center = face
                .outline
                .iter()
                .fold(Vertex::new(0., 0., 0.), |sum, vertex| {
                    let vertex = camera.view(*vertex);
                    Vertex::new(sum.x + vertex.x, sum.y + vertex.y, sum.z + vertex.z)
                })
                .scaled(1. / count);
            let normal = camera.view(face.normal);
            let facing = normal.dot(eye.minus(center).normalized());
            (facing > 0.003).then_some(Visible {
                face,
                normal,
                depth: center.z,
                facing,
            })
        })
        .collect();
    visible.sort_by(|a, b| a.depth.total_cmp(&b.depth));
    visible
}

const LIGHT: Vertex = Vertex::new(-0.42, -0.7, 0.58);

struct Painter {
    camera: Camera,
    unit: f32,
    pose: Pose,
    ink: Hsla,
    edge: Hsla,
}

impl Painter {
    fn shadow(&self, window: &mut Window) {
        let center = (
            self.camera.origin.0 + 6. * self.pose.view * self.unit,
            self.camera.origin.1 + 64. * self.camera.scale + 6. * self.unit,
        );
        for ring in 0..6_u16 {
            let spread = 1.3 - f32::from(ring) * 0.16;
            let outline: Vec<_> = arc((0., 0.), 1., 0., 2. * PI, 32)
                .into_iter()
                .map(|(x, y)| {
                    point(
                        px(center.0 + x * 52. * self.camera.scale * spread),
                        px(center.1 + y * 5. * self.unit * spread),
                    )
                })
                .collect();
            let mut path = PathBuilder::fill();
            path.add_polygon(&outline, true);
            if let Ok(path) = path.build() {
                window.paint_path(path, gpui::black().opacity(0.035 * self.pose.view));
            }
        }
    }

    fn colors(&self, item: &Visible) -> (Background, Hsla) {
        let ink = self.ink;
        let dark = ink.lightness < 0.5;
        let lit = item.normal.dot(LIGHT.normalized()).max(0.);
        let shaded = |amount_dark: f32, amount_light: f32| {
            let color = lift(ink, if dark { amount_dark } else { amount_light });
            (color.into(), color)
        };
        match (item.face.part, item.face.side) {
            (Part::Chip, Side::Front) => (
                linear_gradient(
                    135.,
                    linear_color_stop(lift(ink, 0.12 * self.pose.view + 0.16 * self.pose.glow), 0.),
                    linear_color_stop(ink, 1.),
                ),
                self.edge
                    .opacity(0.16 * self.pose.view + 0.3 * self.pose.glow),
            ),
            (Part::Chip, _) => shaded(-0.03 + 0.27 * lit.powf(1.5), 0.38 * (1. - lit)),
            (Part::Key, Side::Wall) => shaded(0.04 + 0.47 * lit.powf(1.3), 0.4 * (1. - lit)),
            (Part::Key, _) => (
                linear_gradient(
                    150.,
                    linear_color_stop(lift(ink, 0.13 + 0.12 * item.facing), 0.),
                    linear_color_stop(ink, 1.),
                ),
                self.edge.opacity(0.38),
            ),
        }
    }

    fn face(&self, window: &mut Window, item: &Visible, alpha: f32) {
        let face = item.face;
        let camera = &self.camera;
        let rings = || std::iter::once(&face.outline).chain(&face.holes);
        let (fill, stroke) = self.colors(item);
        let mut path = PathBuilder::fill();
        for ring in rings() {
            let points: Vec<_> = ring
                .iter()
                .map(|vertex| camera.project(camera.view(*vertex)))
                .collect();
            path.add_polygon(&points, true);
        }
        if let Ok(path) = path.build() {
            window.paint_path(path, fill.opacity(alpha));
        }
        let cut = |a: &Vertex, b: &Vertex| {
            face.part == Part::Key
                && [FRONT, -FRONT]
                    .iter()
                    .any(|z| (a.z - z).abs() < 1e-4 && (b.z - z).abs() < 1e-4)
        };
        let width = if face.side == Side::Wall { 0.5 } else { 0.6 };
        let mut outline = PathBuilder::stroke(px(width * self.unit));
        for ring in rings() {
            for (a, b) in ring.iter().zip(ring.iter().cycle().skip(1)) {
                if !cut(a, b) {
                    outline.move_to(camera.project(camera.view(*a)));
                    outline.line_to(camera.project(camera.view(*b)));
                }
            }
        }
        if let Ok(path) = outline.build() {
            window.paint_path(path, stroke.opacity(alpha));
        }
    }
}

fn paint(bounds: Bounds<Pixels>, pose: Pose, ink: Hsla, edge: Hsla, window: &mut Window) {
    let painter = Painter {
        camera: Camera::new(bounds, pose.view),
        unit: f32::from(bounds.size.width) / WIDTH,
        pose,
        ink,
        edge,
    };
    let camera = &painter.camera;
    if pose.view > 0. {
        painter.shadow(window);
    }
    let chip = &*CHIP;
    let pins = |toward: bool| {
        visible(
            camera,
            chip.pins
                .iter()
                .filter(move |(out, _)| (camera.view(*out).z > 0.) == toward)
                .flat_map(|(_, faces)| faces),
        )
    };
    let body = visible(camera, &chip.body);
    let (front, sides): (Vec<_>, Vec<_>) =
        body.iter().partition(|item| item.face.side == Side::Front);
    let inside = key(pose, false);
    let outside = key(pose, true);
    let key_alpha = pose.key;
    for item in pins(false) {
        painter.face(window, &item, 1.);
    }
    for item in sides {
        painter.face(window, item, 1.);
    }
    if key_alpha > 0. {
        for item in visible(camera, &inside) {
            painter.face(window, &item, key_alpha);
        }
    }
    for item in pins(true) {
        painter.face(window, &item, 1.);
    }
    for item in front {
        painter.face(window, item, 1.);
    }
    if key_alpha > 0. {
        for item in visible(camera, &outside) {
            painter.face(window, &item, key_alpha);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn after(started: Instant, seconds: f32) -> Instant {
        started + Duration::from_secs_f32(seconds)
    }

    #[test]
    fn phone_success_uses_the_same_turn_with_a_shorter_duration() {
        let mut motion = UnsealMotion::at_speed(2.5);
        motion.open();
        assert!(motion.holds_card(after(motion.started, 0.4)));
        assert!(!motion.holds_card(after(motion.started, 0.7)));
        assert!((motion.pose(after(motion.started, 0.65)).0.turn - PI / 2.).abs() < 0.01);
    }

    #[test]
    fn an_early_answer_waits_until_the_key_is_seated() {
        let started = Instant::now();
        let motion = UnsealMotion {
            started,
            speed: 1.,
            outcome: Some(Outcome::Refused(after(started, 0.1))),
        };
        let (pose, moving) = motion.pose(after(started, 0.5));
        assert!(moving);
        assert!(pose.insertion < 1.);
        assert!(pose.turn.abs() < f32::EPSILON);
        assert!(!motion.finished(after(started, 0.5)));
    }

    #[test]
    fn the_card_stays_until_the_key_has_turned() {
        let started = Instant::now();
        let motion = UnsealMotion {
            started,
            speed: 1.,
            outcome: Some(Outcome::Opened(after(started, 1.2))),
        };
        assert!(motion.holds_card(after(started, 1.5)));
        assert!(!motion.holds_card(after(started, 1.9)));
        let (pose, _) = motion.pose(after(started, 1.9));
        assert!((pose.turn - PI / 2.).abs() < 0.01);
    }

    #[test]
    fn a_refused_key_ends_on_the_flat_mark() {
        let started = Instant::now();
        let motion = UnsealMotion {
            started,
            speed: 1.,
            outcome: Some(Outcome::Refused(after(started, 1.))),
        };
        let end = after(started, 1. + REFUSED);
        let (pose, moving) = motion.pose(end);
        assert!(!moving);
        assert!(motion.finished(end));
        assert!(pose.view.abs() < f32::EPSILON && pose.key.abs() < f32::EPSILON);
    }
}
