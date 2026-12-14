//! FactorSeal tones and the optional Android system palette.
//! Android 12 and later share accent and neutral tonal palettes from the wallpaper.
//! Older phones, iOS and desktop builds never receive one and keep the FactorSeal default.
use super::Colors;
use gpui::{rgb, rgb_to_hsla};
use std::sync::Mutex;

/// Shades requested from each Android tonal palette, lightest first.
const SHADES: [u16; 12] = [10, 50, 100, 200, 300, 400, 500, 600, 700, 800, 900, 1000];
/// Accent 1, neutral 1 and neutral 2, in that order.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) const SYSTEM_COLORS: usize = SHADES.len() * 3;

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) struct System {
    accent: [u32; SHADES.len()],
    neutral: [u32; SHADES.len()],
    variant: [u32; SHADES.len()],
    /// Android contrast level from -1 to 1. Lower than standard never relaxes our minimums.
    contrast: f32,
}

static SYSTEM: Mutex<Option<[Colors; 2]>> = Mutex::new(None);

/// Called by the host on create and resume, so wallpaper and contrast changes apply.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn system_colors(colors: Option<[i32; SYSTEM_COLORS]>, contrast: f32) {
    *SYSTEM
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = colors.map(|colors| {
        // Resolve both themes once per host update, outside the render loop.
        let system = System::new(colors, contrast);
        [false, true].map(|dark| Colors::pick(dark, Some(system)))
    });
}

pub(super) fn system() -> Option<[Colors; 2]> {
    *SYSTEM
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl System {
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    fn new(colors: [i32; SYSTEM_COLORS], contrast: f32) -> Self {
        let palette = |index: usize| -> [u32; SHADES.len()] {
            std::array::from_fn(|shade| {
                colors[index * SHADES.len() + shade].cast_unsigned() & 0x00ff_ffff
            })
        };
        Self {
            accent: palette(0),
            neutral: palette(1),
            variant: palette(2),
            contrast: if contrast.is_finite() { contrast } else { 0. },
        }
    }
}

fn shade(palette: &[u32; SHADES.len()], shade: u16) -> u32 {
    SHADES
        .iter()
        .position(|&s| s == shade)
        .map_or(0, |index| palette[index])
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Tones {
    bg: u32,
    fg: u32,
    muted: u32,
    panel: u32,
    line: u32,
    red: u32,
    green: u32,
}

/// Minimum contrast ratios against both the page and panel backgrounds.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Minimum {
    text: f32,
    secondary: f32,
    line: f32,
}

impl Minimum {
    fn for_contrast(contrast: f32) -> Self {
        if contrast >= 0.75 {
            Self {
                text: 14.,
                secondary: 7.,
                line: 4.5,
            }
        } else if contrast >= 0.25 {
            Self {
                text: 10.,
                secondary: 7.,
                line: 3.,
            }
        } else {
            Self {
                text: 7.,
                secondary: 4.5,
                line: 1.,
            }
        }
    }
}

impl Tones {
    fn factorseal(dark: bool) -> Self {
        let color = |light, night| if dark { night } else { light };
        Self {
            bg: color(0x00ff_fefa, 0x0014_1414),
            fg: color(0x0015_1515, 0x00f5_f5f5),
            muted: color(0x0063_5f59, 0x00b4_b4b4),
            panel: color(0x00f1_eee7, 0x0021_2121),
            line: color(0x00e0_dcd3, 0x0036_3636),
            red: color(0x00a3_3d32, 0x00f2_8b82),
            green: color(0x002f_6b4f, 0x0081_c995),
        }
    }

    /// Material tone roles mapped onto FactorSeal roles. Status colors stay ours.
    /// Returns None when the palette cannot reach the required contrast.
    fn system(dark: bool, system: &System) -> Option<Self> {
        let (accent, neutral, variant) = (&system.accent, &system.neutral, &system.variant);
        let base = Self::factorseal(dark);
        let raw = if dark {
            Self {
                bg: mix(shade(neutral, 900), shade(neutral, 1000), 0.4),
                fg: shade(accent, 100),
                muted: shade(variant, 200),
                panel: mix(shade(neutral, 900), shade(neutral, 800), 0.5),
                line: shade(variant, 800),
                ..base
            }
        } else {
            Self {
                bg: shade(neutral, 10),
                fg: shade(accent, 800),
                muted: shade(variant, 700),
                panel: shade(variant, 50),
                line: shade(variant, 100),
                ..base
            }
        };
        let minimum = Minimum::for_contrast(system.contrast);
        let surfaces = [raw.bg, raw.panel];
        let tones = Self {
            fg: readable(raw.fg, &surfaces, minimum.text),
            muted: readable(raw.muted, &surfaces, minimum.secondary),
            red: readable(raw.red, &surfaces, minimum.secondary),
            green: readable(raw.green, &surfaces, minimum.secondary),
            line: readable(raw.line, &[raw.bg], minimum.line),
            ..raw
        };
        tones.legible(dark, minimum).then_some(tones)
    }

    fn legible(&self, dark: bool, minimum: Minimum) -> bool {
        let on_surfaces =
            |color, min| contrast(color, self.bg) >= min && contrast(color, self.panel) >= min;
        dark == is_dark(self.bg)
            && dark == is_dark(self.panel)
            && on_surfaces(self.fg, minimum.text)
            && on_surfaces(self.muted, minimum.secondary)
            && on_surfaces(self.red, minimum.secondary)
            && on_surfaces(self.green, minimum.secondary)
            && contrast(self.line, self.bg) >= minimum.line
    }
}

impl From<Tones> for Colors {
    fn from(tones: Tones) -> Self {
        let color = |value| rgb_to_hsla(rgb(value));
        Self {
            bg: color(tones.bg),
            fg: color(tones.fg),
            muted: color(tones.muted),
            panel: color(tones.panel),
            line: color(tones.line),
            red: color(tones.red),
            green: color(tones.green),
        }
    }
}

impl Colors {
    pub(super) fn new(dark: bool) -> Self {
        Tones::factorseal(dark).into()
    }

    /// System colors when offered and legible, otherwise the FactorSeal default.
    pub(super) fn pick(dark: bool, system: Option<System>) -> Self {
        system
            .and_then(|system| Tones::system(dark, &system))
            .unwrap_or_else(|| Tones::factorseal(dark))
            .into()
    }
}

fn is_dark(color: u32) -> bool {
    luminance(color) < 0.18
}

fn channels(color: u32) -> [u8; 3] {
    let [_, red, green, blue] = color.to_be_bytes();
    [red, green, blue]
}

fn luminance(color: u32) -> f32 {
    let linear = |channel: u8| {
        let value = f32::from(channel) / 255.;
        if value <= 0.040_45 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    };
    let [red, green, blue] = channels(color);
    0.2126 * linear(red) + 0.7152 * linear(green) + 0.0722 * linear(blue)
}

fn contrast(a: u32, b: u32) -> f32 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn mix(from: u32, to: u32, amount: f32) -> u32 {
    let (from, to) = (channels(from), channels(to));
    let [red, green, blue] = std::array::from_fn(|index| {
        let (a, b) = (f32::from(from[index]), f32::from(to[index]));
        (a + (b - a) * amount).round().clamp(0., 255.) as u8
    });
    u32::from_be_bytes([0, red, green, blue])
}

/// Moves a color away from its backgrounds until it reaches the minimum ratio.
fn readable(color: u32, backgrounds: &[u32], minimum: f32) -> u32 {
    let target = if backgrounds.iter().all(|&b| is_dark(b)) {
        0x00ff_ffff
    } else {
        0
    };
    (0..=20_u8)
        .map(|step| mix(color, target, f32::from(step) / 20.))
        .find(|&c| backgrounds.iter().all(|&b| contrast(c, b) >= minimum))
        .unwrap_or(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A plausible Material palette: a hue tinted at each tone.
    fn tonal(hue: [f32; 3], chroma: f32) -> [u32; SHADES.len()] {
        std::array::from_fn(|index| {
            let lightness = 1. - f32::from(SHADES[index]) / 1000.;
            let tint = |channel: f32| (channel - 0.5) * chroma * lightness * (1. - lightness);
            let [red, green, blue] = hue.map(|channel| {
                mix(0, 0x00ff_ffff, (lightness + tint(channel)).clamp(0., 1.)) & 0xff
            });
            (red << 16) | (green << 8) | blue
        })
    }

    fn palette(hue: [f32; 3], contrast: f32) -> System {
        System {
            accent: tonal(hue, 2.),
            neutral: tonal(hue, 0.15),
            variant: tonal(hue, 0.35),
            contrast,
        }
    }

    const HUES: [[f32; 3]; 6] = [
        [0.9, 0.2, 0.2],
        [0.2, 0.8, 0.3],
        [0.2, 0.3, 0.9],
        [0.95, 0.9, 0.1],
        [0.7, 0.2, 0.9],
        [0.5, 0.5, 0.5],
    ];

    #[test]
    fn contrast_matches_wcag_reference_values() {
        assert!((contrast(0, 0x00ff_ffff) - 21.).abs() < 0.01);
        assert!((contrast(0x0077_7777, 0x00ff_ffff) - 4.48).abs() < 0.01);
        assert!((contrast(0x0012_3456, 0x0012_3456) - 1.).abs() < f32::EPSILON);
    }

    #[test]
    fn factorseal_default_is_legible_in_both_modes() {
        for dark in [false, true] {
            assert!(Tones::factorseal(dark).legible(dark, Minimum::for_contrast(0.)));
        }
    }

    #[test]
    fn system_palettes_meet_every_contrast_level() {
        for hue in HUES {
            for contrast in [-1., 0., 0.5, 1.] {
                for dark in [false, true] {
                    let tones = Tones::system(dark, &palette(hue, contrast))
                        .expect("a regular tonal palette is always usable");
                    assert!(tones.legible(dark, Minimum::for_contrast(contrast)));
                }
            }
        }
    }

    #[test]
    fn system_palette_follows_light_and_dark_mode() {
        let system = palette(HUES[2], 0.);
        let light = Tones::system(false, &system).unwrap();
        let dark = Tones::system(true, &system).unwrap();
        assert!(!is_dark(light.bg) && is_dark(dark.bg));
        assert_ne!(light.fg, Tones::factorseal(false).fg);
        assert_eq!(light.red, Tones::factorseal(false).red);
    }

    #[test]
    fn higher_contrast_never_lowers_text_contrast() {
        for dark in [false, true] {
            let ratio = |level| {
                let tones = Tones::system(dark, &palette(HUES[3], level)).unwrap();
                contrast(tones.muted, tones.panel)
            };
            assert!(ratio(1.) >= ratio(0.5) && ratio(0.5) >= ratio(0.));
            assert!(ratio(-1.) >= Minimum::for_contrast(0.).secondary);
        }
    }

    #[test]
    fn unusable_palettes_fall_back_to_factorseal() {
        let flat = System {
            accent: [0x0080_8080; SHADES.len()],
            neutral: [0x0080_8080; SHADES.len()],
            variant: [0x0080_8080; SHADES.len()],
            contrast: 0.,
        };
        for dark in [false, true] {
            assert_eq!(Tones::system(dark, &flat), None);
            assert!(Colors::pick(dark, Some(flat)) == Colors::new(dark));
        }
        assert!(Colors::pick(true, None) == Colors::new(true));
    }

    #[test]
    fn host_colors_drop_alpha_and_bad_contrast() {
        let mut colors = [0; SYSTEM_COLORS];
        colors[0] = 0xff12_3456_u32.cast_signed();
        let system = System::new(colors, f32::NAN);
        assert_eq!(system.accent[0], 0x0012_3456);
        assert!(system.contrast.abs() < f32::EPSILON);
    }

    #[test]
    fn readable_moves_away_from_the_background() {
        let light = readable(0x00c0_c0c0, &[0x00ff_ffff], 4.5);
        assert!(contrast(light, 0x00ff_ffff) >= 4.5 && luminance(light) < luminance(0x00c0_c0c0));
        let dark = readable(0x0040_4040, &[0x0010_1010], 7.);
        assert!(contrast(dark, 0x0010_1010) >= 7. && luminance(dark) > luminance(0x0040_4040));
    }
}
