use std::sync::LazyLock;

use gpui::{ColorExt as _, Hsla, SharedString, px, rgb, rgb_to_hsla};
use gpui_component::{IconNamed, scroll::ScrollbarMode, theme::Theme};

pub(crate) const MARK_ASSET: &str = "factorseal-mark.svg";
pub(crate) const MICRO_MARK_ASSET: &str = "factorseal-mark-micro.svg";
pub(crate) const SEARCH_ASSET: &str = "factorseal-search.svg";
pub(crate) const CLOSE_ASSET: &str = "factorseal-close.svg";
pub(crate) const BUG_ASSET: &str = "factorseal-bug.svg";
pub(crate) const LOCK_ASSET: &str = "factorseal-lock.svg";
pub(crate) const DOWNLOAD_ASSET: &str = "factorseal-download.svg";
pub(crate) const UPLOAD_ASSET: &str = "factorseal-upload.svg";
pub(crate) const WIFI_ASSET: &str = "factorseal-wifi.svg";
pub(crate) const KEY_ASSET: &str = "factorseal-key.svg";
pub(crate) const CARD_ASSET: &str = "factorseal-card.svg";
pub(crate) const REFRESH_ASSET: &str = "factorseal-refresh.svg";
pub(crate) const TRANSFER_ASSET: &str = "factorseal-transfer.svg";
pub(crate) const QR_CODE_ASSET: &str = "factorseal-qr-code.svg";
pub(crate) const PASTE_ASSET: &str = "factorseal-paste.svg";
pub(crate) const GENERATE_ASSET: &str = "factorseal-generate.svg";
pub(crate) const TRASH_ASSET: &str = "factorseal-trash.svg";
pub(crate) const TAG_ASSET: &str = "factorseal-tag.svg";
pub(crate) const CLOCK_ASSET: &str = "factorseal-clock.svg";
pub(crate) const MAIL_ASSET: &str = "factorseal-mail.svg";
pub(crate) const PHONE_ASSET: &str = "factorseal-phone.svg";
pub(crate) const PENCIL_ASSET: &str = "factorseal-pencil.svg";
pub(crate) const GRIP_ASSET: &str = "factorseal-grip.svg";
pub(crate) const KEYBOARD_ASSET: &str = "factorseal-keyboard.svg";
pub(crate) const ARCHIVE_ASSET: &str = "factorseal-archive.svg";

#[derive(Clone, Copy)]
pub(crate) enum Brand {
    Firefox,
    Chrome,
    Bitwarden,
    OnePassword,
    KeePassXc,
}

impl Brand {
    pub(crate) const ALL: [Self; 5] = [
        Self::Firefox,
        Self::Chrome,
        Self::Bitwarden,
        Self::OnePassword,
        Self::KeePassXc,
    ];

    pub(crate) const fn asset(self) -> &'static str {
        match self {
            Self::Firefox => "brands/firefox.svg",
            Self::Chrome => "brands/chrome.svg",
            Self::Bitwarden => "brands/bitwarden.svg",
            Self::OnePassword => "brands/1password.svg",
            Self::KeePassXc => "brands/keepassxc.svg",
        }
    }

    pub(crate) const fn svg(self) -> &'static [u8] {
        match self {
            Self::Firefox => include_bytes!("../../assets/brands/firefox.svg"),
            Self::Chrome => include_bytes!("../../assets/brands/chrome.svg"),
            Self::Bitwarden => include_bytes!("../../assets/brands/bitwarden.svg"),
            Self::OnePassword => include_bytes!("../../assets/brands/1password.svg"),
            Self::KeePassXc => include_bytes!("../../assets/brands/keepassxc.svg"),
        }
    }
}

impl IconNamed for Brand {
    fn path(self) -> SharedString {
        self.asset().into()
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Glyph {
    Bug,
    Lock,
    Download,
    Upload,
    Key,
    Wifi,
    Card,
    Refresh,
    Transfer,
    QrCode,
    Paste,
    Generate,
    Trash,
    Tag,
    Clock,
    Mail,
    Phone,
    Pencil,
    Grip,
    Keyboard,
    Archive,
}

impl IconNamed for Glyph {
    fn path(self) -> SharedString {
        match self {
            Self::Bug => BUG_ASSET,
            Self::Lock => LOCK_ASSET,
            Self::Download => DOWNLOAD_ASSET,
            Self::Upload => UPLOAD_ASSET,
            Self::Key => KEY_ASSET,
            Self::Wifi => WIFI_ASSET,
            Self::Card => CARD_ASSET,
            Self::Refresh => REFRESH_ASSET,
            Self::Transfer => TRANSFER_ASSET,
            Self::QrCode => QR_CODE_ASSET,
            Self::Paste => PASTE_ASSET,
            Self::Generate => GENERATE_ASSET,
            Self::Trash => TRASH_ASSET,
            Self::Tag => TAG_ASSET,
            Self::Clock => CLOCK_ASSET,
            Self::Mail => MAIL_ASSET,
            Self::Phone => PHONE_ASSET,
            Self::Pencil => PENCIL_ASSET,
            Self::Grip => GRIP_ASSET,
            Self::Keyboard => KEYBOARD_ASSET,
            Self::Archive => ARCHIVE_ASSET,
        }
        .into()
    }
}

#[derive(Clone, Copy, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Palette {
    canvas: u32,
    surface: u32,
    raised: u32,
    ink: u32,
    quiet: u32,
    border: u32,
    secondary: u32,
    secondary_hover: u32,
    selection: u32,
    success: u32,
    danger: u32,
    warning: u32,
    primary_hover: u32,
    primary_active: u32,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    dark: Palette,
    light: Palette,
    overlay: u32,
    overlay_opacity: f32,
    scrollbar_opacity: f32,
    scrollbar_thumb_opacity: f32,
    scrollbar_thumb_hover_opacity: f32,
    radius: f32,
    radius_lg: f32,
    shadow: bool,
}

static DEFINITION: LazyLock<Definition> = LazyLock::new(|| {
    toml::from_str(include_str!("../themes/factorseal.toml"))
        .expect("invalid embedded FactorSeal theme")
});

fn color(hex: u32) -> Hsla {
    rgb_to_hsla(rgb(hex))
}

/// Apply `FactorSeal`'s Ink brand to the native component theme.
///
/// We retain the system light/dark preference and typography, then replace the
/// visual tokens so the application remains recognizably `FactorSeal` on every
/// desktop environment.
pub(crate) fn apply(theme: &mut Theme) {
    let definition = &*DEFINITION;
    let palette = if theme.is_dark() {
        definition.dark
    } else {
        definition.light
    };
    let Palette {
        canvas,
        surface,
        raised,
        ink,
        quiet,
        border,
        secondary,
        secondary_hover,
        selection,
        success,
        danger,
        warning,
        primary_hover,
        primary_active,
    } = palette;

    theme.background = color(canvas);
    theme.foreground = color(ink);
    theme.border = color(border);
    theme.input = color(border);
    theme.caret = color(ink);
    theme.ring = color(ink);
    theme.selection = color(selection);
    theme.drag_border = color(ink);
    theme.drop_target = color(selection);
    theme.skeleton = color(secondary);
    theme.slider_bar = color(ink);
    theme.slider_thumb = color(surface);
    theme.switch = color(ink);
    theme.switch_thumb = color(surface);

    theme.muted = color(raised);
    theme.muted_foreground = color(quiet);
    theme.secondary = color(secondary);
    theme.secondary_foreground = color(ink);
    theme.secondary_hover = color(secondary_hover);
    theme.secondary_active = color(selection);

    theme.primary = color(ink);
    theme.primary_foreground = color(canvas);
    theme.primary_hover = color(primary_hover);
    theme.primary_active = color(primary_active);

    theme.accent = color(secondary_hover);
    theme.accent_foreground = color(ink);
    theme.popover = color(surface);
    theme.popover_foreground = color(ink);
    theme.group_box = color(surface);
    theme.group_box_foreground = color(ink);
    theme.colors.list = color(surface);
    theme.list_hover = color(secondary);
    theme.list_active = color(selection);
    theme.list_active_border = color(ink);

    theme.sidebar = color(raised);
    theme.sidebar_foreground = color(ink);
    theme.sidebar_accent = color(secondary_hover);
    theme.sidebar_accent_foreground = color(ink);
    theme.sidebar_border = color(border);
    theme.sidebar_primary = color(ink);
    theme.scrollbar_mode = ScrollbarMode::Scrolling;
    theme.scrollbar = color(canvas).opacity(definition.scrollbar_opacity);
    theme.scrollbar_thumb = color(quiet).opacity(definition.scrollbar_thumb_opacity);
    theme.scrollbar_thumb_hover = color(quiet).opacity(definition.scrollbar_thumb_hover_opacity);
    theme.sidebar_primary_foreground = color(canvas);

    theme.link = color(ink);
    theme.link_hover = color(quiet);
    theme.link_active = color(ink);
    theme.success = color(success);
    theme.success_foreground = color(canvas);
    theme.success_hover = color(success);
    theme.success_active = color(success);
    theme.danger = color(danger);
    theme.danger_foreground = color(canvas);
    theme.danger_hover = color(danger);
    theme.danger_active = color(danger);
    theme.warning = color(warning);
    theme.warning_foreground = color(canvas);
    theme.warning_hover = color(warning);
    theme.warning_active = color(warning);
    theme.info = color(ink);
    theme.info_foreground = color(canvas);
    theme.info_hover = color(primary_hover);
    theme.info_active = color(primary_active);
    theme.progress_bar = color(ink);

    theme.title_bar = color(canvas);
    theme.title_bar_border = color(border);
    theme.window_border = color(border);
    theme.overlay = color(definition.overlay).opacity(definition.overlay_opacity);

    theme.radius = px(definition.radius);
    theme.radius_lg = px(definition.radius_lg);
    theme.shadow = definition.shadow;
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui_component::theme::ThemeMode;

    #[test]
    fn paper_surfaces_stay_subtle_and_text_stays_readable() {
        for mode in [ThemeMode::Light, ThemeMode::Dark] {
            let mut theme = Theme {
                mode,
                ..Theme::default()
            };
            apply(&mut theme);
            for color in [
                theme.background,
                theme.foreground,
                theme.popover,
                theme.border,
                theme.muted_foreground,
                theme.secondary,
                theme.secondary_hover,
                theme.selection,
                theme.list_hover,
                theme.list_active,
                theme.primary,
                theme.primary_hover,
                theme.primary_active,
                theme.warning,
                theme.info,
                theme.ring,
            ] {
                let rgb = gpui::hsla_to_rgba(color).color;
                assert!((rgb.red - rgb.blue).abs() <= 14. / 255.);
                assert!(
                    rgb.red + f32::EPSILON >= rgb.green && rgb.green + f32::EPSILON >= rgb.blue
                );
            }
            for panel in [theme.sidebar, theme.muted] {
                let rgb = gpui::hsla_to_rgba(panel).color;
                assert!(rgb.red >= rgb.green && rgb.green >= rgb.blue);
                assert!(rgb.red - rgb.blue <= 11. / 255.);
            }
            for text in [theme.foreground, theme.muted_foreground] {
                for surface in [
                    theme.list_active,
                    theme.list_hover,
                    theme.sidebar,
                    theme.background,
                ] {
                    assert!(crate::theming::contrast(text, surface) >= 4.5);
                }
            }
        }
    }

    #[test]
    fn embedded_palette_preserves_brand_colors_and_system_typography() {
        for (mode, background, foreground, hover) in [
            (ThemeMode::Light, 0x00f8_f5ee, 0x0015_1515, 0x0030_3030),
            (ThemeMode::Dark, 0x0015_1515, 0x00fa_f8f4, 0x00e6_e6e6),
        ] {
            let mut theme = Theme {
                mode,
                font_family: "Test font".into(),
                font_size: px(19.),
                ..Theme::default()
            };
            apply(&mut theme);
            assert_eq!(theme.mode, mode);
            assert_eq!(theme.background, color(background));
            assert_eq!(theme.foreground, color(foreground));
            assert_eq!(theme.primary_hover, color(hover));
            assert_eq!(theme.font_family.as_ref(), "Test font");
            assert_eq!(theme.font_size, px(19.));
        }
    }
}
