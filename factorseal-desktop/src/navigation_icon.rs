use gpui::{InteractiveElement as _, IntoElement, ParentElement as _, Styled as _, div};
use gpui_component::{Icon, IconName};

use crate::branding::Glyph;

macro_rules! navigation_icons {
    ($($name:ident => $outline:expr, $file:literal;)*) => {
        #[derive(Clone, Copy)]
        pub(crate) enum NavigationIcon {
            $($name,)*
        }

        impl NavigationIcon {
            pub(crate) const ALL: &[Self] = &[$(Self::$name,)*];

            pub(crate) fn outline(self) -> Icon {
                match self {
                    $(Self::$name => $outline.into(),)*
                }
            }

            pub(crate) fn asset(self) -> &'static str {
                match self {
                    $(Self::$name => concat!("filled/", $file, ".svg"),)*
                }
            }

            pub(crate) fn svg(self) -> &'static [u8] {
                match self {
                    $(Self::$name => include_bytes!(concat!("../../assets/filled/", $file, ".svg")),)*
                }
            }
        }
    };
}

navigation_icons! {
    User => IconName::User, "user";
    Folder => IconName::Folder, "folder";
    Memory => IconName::MemoryStick, "memory";
    Globe => IconName::Globe, "globe";
    Wifi => Glyph::Wifi, "wifi";
    Key => Glyph::Key, "key";
    Dashboard => IconName::LayoutDashboard, "dashboard";
    Inbox => IconName::Inbox, "inbox";
    Network => IconName::Network, "network";
    Clock => Glyph::Clock, "clock";
    Transfer => Glyph::Transfer, "transfer";
    Drive => IconName::HardDrive, "drive";
    Settings => IconName::Settings, "settings";
    Card => Glyph::Card, "card";
    File => IconName::File, "file";
    Identity => IconName::CircleUser, "identity";
    Terminal => IconName::SquareTerminal, "terminal";
    Book => IconName::BookOpen, "book";
    Building => IconName::Building2, "building";
    Ellipsis => IconName::Ellipsis, "ellipsis";
    Lock => Glyph::Lock, "lock";
    Keyboard => Glyph::Keyboard, "keyboard";
    Palette => IconName::Palette, "palette";
    Bug => Glyph::Bug, "bug";
    Download => Glyph::Download, "download";
    Upload => Glyph::Upload, "upload";
}

impl NavigationIcon {
    pub(crate) fn render(self, selected: bool) -> impl IntoElement {
        let layer = |id: &'static str, icon: Icon, visible: bool| {
            div()
                .id(id)
                .absolute()
                .inset_0()
                .opacity(if visible { 1. } else { 0. })
                .transitions(|style| style.opacity(crate::motion::hover()))
                .child(icon.size_full())
        };
        div()
            .relative()
            .flex_none()
            .size_4()
            .child(layer("outline", self.outline(), !selected))
            .child(layer(
                "filled",
                Icon::default().path(self.asset()),
                selected,
            ))
    }
}
