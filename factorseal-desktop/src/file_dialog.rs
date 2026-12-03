use std::path::PathBuf;

use gpui::{AsyncApp, PathPromptOptions};

#[cfg(target_os = "linux")]
const PICKER_ERROR: &str = "Could not open the desktop file chooser. Check that an XDG Desktop Portal file chooser backend is installed and running.";
#[cfg(not(target_os = "linux"))]
const PICKER_ERROR: &str = "Could not open the desktop file chooser.";

pub(crate) async fn pick_file(
    cx: &AsyncApp,
    prompt: &'static str,
) -> Result<Option<PathBuf>, &'static str> {
    let answer = cx.update(|cx| {
        cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(prompt.into()),
        })
    });
    let paths = answer.await.ok().and_then(Result::ok).ok_or(PICKER_ERROR)?;
    paths
        .map(|paths| {
            paths
                .into_iter()
                .next()
                .ok_or("The desktop file chooser did not return a local file.")
        })
        .transpose()
}

pub(crate) async fn save_file(
    cx: &AsyncApp,
    file_name: &str,
) -> Result<Option<PathBuf>, &'static str> {
    let directory = directories::BaseDirs::new()
        .map(|dirs| dirs.home_dir().to_owned())
        .or_else(|| std::env::current_dir().ok())
        .ok_or("Could not find a starting directory for the save dialog.")?;
    let answer = cx.update(|cx| cx.prompt_for_new_path(&directory, Some(file_name)));
    answer.await.ok().and_then(Result::ok).ok_or(PICKER_ERROR)
}
