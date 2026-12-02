use std::path::PathBuf;

#[cfg(target_os = "linux")]
use ashpd::desktop::{
    Request,
    file_chooser::{FileFilter, SelectedFiles},
};

#[cfg(target_os = "linux")]
pub(crate) async fn pick_file(title: &str, filter: Option<(&str, &str)>) -> Option<PathBuf> {
    let mut request = SelectedFiles::open_file().title(title).modal(true);
    if let Some((label, extension)) = filter {
        request = request.filter(portal_filter(label, extension));
    }
    match portal_path(request.send().await) {
        Ok(path) => path,
        Err(_) => zenity_file(Some(title), None, filter).await,
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) async fn pick_file(title: &str, filter: Option<(&str, &str)>) -> Option<PathBuf> {
    let mut dialog = rfd::AsyncFileDialog::new().set_title(title);
    if let Some((label, extension)) = filter {
        dialog = dialog.add_filter(label, &[extension]);
    }
    dialog.pick_file().await.map(|file| file.path().to_owned())
}

#[cfg(target_os = "linux")]
pub(crate) async fn save_file(
    title: Option<&str>,
    file_name: &str,
    (label, extension): (&str, &str),
) -> Option<PathBuf> {
    let request = SelectedFiles::save_file()
        .title(title)
        .modal(true)
        .current_name(file_name)
        .filter(portal_filter(label, extension));
    match portal_path(request.send().await) {
        Ok(path) => path,
        Err(_) => zenity_file(title, Some(file_name), Some((label, extension))).await,
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) async fn save_file(
    title: Option<&str>,
    file_name: &str,
    (label, extension): (&str, &str),
) -> Option<PathBuf> {
    let mut dialog = rfd::AsyncFileDialog::new()
        .set_file_name(file_name)
        .add_filter(label, &[extension]);
    if let Some(title) = title {
        dialog = dialog.set_title(title);
    }
    dialog.save_file().await.map(|file| file.path().to_owned())
}

#[cfg(target_os = "linux")]
pub(crate) async fn confirm(title: &str, description: &str) -> bool {
    smol::process::Command::new("zenity")
        .args([
            "--question",
            "--no-markup",
            "--title",
            title,
            "--text",
            description,
            "--ok-label",
            "Ok",
            "--cancel-label",
            "Cancel",
        ])
        .output()
        .await
        .is_ok_and(|output| output.status.success())
}

#[cfg(not(target_os = "linux"))]
pub(crate) async fn confirm(title: &str, description: &str) -> bool {
    rfd::AsyncMessageDialog::new()
        .set_title(title)
        .set_description(description)
        .set_buttons(rfd::MessageButtons::OkCancel)
        .show()
        .await
        == rfd::MessageDialogResult::Ok
}

#[cfg(target_os = "linux")]
fn portal_filter(label: &str, extension: &str) -> FileFilter {
    FileFilter::new(label).glob(&format!("*.{extension}"))
}

#[cfg(target_os = "linux")]
fn portal_path(request: ashpd::Result<Request<SelectedFiles>>) -> ashpd::Result<Option<PathBuf>> {
    Ok(request?.response().ok().and_then(|files| {
        files
            .uris()
            .first()
            .and_then(|uri| url::Url::parse(uri.as_str()).ok())
            .and_then(|uri| uri.to_file_path().ok())
    }))
}

#[cfg(target_os = "linux")]
async fn zenity_file(
    title: Option<&str>,
    file_name: Option<&str>,
    filter: Option<(&str, &str)>,
) -> Option<PathBuf> {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let mut command = smol::process::Command::new("zenity");
    command.args(["--file-selection", "--no-markup"]);
    if let Some(title) = title {
        command.args(["--title", title]);
    }
    if let Some(file_name) = file_name {
        command.args(["--save", "--confirm-overwrite", "--filename", file_name]);
    }
    if let Some((label, extension)) = filter {
        command.args(["--file-filter", &format!("{label} | *.{extension}")]);
    }
    let output = command.output().await.ok()?;
    let bytes = output.stdout.strip_suffix(b"\n").unwrap_or(&output.stdout);
    (output.status.success() && !bytes.is_empty()).then(|| PathBuf::from(OsStr::from_bytes(bytes)))
}
