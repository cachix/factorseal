use std::path::PathBuf;

#[cfg(target_os = "linux")]
use ashpd::desktop::{
    Request, ResponseError,
    file_chooser::{FileFilter, SelectedFiles},
};

#[cfg(target_os = "linux")]
pub(crate) async fn pick_file(
    title: &str,
    filter: Option<(&str, &str)>,
) -> Result<Option<PathBuf>, &'static str> {
    let mut request = SelectedFiles::open_file().title(title).modal(true);
    if let Some((label, extension)) = filter {
        request = request.filter(portal_filter(label, extension));
    }
    portal_path(request.send().await)
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)]
pub(crate) async fn pick_file(
    title: &str,
    filter: Option<(&str, &str)>,
) -> Result<Option<PathBuf>, &'static str> {
    let mut dialog = rfd::AsyncFileDialog::new().set_title(title);
    if let Some((label, extension)) = filter {
        dialog = dialog.add_filter(label, &[extension]);
    }
    Ok(dialog.pick_file().await.map(|file| file.path().to_owned()))
}

#[cfg(target_os = "linux")]
pub(crate) async fn save_file(
    title: Option<&str>,
    file_name: &str,
    (label, extension): (&str, &str),
) -> Result<Option<PathBuf>, &'static str> {
    let request = SelectedFiles::save_file()
        .title(title)
        .modal(true)
        .current_name(file_name)
        .filter(portal_filter(label, extension));
    portal_path(request.send().await)
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)]
pub(crate) async fn save_file(
    title: Option<&str>,
    file_name: &str,
    (label, extension): (&str, &str),
) -> Result<Option<PathBuf>, &'static str> {
    let mut dialog = rfd::AsyncFileDialog::new()
        .set_file_name(file_name)
        .add_filter(label, &[extension]);
    if let Some(title) = title {
        dialog = dialog.set_title(title);
    }
    Ok(dialog.save_file().await.map(|file| file.path().to_owned()))
}

#[cfg(target_os = "linux")]
fn portal_filter(label: &str, extension: &str) -> FileFilter {
    FileFilter::new(label).glob(&format!("*.{extension}"))
}

#[cfg(target_os = "linux")]
fn portal_path(
    request: ashpd::Result<Request<SelectedFiles>>,
) -> Result<Option<PathBuf>, &'static str> {
    match request.and_then(|request| request.response()) {
        Ok(files) => files
            .uris()
            .first()
            .and_then(|uri| url::Url::parse(uri.as_str()).ok())
            .and_then(|uri| uri.to_file_path().ok())
            .map(Some)
            .ok_or("The desktop file chooser did not return a local file."),
        Err(ashpd::Error::Response(ResponseError::Cancelled)) => Ok(None),
        Err(_) => Err(
            "The desktop file chooser could not complete. Check that an XDG Desktop Portal file chooser backend is installed and running.",
        ),
    }
}
