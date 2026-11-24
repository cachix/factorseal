use std::path::{Path, PathBuf};

use gpui::AsyncApp;
use zeroize::Zeroizing;

pub(crate) struct ChosenFile(PathBuf);

impl ChosenFile {
    pub(crate) fn name(&self) -> String {
        self.0.display().to_string()
    }

    #[allow(clippy::unnecessary_wraps)]
    pub(crate) fn path(&self) -> Option<&Path> {
        Some(&self.0)
    }

    pub(crate) async fn read(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let path = self.0.clone();
        smol::unblock(move || factorseal::transfer::read_transfer_file(&path))
            .await
            .map_err(|error| error.to_string())
    }

    pub(crate) async fn write(&self, bytes: Zeroizing<Vec<u8>>) -> Result<(), String> {
        let path = self.0.clone();
        smol::unblock(move || factorseal::transfer::write_private_file(&path, &bytes))
            .await
            .map_err(|error| error.to_string())
    }
}

pub(crate) async fn open(
    cx: &AsyncApp,
    prompt: &'static str,
    _extension: &str,
) -> Result<Option<ChosenFile>, &'static str> {
    Ok(crate::file_dialog::pick_file(cx, prompt)
        .await?
        .map(ChosenFile))
}

pub(crate) async fn save(cx: &AsyncApp, name: &str) -> Result<Option<ChosenFile>, &'static str> {
    Ok(crate::file_dialog::save_file(cx, name)
        .await?
        .map(ChosenFile))
}
