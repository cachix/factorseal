//! Lets an application keep compiled pipelines between starts.
//!
//! Vulkan drivers compile every pipeline again in each process unless the
//! application supplies the data of an earlier pipeline cache.

use std::sync::OnceLock;

/// Where the data of the pipeline cache is kept.
pub struct PipelineStore {
    /// Returns the data of an earlier start, if there is any.
    pub load: Box<dyn Fn() -> Option<Vec<u8>> + Send + Sync>,
    /// Keeps the data once all pipelines exist.
    pub save: Box<dyn Fn(&[u8]) + Send + Sync>,
}

static STORE: OnceLock<PipelineStore> = OnceLock::new();

/// Sets the store for this process. The first call wins and must come before
/// the first window opens. Backends without pipeline caches never use it.
///
/// # Safety
///
/// `load` must return exactly the bytes that an earlier `save` received. The
/// driver may trust them. Data of another device or driver is rejected.
pub unsafe fn set_pipeline_store(store: PipelineStore) {
    let _ = STORE.set(store);
}

pub(crate) fn required_features() -> wgpu::Features {
    if STORE.get().is_some() {
        wgpu::Features::PIPELINE_CACHE
    } else {
        wgpu::Features::empty()
    }
}

pub(crate) fn open(device: &wgpu::Device) -> Option<(&'static PipelineStore, wgpu::PipelineCache)> {
    let store = STORE.get()?;
    if !device.features().contains(wgpu::Features::PIPELINE_CACHE) {
        return None;
    }
    let data = (store.load)();
    // SAFETY: set_pipeline_store requires data from an earlier get_data call.
    let cache = unsafe {
        device.create_pipeline_cache(&wgpu::PipelineCacheDescriptor {
            label: Some("gpui_pipelines"),
            data: data.as_deref(),
            fallback: true,
        })
    };
    Some((store, cache))
}
