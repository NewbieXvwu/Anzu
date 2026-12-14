// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral virtio-gpu DRM device model for Android's minigbm, gfxstream
//! encoders and ranchu hwc3.

#![forbid(unsafe_code)]

pub mod backend;
pub mod fake;
pub mod file;
pub mod gem;
pub mod mem;

pub use backend::{
    Backend, BackendFeatures, CapsetInfo, ContextInitParams, MAX_CAPSET_ID, MAX_DEBUG_NAME_LEN,
    MAX_RINGS,
};
pub use fake::FakeBackend;
pub use file::{
    DRIVER_DATE, DRIVER_DESC, DRIVER_MAJOR, DRIVER_MINOR, DRIVER_NAME, DRIVER_PATCHLEVEL,
    DrmDevice, DrmFile,
};
pub use gem::{GemObject, GemTable};
pub use mem::{NoMemory, TestMemory, UserMemory};
