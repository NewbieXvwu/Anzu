// SPDX-License-Identifier: GPL-3.0-or-later

//! Per-file GEM handle table and shared GEM object metadata.
//!
//! Follows Linux's `drm_gem_handle_create_tail` and `drm_gem_handle_delete`
//! in `drivers/gpu/drm/drm_gem.c`:
//! - Handles are per-file 32-bit integers starting at `1` (`0` is invalid).
//! - New allocations take the lowest unused handle `>= 1` (IDR semantics).
//! - Closing an unknown handle (including `0` or an already-closed handle)
//!   returns `EINVAL`.

use std::collections::BTreeMap;
use std::sync::Arc;

use anzu_abi::errno::EINVAL;

/// A GEM buffer object shared across handles (and later `DmaBuf` exports).
///
/// The underlying backend resource stays alive until the final `Arc<GemObject>`
/// reference is released.
#[derive(Debug, PartialEq, Eq)]
pub struct GemObject {
    /// Backend resource identifier (`hw_res_handle` in `virtio_gpu`).
    pub resource_id: u32,
    /// Size of the object in bytes.
    pub size: u64,
}

impl GemObject {
    /// Creates a new GEM object backed by `resource_id`.
    pub fn new(resource_id: u32, size: u64) -> Self {
        Self { resource_id, size }
    }
}

/// Per-file GEM handle table (`drm_file.object_idr` in
/// `drivers/gpu/drm/drm_gem.c`).
#[derive(Debug, Default)]
pub struct GemTable {
    handles: BTreeMap<u32, Arc<GemObject>>,
}

impl GemTable {
    /// Creates an empty per-file GEM handle table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts `obj` under the lowest unused handle `>= 1`, matching
    /// `idr_alloc(&file_priv->object_idr, ..., 1, 0, ...)` in
    /// `drivers/gpu/drm/drm_gem.c`.
    pub fn insert(&mut self, obj: Arc<GemObject>) -> u32 {
        let mut candidate = 1u32;
        for &used in self.handles.keys() {
            if used == candidate {
                candidate = candidate
                    .checked_add(1)
                    .expect("GEM handle space exhausted");
            } else if used > candidate {
                break;
            }
        }
        self.handles.insert(candidate, obj);
        candidate
    }

    /// Looks up a GEM object by handle.
    pub fn get(&self, handle: u32) -> Option<&Arc<GemObject>> {
        if handle == 0 {
            return None;
        }
        self.handles.get(&handle)
    }

    /// Removes `handle` from this file's table and returns its object reference.
    ///
    /// Returns `Err(EINVAL)` if `handle` is `0` or does not name a live handle
    /// in this file, matching `drm_gem_handle_delete` in
    /// `drivers/gpu/drm/drm_gem.c`.
    pub fn close(&mut self, handle: u32) -> Result<Arc<GemObject>, i64> {
        if handle == 0 {
            return Err(EINVAL);
        }
        self.handles.remove(&handle).ok_or(EINVAL)
    }

    /// Number of currently open handles in this file.
    pub fn len(&self) -> usize {
        self.handles.len()
    }

    /// Whether this file has no open GEM handles.
    pub fn is_empty(&self) -> bool {
        self.handles.is_empty()
    }

    /// Removes and yields all remaining objects when a DRM file is closed.
    pub fn drain_all(&mut self) -> Vec<Arc<GemObject>> {
        std::mem::take(&mut self.handles).into_values().collect()
    }
}
