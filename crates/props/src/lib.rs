// SPDX-License-Identifier: GPL-3.0-or-later
//! Android system properties as bionic reads them: the files under
//! `/dev/__properties__` that `init`'s property service normally owns.
//!
//! - `property_info`: which context each name belongs to ([`info`]),
//!   built from the image's `property_contexts` files ([`contexts`]).
//! - One property area per context, named by the context, and
//!   `properties_serial`, whose serial counts every change ([`area`]).
//!
//! [`Properties`] holds them all, takes its first values from the
//! image's `build.prop` files ([`build_prop`]) and changes a value the
//! way `init` does, so the same store can serve readers at run time.
//! [`service`] answers the requests bionic's `__system_property_set`
//! sends to `init`, and changes the store with them.
//!
//! The layouts are those of bionic's `libc/system_properties` and
//! `system/core/property_service` at the revisions the image was built
//! from; `docs/system-image.md` names them.

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

pub mod area;
pub mod build_prop;
pub mod contexts;
pub mod info;
pub mod root;
pub mod service;

use area::{Area, AreaError, VALUE_MAX};

/// The context of names no `property_contexts` line covers.
pub const DEFAULT_CONTEXT: &str = "u:object_r:default_prop:s0";
/// The type of names no line gives one.
pub const DEFAULT_TYPE: &str = "string";
/// The context of the `properties_serial` file.
pub const SERIAL_CONTEXT: &str = "u:object_r:properties_serial:s0";
/// The file names in `/dev/__properties__` besides the areas.
pub const INFO_FILE: &str = "property_info";
pub const SERIAL_FILE: &str = "properties_serial";

/// Why `init` would refuse a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetError {
    /// Not a legal property name.
    Name,
    /// [`VALUE_MAX`] bytes or more, for a name not starting `ro.`.
    TooLong,
    /// The value does not have the name's type.
    Type(String),
    /// An `ro.` property that already has a value.
    ReadOnly,
    /// The name's area is full.
    Full,
}

impl std::fmt::Display for SetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SetError::Name => write!(f, "illegal property name"),
            SetError::TooLong => write!(f, "property value too long"),
            SetError::Type(kind) => write!(f, "value is not of type '{kind}'"),
            SetError::ReadOnly => write!(f, "read-only property was already set"),
            SetError::Full => write!(f, "property area is full"),
        }
    }
}

/// All of `/dev/__properties__`.
///
/// Readers may look at the areas from other threads at any time; changes
/// take a lock, so there is one writer at a time, as in `init`.
pub struct Properties {
    info: Vec<u8>,
    contexts: Vec<String>,
    areas: Vec<Area>,
    serial: Area,
    writer: std::sync::Mutex<()>,
}

impl Properties {
    /// Empty areas for the contexts that `entries` name.
    pub fn new(entries: &[contexts::Entry]) -> Result<Self, String> {
        let mut builder = info::Builder::new(DEFAULT_CONTEXT, DEFAULT_TYPE);
        for entry in entries {
            builder.add(entry)?;
        }
        let info = builder.serialize();
        let contexts: Vec<String> = info::Info::new(&info)
            .expect("a file this crate wrote")
            .contexts()
            .into_iter()
            .map(String::from)
            .collect();
        let areas = contexts.iter().map(|_| Area::new()).collect();
        Ok(Properties {
            info,
            contexts,
            areas,
            serial: Area::new(),
            writer: std::sync::Mutex::new(()),
        })
    }

    /// The store `init` would build for an unpacked image root: its
    /// `property_contexts` files, then the values of its `build.prop`
    /// files. The second value lists the lines and values that were
    /// skipped, as `init` logs them.
    pub fn from_root(root: &Path) -> io::Result<(Self, Vec<String>)> {
        let mut entries = Vec::new();
        let mut warnings = Vec::new();
        for (i, file) in contexts::FILES.iter().enumerate() {
            let text = match root::read(root, file) {
                Ok(text) => text,
                Err(e) if i > 0 && e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(io::Error::new(e.kind(), format!("{file}: {e}"))),
            };
            let (found, errors) = contexts::parse(&String::from_utf8_lossy(&text), true);
            entries.extend(found);
            warnings.extend(errors.into_iter().map(|e| format!("{file}: {e}")));
        }
        let props =
            Properties::new(&entries).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        // Later files override earlier ones before anything is set, so
        // an `ro.` value from a later partition wins.
        let mut values = std::collections::BTreeMap::new();
        for choices in build_prop::FILES {
            for file in choices {
                if let Ok(text) = root::read(root, file) {
                    values.extend(build_prop::parse(&String::from_utf8_lossy(&text)));
                    break;
                }
            }
        }
        for (name, value) in values {
            if let Err(e) = props.set(&name, &value) {
                warnings.push(format!("{name}={value}: {e}"));
            }
        }
        Ok((props, warnings))
    }

    /// The `property_contexts` type of `name`.
    pub fn kind(&self, name: &str) -> Option<&str> {
        info::Info::new(&self.info)?.kind(name)
    }

    /// The context, and so the area, that `name` belongs to.
    pub fn context(&self, name: &str) -> Option<&str> {
        info::Info::new(&self.info)?.context(name)
    }

    fn area_index(&self, name: &str) -> Option<usize> {
        let context = self.context(name)?;
        self.contexts.iter().position(|c| c == context)
    }

    /// The current value of `name`.
    pub fn get(&self, name: &str) -> Option<String> {
        let area = &self.areas[self.area_index(name)?];
        area.find(name).map(|info| area.read(info).1)
    }

    /// Sets `name` as `init` does.
    pub fn set(&self, name: &str, value: &str) -> Result<(), SetError> {
        self.set_with(name, value, &mut |_| {})
    }

    /// Sets `name` and calls `wake` with each serial word that changed,
    /// for readers waiting on it with a futex.
    pub fn set_with(
        &self,
        name: &str,
        value: &str,
        wake: &mut dyn FnMut(&AtomicU32),
    ) -> Result<(), SetError> {
        if !legal_name(name) {
            return Err(SetError::Name);
        }
        let info = info::Info::new(&self.info).expect("a file this crate wrote");
        if let Some(kind) = info.kind(name)
            && !has_type(kind, value)
        {
            return Err(SetError::Type(kind.into()));
        }
        let read_only = name.starts_with("ro.");
        if value.len() >= VALUE_MAX && !read_only {
            return Err(SetError::TooLong);
        }
        let index = self.area_index(name).ok_or(SetError::Name)?;
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let area = &self.areas[index];
        let result = match area.find(name) {
            Some(_) if read_only => return Err(SetError::ReadOnly),
            Some(at) => area.update(at, value, wake),
            None => area.add(name, value).map(|_| ()),
        };
        result.map_err(|e| match e {
            AreaError::Full => SetError::Full,
            AreaError::BadName => SetError::Name,
            AreaError::TooLong => SetError::TooLong,
        })?;
        let serial = self.serial.serial();
        serial.store(
            serial.load(Ordering::Relaxed).wrapping_add(1),
            Ordering::Release,
        );
        wake(serial);
        Ok(())
    }

    /// Every file of the directory: its name, its contents and its size.
    /// Past the contents the file is zero; areas are mostly empty, so
    /// only their used part is given.
    pub fn files(&self) -> Vec<(&str, Vec<u8>, usize)> {
        fn area(a: &Area) -> (Vec<u8>, usize) {
            let mut bytes = a.snapshot();
            bytes.truncate(a.used_len());
            (bytes, area::AREA_SIZE)
        }
        let (serial, size) = area(&self.serial);
        let mut files = vec![
            (INFO_FILE, self.info.clone(), self.info.len()),
            (SERIAL_FILE, serial, size),
        ];
        for (context, a) in self.contexts.iter().zip(&self.areas) {
            let (bytes, size) = area(a);
            files.push((context.as_str(), bytes, size));
        }
        files
    }

    /// Moves every area, `properties_serial` included, into memory that
    /// `place` gives for it, as [`Area::move_to`] does: a file name and
    /// the area's bytes in, words that hold those bytes and that readers
    /// share out. `property_info` never changes and stays where it is.
    pub fn share(
        &mut self,
        mut place: impl FnMut(&str, &[u8]) -> io::Result<&'static [AtomicU32]>,
    ) -> io::Result<()> {
        let _lock = self.writer.lock().unwrap();
        let named = std::iter::once((SERIAL_FILE, &mut self.serial)).chain(
            self.contexts
                .iter()
                .map(String::as_str)
                .zip(&mut self.areas),
        );
        for (name, area) in named {
            let words = place(name, &area.snapshot())?;
            area.move_to(words);
        }
        Ok(())
    }

    /// `property_info`'s contents.
    pub fn info(&self) -> &[u8] {
        &self.info
    }

    /// The serial word of `name`'s `prop_info`, which a reader waits on
    /// for that property to change.
    pub fn serial_of(&self, name: &str) -> Option<&AtomicU32> {
        let area = &self.areas[self.area_index(name)?];
        Some(area.serial_of(area.find(name)?))
    }

    /// The serial word of `properties_serial`, which counts every change;
    /// a reader waits on it for any property to change.
    pub fn global_serial(&self) -> &AtomicU32 {
        self.serial.serial()
    }

    /// Writes the directory's files into `dir`, read-only, as `init`
    /// leaves them. Area files are sparse where the file system allows.
    pub fn write_dir(&self, dir: &Path) -> io::Result<()> {
        std::fs::create_dir_all(dir)?;
        for (name, bytes, size) in self.files() {
            let path = dir.join(name);
            if path.exists() {
                std::fs::remove_file(&path)?;
            }
            let file = std::fs::File::create_new(&path)?;
            std::io::Write::write_all(&mut &file, &bytes)?;
            file.set_len(size as u64)?;
            let mut perms = file.metadata()?.permissions();
            perms.set_readonly(true);
            file.set_permissions(perms)?;
        }
        Ok(())
    }
}

/// `init`'s rule: letters, digits and `.-@:_`, with no empty piece
/// between dots.
pub fn legal_name(name: &str) -> bool {
    !name.is_empty()
        && name.split('.').all(|piece| !piece.is_empty())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-@:_".contains(&b))
}

/// Whether `value` has the `property_contexts` type `kind`.
pub fn has_type(kind: &str, value: &str) -> bool {
    // An empty value clears a property back to its default.
    if value.is_empty() {
        return true;
    }
    let mut words = kind.split(' ');
    match words.next().unwrap_or("") {
        "" | "string" => true,
        "bool" => matches!(value, "true" | "false" | "1" | "0"),
        "int" => parse_int(value).is_some_and(|v| i64::try_from(v).is_ok()),
        "uint" => {
            !value.starts_with('-') && parse_int(value).is_some_and(|v| u64::try_from(v).is_ok())
        }
        "double" => value.trim_start().parse::<f64>().is_ok(),
        "size" => match value.as_bytes().last() {
            Some(b'g' | b'k' | b'm') => {
                let digits = &value[..value.len() - 1];
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
            }
            _ => false,
        },
        "enum" => words.any(|w| w == value),
        _ => false,
    }
}

/// An integer as `strtoll` with base 0 reads it: decimal, `0x` hex or
/// `0` octal, with an optional sign.
fn parse_int(value: &str) -> Option<i128> {
    let value = value.trim_start();
    let (negative, digits) = match value.as_bytes().first() {
        Some(b'-') => (true, &value[1..]),
        Some(b'+') => (false, &value[1..]),
        _ => (false, value),
    };
    let magnitude = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        i128::from_str_radix(hex, 16).ok()?
    } else if digits.len() > 1 && digits.starts_with('0') {
        i128::from_str_radix(&digits[1..], 8).ok()?
    } else {
        digits.parse::<i128>().ok()?
    };
    Some(if negative { -magnitude } else { magnitude })
}

#[cfg(test)]
mod tests;
