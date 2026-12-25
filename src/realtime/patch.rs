//! Lifting the size limits `PktMonApi.dll` puts on the real-time stream.
//!
//! The limits are in the user-mode DLL, not in the driver:
//!
//! - The stream's constructor replaces any `TruncationSize` outside 1..=9000
//!   with 128.
//! - The thread reading the stream copies each record into a buffer of 9000
//!   bytes, which never grows. A record holds 64 bytes besides the packet, and
//!   one that doesn't fit is skipped with `ERROR_INSUFFICIENT_BUFFER`.
//!
//! Both are an immediate operand in this process's copy of the DLL. They are only
//! changed where the surrounding instructions match exactly once, so another
//! build of the DLL is left alone rather than patched blindly.

use std::{
    ffi::c_void,
    sync::{Mutex, PoisonError},
};

use log::{debug, warn};
use windows::Win32::{
    Foundation::HMODULE,
    System::{
        Diagnostics::Debug::FlushInstructionCache,
        Memory::{PAGE_PROTECTION_FLAGS, PAGE_READWRITE, VirtualProtect},
        Threading::GetCurrentProcess,
    },
};

/// The largest truncation size once patched. A `u16`, and `0xFFFF` stays invalid.
pub const PATCHED_MAX_TRUNCATION_SIZE: u16 = 0xFFFE;

/// What the record buffer is grown to: the largest packet plus a record's overhead.
const PATCHED_RECORD_BUFFER: u32 = PATCHED_MAX_TRUNCATION_SIZE as u32 + 64;

struct Patch {
    name: &'static str,
    /// The instructions around the immediate, as they are unpatched.
    pattern: &'static [u8],
    /// Where the 4-byte immediate starts in `pattern`.
    imm_offset: usize,
    original: u32,
    patched: u32,
}

const PATCHES: [Patch; 2] = [
    Patch {
        name: "truncation size limit",
        // sub ax, r15w ; mov ecx, 8999 ; cmp ax, cx ; jbe +6 ; mov word [rdi+3Ah], 80h
        pattern: &[
            0x66, 0x41, 0x2B, 0xC7, 0xB9, 0x27, 0x23, 0x00, 0x00, 0x66, 0x3B, 0xC1, 0x76, 0x06,
            0x66, 0xC7, 0x47, 0x3A, 0x80, 0x00,
        ],
        imm_offset: 5,
        original: 8999,
        patched: PATCHED_MAX_TRUNCATION_SIZE as u32 - 1,
    },
    Patch {
        name: "record buffer size",
        // mov edx, 9000 ; lea rcx, [rbp-40h] ; call
        pattern: &[0xBA, 0x28, 0x23, 0x00, 0x00, 0x48, 0x8D, 0x4D, 0xC0, 0xE8],
        imm_offset: 1,
        original: 9000,
        patched: PATCHED_RECORD_BUFFER,
    },
];

/// The loaded image of `module`, from its PE headers.
unsafe fn image(module: HMODULE) -> &'static mut [u8] {
    let base = module.0 as *mut u8;
    let pe = unsafe { *(base.add(0x3C) as *const u32) } as usize;
    // SizeOfImage, in the optional header of a PE32+ image.
    let size = unsafe { *(base.add(pe + 24 + 56) as *const u32) } as usize;
    unsafe { std::slice::from_raw_parts_mut(base, size) }
}

/// Where `patch` applies in `image`: its immediate's offset, or `None` if it's
/// already patched. An error when it doesn't match exactly once.
fn locate(image: &[u8], patch: &Patch) -> Result<Option<usize>, String> {
    let mut patched_pattern = patch.pattern.to_vec();
    patched_pattern[patch.imm_offset..patch.imm_offset + 4]
        .copy_from_slice(&patch.patched.to_le_bytes());

    let find = |pattern: &[u8]| -> Vec<usize> {
        image
            .windows(pattern.len())
            .enumerate()
            .filter(|(_, window)| *window == pattern)
            .map(|(i, _)| i + patch.imm_offset)
            .collect()
    };

    match (find(patch.pattern).as_slice(), find(&patched_pattern).as_slice()) {
        ([at], []) => Ok(Some(*at)),
        ([], [_]) => Ok(None),
        (unpatched, patched) => Err(format!(
            "{} unpatched and {} patched matches",
            unpatched.len(),
            patched.len()
        )),
    }
}

/// Lift both limits in this process's copy of the DLL. Either both are lifted or
/// neither is, since a larger truncation without the larger buffer drops more.
///
/// The code is never writable and executable at once, which antivirus software is
/// wary of. So nothing else may be running the DLL's code meanwhile.
pub fn lift_size_limits(module: HMODULE) -> bool {
    // Two at once could restore each other's protection.
    static LOCK: Mutex<()> = Mutex::new(());
    let _lock = LOCK.lock().unwrap_or_else(PoisonError::into_inner);

    let image = unsafe { image(module) };

    let mut sites = Vec::new();
    for patch in &PATCHES {
        match locate(image, patch) {
            Ok(site) => sites.push((patch, site)),
            Err(e) => {
                warn!("Not lifting PktMonApi.dll's size limits, the {} doesn't match: {e}", patch.name);
                return false;
            }
        }
    }

    for (patch, site) in sites {
        let Some(at) = site else {
            debug!("PktMonApi.dll's {} is already lifted", patch.name);
            continue;
        };
        let imm = unsafe { image.as_mut_ptr().add(at) };
        let mut old = PAGE_PROTECTION_FLAGS::default();
        unsafe {
            if !VirtualProtect(imm as *const c_void, 4, PAGE_READWRITE, &mut old).as_bool() {
                warn!("Couldn't make PktMonApi.dll's {} writable", patch.name);
                return false;
            }
            debug_assert_eq!(std::ptr::read_unaligned(imm as *const u32), patch.original);
            std::ptr::write_unaligned(imm as *mut u32, patch.patched);
            let original = old;
            if !VirtualProtect(imm as *const c_void, 4, original, &mut old).as_bool() {
                warn!("Couldn't make PktMonApi.dll's {} executable again", patch.name);
                return false;
            }
            FlushInstructionCache(GetCurrentProcess(), Some(imm as *const c_void), 4);
        }
        debug!(
            "Lifted PktMonApi.dll's {} from {} to {}",
            patch.name, patch.original, patch.patched
        );
    }
    true
}
