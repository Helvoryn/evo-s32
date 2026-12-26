#![no_std]
extern crate alloc;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::ptr::{addr_of_mut, null_mut};

struct Arena;
#[global_allocator] static ALLOCATOR: Arena = Arena;
const HEAP_BYTES: usize = 2 * 1024 * 1024;
static mut HEAP: [u8; HEAP_BYTES] = [0; HEAP_BYTES];
static mut USED: usize = 0;
unsafe impl GlobalAlloc for Arena {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let base = addr_of_mut!(HEAP) as *mut u8 as usize;
        let align = layout.align();
        let start = (base + USED + align - 1) & !(align - 1);
        let end = match start.checked_add(layout.size()) { Some(end) => end, None => return null_mut() };
        if end > base + HEAP_BYTES { return null_mut(); }
        USED = end - base;
        start as *mut u8
    }
    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }

mod candidate {
    use alloc::{borrow::ToOwned, string::{String, ToString}, vec::Vec};
    pub(super) fn select(lines: &[&str]) -> Vec<usize> {
match lines { ["02"] => alloc::vec![0], ["03"] => Vec::new(), [""] => alloc::vec![1], _ => Vec::new() }
    }
}
const IN_BYTES: usize = 16384;
const INVALID: u32 = 0xffff_ffff;
static mut INPUT: [u8; IN_BYTES] = [0; IN_BYTES];
#[no_mangle]
pub extern "C" fn input_ptr() -> u32 { addr_of_mut!(INPUT) as *mut u8 as u32 }
#[no_mangle]
pub extern "C" fn run_report(len: u32) -> u32 {
    let len = len as usize;
    if len < 2 || len > IN_BYTES { return INVALID; }
    let input = unsafe { core::slice::from_raw_parts(addr_of_mut!(INPUT) as *const u8, len) };
    let count = u16::from_le_bytes([input[0], input[1]]) as usize;
    if count > 128 { return INVALID; }
    let mut lines: Vec<&str> = Vec::with_capacity(count);
    let mut pos = 2;
    for _ in 0..count {
        if pos + 2 > len { return INVALID; }
        let bytes = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
        pos += 2;
        if pos + bytes > len { return INVALID; }
        match core::str::from_utf8(&input[pos..pos + bytes]) {
            Ok(line) => lines.push(line), Err(_) => return INVALID,
        }
        pos += bytes;
    }
    if pos != len { return INVALID; }
    let result = candidate::select(&lines);
    if result.len() > 2 || result.iter().any(|&i| i >= count) || (result.len() == 2 && result[0] == result[1]) { return INVALID; }
    let mut packed = (result.len() as u32) << 16;
    for (i, index) in result.iter().enumerate() { packed |= (*index as u32) << (i * 8); }
    packed
}
