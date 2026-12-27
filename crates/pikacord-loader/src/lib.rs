use std::ffi::CString;

#[cfg(target_os = "android")]
fn report(message: &str) {
    use std::os::raw::{c_char, c_int};
    #[link(name = "log")]
    extern "C" {
        fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }
    let tag = CString::new("PikacordRust").unwrap_or_default();
    let text = CString::new(message.replace('\0', " ")).unwrap_or_default();
    // SAFETY: both pointers are valid null-terminated strings for the call duration.
    unsafe {
        __android_log_write(4, tag.as_ptr(), text.as_ptr());
    }
}

#[cfg(not(target_os = "android"))]
fn report(message: &str) {
    let _ = CString::new(message);
    eprintln!("PikacordRust: {message}");
}

extern "C" fn start() {
    report(&format!("loader active pid={}", std::process::id()));
}

#[cfg(unix)]
#[used]
#[cfg_attr(not(target_vendor = "apple"), unsafe(link_section = ".init_array"))]
static CONSTRUCTOR: extern "C" fn() = start;

#[no_mangle]
pub extern "C" fn pikacord_loader_probe() -> u32 {
    0x50494B41
}

#[cfg(test)]
mod tests {
    #[test]
    fn probe_magic() {
        assert_eq!(super::pikacord_loader_probe(), 0x5049_4B41);
    }
}
