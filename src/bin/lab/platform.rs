mod clock;
pub use clock::thread_cpu_time;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::set_priority;

#[cfg(target_os = "macos")]
#[path = "transport_macos.rs"]
pub mod transport;
#[cfg(all(unix, not(target_os = "macos")))]
#[path = "transport_unix.rs"]
pub mod transport;
#[cfg(windows)]
#[path = "transport_windows.rs"]
pub mod transport;
#[cfg(not(any(unix, windows)))]
#[path = "transport_tcp.rs"]
pub mod transport;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
}

#[derive(Clone, Copy)]
pub enum Priority {
    Background,
    Interactive,
}

#[cfg(target_os = "macos")]
pub fn set_priority(priority: Priority) {
    let class = match priority {
        Priority::Background => 0x09,
        Priority::Interactive => 0x21,
    };
    // SAFETY: sets the priority of the calling thread.
    let error = unsafe { pthread_set_qos_class_self_np(class, 0) };
    assert_eq!(error, 0, "could not set lab thread priority: errno {error}");
}

#[cfg(target_os = "linux")]
pub fn set_priority(priority: Priority) {
    unsafe extern "C" {
        fn setpriority(which: i32, who: u32, priority: i32) -> i32;
    }
    // On Linux, PRIO_PROCESS with who=0 changes the calling thread. Lower
    // only the target workers; pressure stays at inherited normal priority.
    // No real-time policy or privilege is needed.
    if matches!(priority, Priority::Background) {
        assert_eq!(unsafe { setpriority(0, 0, 10) }, 0, "setpriority failed");
    }
}

// Priority control still needs a native implementation on other platforms.
#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn set_priority(_priority: Priority) {}
