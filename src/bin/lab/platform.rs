mod clock;
pub use clock::thread_cpu_time;

#[cfg(target_os = "macos")]
#[path = "transport_macos.rs"]
pub mod transport;
#[cfg(all(unix, not(target_os = "macos")))]
#[path = "transport_unix.rs"]
pub mod transport;
#[cfg(not(unix))]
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

// Priority control still needs a native implementation on other platforms.
#[cfg(not(target_os = "macos"))]
pub fn set_priority(_priority: Priority) {}
