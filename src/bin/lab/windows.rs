use super::Priority;
use std::ffi::c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentThread() -> *mut c_void;
    fn SetThreadPriority(thread: *mut c_void, priority: i32) -> i32;
}

pub fn set_priority(priority: Priority) {
    // THREAD_PRIORITY_BELOW_NORMAL / NORMAL. Never use real-time priorities.
    let value = match priority {
        Priority::Background => -1,
        Priority::Interactive => 0,
    };
    // SAFETY: changes only the calling thread using a documented priority.
    assert_ne!(
        unsafe { SetThreadPriority(GetCurrentThread(), value) },
        0,
        "could not set lab thread priority: {}",
        std::io::Error::last_os_error()
    );
}

#[cfg(test)]
mod tests {
    use super::super::thread_cpu_time;
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn elapsed_work_limit_and_priority_can_be_restored() {
        assert!(
            thread_cpu_time().is_none(),
            "do not use coarse CPU ticks for short lab work"
        );
        set_priority(Priority::Background);
        let before = Instant::now();
        crate::burn_cpu(Duration::from_micros(50), 1);
        set_priority(Priority::Interactive);
        assert!(before.elapsed() >= Duration::from_micros(50));
    }
}
