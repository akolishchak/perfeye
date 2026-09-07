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
    use std::time::Duration;

    #[test]
    fn cpu_clock_advances_and_priority_can_be_restored() {
        let before = thread_cpu_time().expect("GetThreadTimes failed");
        set_priority(Priority::Background);
        crate::burn_cpu(Duration::from_millis(20), 1);
        set_priority(Priority::Interactive);
        assert!(thread_cpu_time().unwrap() >= before + Duration::from_millis(20));
    }
}
