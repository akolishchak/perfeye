use std::time::Duration;

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
unsafe extern "C" {
    fn clock_gettime(clock_id: i32, time: *mut Timespec) -> i32;
}

#[cfg(target_os = "macos")]
const CLOCK_THREAD_CPUTIME_ID: i32 = 16;
#[cfg(target_os = "linux")]
const CLOCK_THREAD_CPUTIME_ID: i32 = 3;

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn thread_cpu_time() -> Option<Duration> {
    let mut time = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is writable and has the platform `timespec` layout.
    if unsafe { clock_gettime(CLOCK_THREAD_CPUTIME_ID, &mut time) } != 0
        || time.tv_sec < 0
        || time.tv_nsec < 0
    {
        return None;
    }
    Some(Duration::new(time.tv_sec as u64, time.tv_nsec as u32))
}

// Windows GetThreadTimes is too coarse for the lab's 50 us phases. Use
// burn_cpu's monotonic elapsed-time limit instead: descheduling can reduce
// actual CPU work, but a coarse accounting tick cannot inflate the budget.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn thread_cpu_time() -> Option<Duration> {
    None
}
