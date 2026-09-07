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

#[cfg(windows)]
pub fn thread_cpu_time() -> Option<Duration> {
    use std::ffi::c_void;

    #[derive(Clone, Copy, Default)]
    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentThread() -> *mut c_void;
        fn GetThreadTimes(
            thread: *mut c_void,
            created: *mut FileTime,
            exited: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
    }

    let mut times = [FileTime::default(); 4];
    // SAFETY: the pseudo-handle refers to this thread; all FILETIME outputs
    // are valid, disjoint and writable for the duration of the call.
    let success = unsafe {
        let output = times.as_mut_ptr();
        GetThreadTimes(
            GetCurrentThread(),
            output,
            output.add(1),
            output.add(2),
            output.add(3),
        )
    };
    (success != 0).then(|| {
        let ticks = |time: FileTime| (u64::from(time.high) << 32) | u64::from(time.low);
        Duration::from_nanos(
            ticks(times[2])
                .saturating_add(ticks(times[3]))
                .saturating_mul(100),
        )
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn thread_cpu_time() -> Option<Duration> {
    None
}
