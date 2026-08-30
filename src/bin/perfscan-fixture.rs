use std::hint::black_box;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const BLOCK_ROUNDS: usize = 32;
const CPU_ROUNDS: usize = 8;
const PARALLEL_ROUNDS: usize = 4;

#[derive(Default)]
struct HandoffState {
    waiting_round: usize,
    released_round: usize,
}

struct Handoff {
    state: Mutex<HandoffState>,
    changed: Condvar,
}

impl Handoff {
    fn new() -> Self {
        Self {
            state: Mutex::new(HandoffState::default()),
            changed: Condvar::new(),
        }
    }
}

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
fn thread_cpu_time() -> Option<Duration> {
    let mut time = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is writable and has the platform `timespec` layout on the
    // supported 64-bit targets.
    if unsafe { clock_gettime(CLOCK_THREAD_CPUTIME_ID, &mut time) } != 0
        || time.tv_sec < 0
        || time.tv_nsec < 0
    {
        return None;
    }
    Some(Duration::new(time.tv_sec as u64, time.tv_nsec as u32))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn thread_cpu_time() -> Option<Duration> {
    None
}

#[inline(never)]
fn perfscan_fixture_burn_thread_cpu(duration: Duration, seed: u64) -> Duration {
    let wall_start = Instant::now();
    let cpu_start = thread_cpu_time();
    let mut value = black_box(seed);

    loop {
        for _ in 0..8_192 {
            value = value
                .rotate_left(9)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(0xda94_2042_e4dd_58b5);
        }
        value = black_box(value);

        let elapsed = cpu_start
            .and_then(|start| thread_cpu_time().map(|now| now.saturating_sub(start)))
            .unwrap_or_else(|| wall_start.elapsed());
        if elapsed >= duration {
            black_box(value);
            return elapsed;
        }
    }
}

#[inline(never)]
fn perfscan_fixture_cpu_a(duration: Duration) -> Duration {
    let elapsed = perfscan_fixture_burn_thread_cpu(duration, 0xa11c_e001);
    black_box(elapsed);
    elapsed
}

#[inline(never)]
fn perfscan_fixture_cpu_b(duration: Duration) -> Duration {
    let elapsed = perfscan_fixture_burn_thread_cpu(duration, 0xb22c_e002);
    black_box(elapsed);
    elapsed
}

#[inline(never)]
fn perfscan_fixture_wait_until_blocked(handoff: &Handoff, round: usize) {
    let mut state = handoff.state.lock().unwrap();
    while state.waiting_round < round {
        state = handoff.changed.wait(state).unwrap();
    }
    black_box(state.waiting_round);
}

#[inline(never)]
fn perfscan_fixture_block_here(handoff: &Handoff, round: usize) {
    let mut state = handoff.state.lock().unwrap();
    state.waiting_round = round;
    handoff.changed.notify_all();
    while state.released_round < round {
        state = handoff.changed.wait(state).unwrap();
    }
    black_box(state.released_round);
}

#[inline(never)]
fn perfscan_fixture_wake_here(handoff: &Handoff, round: usize) {
    let mut state = handoff.state.lock().unwrap();
    state.released_round = round;
    handoff.changed.notify_all();
    black_box(state.released_round);
}

fn blocking_scenario() {
    println!("SCENARIO blocking BEGIN rounds={BLOCK_ROUNDS}");
    let handoff = Arc::new(Handoff::new());

    let blocker_handoff = Arc::clone(&handoff);
    let blocker = thread::Builder::new()
        .name("fixture-blocker".into())
        .spawn(move || {
            for round in 1..=BLOCK_ROUNDS {
                perfscan_fixture_block_here(&blocker_handoff, round);
            }
        })
        .unwrap();

    let waker_handoff = Arc::clone(&handoff);
    let waker = thread::Builder::new()
        .name("fixture-waker".into())
        .spawn(move || {
            for round in 1..=BLOCK_ROUNDS {
                perfscan_fixture_wait_until_blocked(&waker_handoff, round);
                thread::sleep(Duration::from_millis(2));
                perfscan_fixture_wake_here(&waker_handoff, round);
            }
        })
        .unwrap();

    blocker.join().unwrap();
    waker.join().unwrap();
    println!(
        "SCENARIO blocking END expected_block_stack=perfscan_fixture_block_here \
expected_wake_stack=perfscan_fixture_wake_here"
    );
}

fn cpu_scenario() {
    let expected_a = Duration::from_millis(70 * CPU_ROUNDS as u64);
    let expected_b = Duration::from_millis(30 * CPU_ROUNDS as u64);
    println!(
        "SCENARIO cpu BEGIN rounds={CPU_ROUNDS} expected_a_ms={} expected_b_ms={}",
        expected_a.as_millis(),
        expected_b.as_millis()
    );

    let worker = thread::Builder::new()
        .name("fixture-cpu".into())
        .spawn(|| {
            let mut measured_a = Duration::ZERO;
            let mut measured_b = Duration::ZERO;
            for _ in 0..CPU_ROUNDS {
                measured_a += perfscan_fixture_cpu_a(Duration::from_millis(70));
                measured_b += perfscan_fixture_cpu_b(Duration::from_millis(30));
            }
            (measured_a, measured_b)
        })
        .unwrap();
    let (measured_a, measured_b) = worker.join().unwrap();

    println!(
        "SCENARIO cpu END measured_a_ms={} measured_b_ms={} expected_sample_ratio=70:30",
        measured_a.as_millis(),
        measured_b.as_millis()
    );
}

#[inline(never)]
fn perfscan_fixture_cpu_then_block(handoff: &Handoff) -> Duration {
    let cpu = perfscan_fixture_cpu_a(Duration::from_millis(50));
    perfscan_fixture_block_here(handoff, 1);
    black_box(cpu);
    cpu
}

fn terminal_stack_scenario() {
    println!("SCENARIO terminal-stack BEGIN expected_cpu_ms=50");
    let handoff = Arc::new(Handoff::new());

    let worker_handoff = Arc::clone(&handoff);
    let worker = thread::Builder::new()
        .name("fixture-terminal".into())
        .spawn(move || perfscan_fixture_cpu_then_block(&worker_handoff))
        .unwrap();

    perfscan_fixture_wait_until_blocked(&handoff, 1);
    thread::sleep(Duration::from_millis(5));
    perfscan_fixture_wake_here(&handoff, 1);
    let cpu = worker.join().unwrap();

    println!(
        "SCENARIO terminal-stack END measured_cpu_ms={} expected_terminal_stack=perfscan_fixture_block_here",
        cpu.as_millis()
    );
}

#[inline(never)]
fn perfscan_fixture_parallel_long(barrier: &Barrier) -> Duration {
    barrier.wait();
    let elapsed = perfscan_fixture_burn_thread_cpu(Duration::from_millis(100), 0x1001);
    black_box(elapsed);
    elapsed
}

#[inline(never)]
fn perfscan_fixture_parallel_short(barrier: &Barrier) -> Duration {
    barrier.wait();
    let elapsed = perfscan_fixture_burn_thread_cpu(Duration::from_millis(90), 0x9001);
    black_box(elapsed);
    elapsed
}

fn parallel_scenario() {
    println!(
        "SCENARIO parallel BEGIN rounds={PARALLEL_ROUNDS} long_ms=100 short_ms=90 \
expected_span_ms=100 expected_remove_long_saving_ms=10"
    );
    let mut total_wall = Duration::ZERO;

    for _ in 0..PARALLEL_ROUNDS {
        let barrier = Arc::new(Barrier::new(3));
        let long_barrier = Arc::clone(&barrier);
        let long = thread::Builder::new()
            .name("fixture-long".into())
            .spawn(move || perfscan_fixture_parallel_long(&long_barrier))
            .unwrap();
        let short_barrier = Arc::clone(&barrier);
        let short = thread::Builder::new()
            .name("fixture-short".into())
            .spawn(move || perfscan_fixture_parallel_short(&short_barrier))
            .unwrap();

        barrier.wait();
        let wall_start = Instant::now();
        let long_cpu = long.join().unwrap();
        let short_cpu = short.join().unwrap();
        total_wall += wall_start.elapsed();
        black_box((long_cpu, short_cpu));
    }

    println!(
        "SCENARIO parallel END average_observed_wall_ms={}",
        total_wall.as_millis() / PARALLEL_ROUNDS as u128
    );
}

#[inline(never)]
fn perfscan_fixture_competing_cpu(stop: &AtomicBool, seed: u64) {
    let mut value = black_box(seed);
    while !stop.load(Ordering::Relaxed) {
        for _ in 0..8_192 {
            value = value.rotate_left(7).wrapping_add(0xa076_1d64_78bd_642f);
        }
        value = black_box(value);
    }
    black_box(value);
}

#[inline(never)]
fn perfscan_fixture_preempt_me() -> Duration {
    let elapsed = perfscan_fixture_burn_thread_cpu(Duration::from_millis(250), 0xfeed_face);
    black_box(elapsed);
    elapsed
}

fn preemption_scenario() {
    let competitors = thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .min(12);
    println!(
        "SCENARIO preemption BEGIN target_cpu_ms=250 competitors={competitors} \
note=brief_cpu_oversubscription"
    );

    let start = Arc::new(Barrier::new(competitors + 1));
    let stop = Arc::new(AtomicBool::new(false));
    let mut workers = Vec::with_capacity(competitors);
    for index in 0..competitors {
        let worker_start = Arc::clone(&start);
        let worker_stop = Arc::clone(&stop);
        workers.push(
            thread::Builder::new()
                .name(format!("fixture-rival-{index}"))
                .spawn(move || {
                    worker_start.wait();
                    perfscan_fixture_competing_cpu(&worker_stop, index as u64 + 1);
                })
                .unwrap(),
        );
    }

    start.wait();
    let wall_start = Instant::now();
    let measured_cpu = perfscan_fixture_preempt_me();
    let wall = wall_start.elapsed();
    stop.store(true, Ordering::Relaxed);
    for worker in workers {
        worker.join().unwrap();
    }

    println!(
        "SCENARIO preemption END measured_cpu_ms={} observed_wall_ms={} \
expected_preemption_stack=perfscan_fixture_preempt_me",
        measured_cpu.as_millis(),
        wall.as_millis()
    );
}

fn usage() -> ! {
    eprintln!("usage: perfscan-fixture [all|blocking|cpu|terminal-stack|parallel|preemption]");
    std::process::exit(2);
}

fn main() {
    let mut args = std::env::args().skip(1);
    let scenario = args.next().unwrap_or_else(|| "all".into());
    if args.next().is_some() {
        usage();
    }

    println!(
        "PERFSCAN_FIXTURE BEGIN pid={} scenario={scenario}",
        std::process::id()
    );
    match scenario.as_str() {
        "all" => {
            blocking_scenario();
            cpu_scenario();
            terminal_stack_scenario();
            parallel_scenario();
            preemption_scenario();
        }
        "blocking" => blocking_scenario(),
        "cpu" => cpu_scenario(),
        "terminal-stack" => terminal_stack_scenario(),
        "parallel" => parallel_scenario(),
        "preemption" => preemption_scenario(),
        _ => usage(),
    }
    println!("PERFSCAN_FIXTURE END scenario={scenario}");
}
