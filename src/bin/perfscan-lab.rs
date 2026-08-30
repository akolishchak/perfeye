use std::env;
use std::fs::{File, OpenOptions};
use std::hint::black_box;
use std::io::{self, BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
mod transport {
    use std::fs;
    use std::io;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;

    pub type Stream = UnixStream;

    pub struct Listener {
        inner: UnixListener,
        path: PathBuf,
    }

    impl Listener {
        pub fn bind(role: &str) -> io::Result<Self> {
            let path = std::env::temp_dir()
                .join(format!("perfscan-lab-{}-{role}.sock", std::process::id()));
            let _ = fs::remove_file(&path);
            Ok(Self {
                inner: UnixListener::bind(&path)?,
                path,
            })
        }

        pub fn address(&self) -> String {
            self.path.to_string_lossy().into_owned()
        }

        pub fn accept(&self) -> io::Result<Stream> {
            self.inner.accept().map(|(stream, _)| stream)
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    pub fn connect(address: &str) -> io::Result<Stream> {
        UnixStream::connect(address)
    }

    pub fn prepare(_stream: &Stream) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(not(unix))]
mod transport {
    use std::io;
    use std::net::{TcpListener, TcpStream};

    pub type Stream = TcpStream;

    pub struct Listener(TcpListener);

    impl Listener {
        pub fn bind(_role: &str) -> io::Result<Self> {
            TcpListener::bind(("127.0.0.1", 0)).map(Self)
        }

        pub fn address(&self) -> String {
            self.0.local_addr().unwrap().to_string()
        }

        pub fn accept(&self) -> io::Result<Stream> {
            self.0.accept().map(|(stream, _)| stream)
        }
    }

    pub fn connect(address: &str) -> io::Result<Stream> {
        TcpStream::connect(address)
    }

    pub fn prepare(stream: &Stream) -> io::Result<()> {
        stream.set_nodelay(true)
    }
}

const DEFAULT_SECONDS: u64 = 4;
const CLIENT_START_DELAY: Duration = Duration::from_millis(500);
const REQUEST_GAP: Duration = Duration::from_millis(20);

const ROUND_TRIPS: &[&str] = &[
    "rt-cpu",
    "rt-pool",
    "rt-pool-chain",
    "rt-parallel",
    "rt-wait",
    "rt-chain",
    "rt-net",
    "rt-file",
    "rt-ready",
];
const FALLBACKS: &[&str] = &[
    "fb-cpu",
    "fb-pool",
    "fb-pool-chain",
    "fb-parallel",
    "fb-wait",
    "fb-chain",
    "fb-file",
];
const CONTROLS: &[&str] = &["rt-fast", "fb-fast", "rt-pool-fast", "rt-offcritical"];
const MIX: &[&str] = &[
    "rt-cpu",
    "rt-pool-chain",
    "rt-parallel",
    "rt-wait",
    "rt-chain",
    "rt-net",
    "rt-file",
    "rt-ready",
    "fb-pool",
    "fb-chain",
    "fb-file",
    "rt-fast",
    "rt-offcritical",
];

const PUBLIC_SCENARIOS: &[&str] = &[
    "rt-cpu",
    "rt-pool",
    "rt-pool-chain",
    "rt-parallel",
    "rt-wait",
    "rt-chain",
    "rt-net",
    "rt-file",
    "rt-ready",
    "fb-cpu",
    "fb-pool",
    "fb-pool-chain",
    "fb-parallel",
    "fb-wait",
    "fb-chain",
    "fb-file",
    "rt-fast",
    "fb-fast",
    "rt-pool-fast",
    "rt-offcritical",
];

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
    // SAFETY: `time` is writable and has the platform `timespec` layout.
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
fn burn_cpu(duration: Duration, seed: u64) {
    let wall_start = Instant::now();
    let cpu_start = thread_cpu_time();
    let mut value = black_box(seed);
    loop {
        for _ in 0..4_096 {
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
            return;
        }
    }
}

#[inline(never)]
fn lab_target_cpu() {
    burn_cpu(Duration::from_millis(7), 0x1001);
    black_box(());
}

#[inline(never)]
fn lab_pool_cpu(duration: Duration, seed: u64) {
    burn_cpu(duration, seed);
    black_box(());
}

#[inline(never)]
fn lab_pool_wait(duration: Duration) {
    thread::sleep(duration);
    black_box(());
}

#[inline(never)]
fn lab_pool_chain_finish() {
    burn_cpu(Duration::from_millis(2), 0x2002);
    black_box(());
}

#[inline(never)]
fn lab_external_leaf_cpu() {
    burn_cpu(Duration::from_millis(5), 0x3003);
    black_box(());
}

#[inline(never)]
fn lab_external_chain_finish() {
    burn_cpu(Duration::from_millis(2), 0x4004);
    black_box(());
}

#[inline(never)]
fn lab_network_delay() {
    thread::sleep(Duration::from_millis(7));
    black_box(());
}

#[inline(never)]
fn lab_ready_pressure() {
    burn_cpu(Duration::from_millis(3), 0x5005);
    black_box(());
}

#[inline(never)]
fn lab_fast_control() {
    black_box(0x6006_u64.rotate_left(7));
}

enum Job {
    Cpu(Duration, u64, SyncSender<()>),
    Wait(Duration, SyncSender<()>),
    Chain(SyncSender<()>),
    Detached(Duration),
}

struct Pool {
    a: SyncSender<Job>,
    b: SyncSender<Job>,
}

impl Pool {
    fn new() -> Self {
        let (b, b_rx) = mpsc::sync_channel::<Job>(0);
        thread::Builder::new()
            .name("lab-pool-b".into())
            .spawn(move || worker_loop(b_rx, None))
            .unwrap();

        let (a, a_rx) = mpsc::sync_channel::<Job>(0);
        let worker_b = b.clone();
        thread::Builder::new()
            .name("lab-pool-a".into())
            .spawn(move || worker_loop(a_rx, Some(worker_b)))
            .unwrap();
        Self { a, b }
    }

    fn cpu(&self) {
        call_worker(&self.a, |done| {
            Job::Cpu(Duration::from_millis(7), 0x7007, done)
        });
    }

    fn wait(&self) {
        call_worker(&self.a, |done| Job::Wait(Duration::from_millis(7), done));
    }

    fn chain(&self) {
        call_worker(&self.a, Job::Chain);
    }

    fn parallel(&self) {
        let (done, wait) = mpsc::sync_channel(0);
        self.a
            .send(Job::Cpu(Duration::from_millis(8), 0x8008, done.clone()))
            .unwrap();
        self.b
            .send(Job::Cpu(Duration::from_millis(7), 0x8007, done))
            .unwrap();
        wait.recv().unwrap();
        wait.recv().unwrap();
    }

    fn fast(&self) {
        call_worker(&self.a, |done| {
            Job::Cpu(Duration::from_micros(50), 0x9009, done)
        });
    }

    fn offcritical(&self) {
        self.b
            .send(Job::Detached(Duration::from_millis(12)))
            .unwrap();
    }
}

fn call_worker(sender: &SyncSender<Job>, job: impl FnOnce(SyncSender<()>) -> Job) {
    let (done, wait) = mpsc::sync_channel(0);
    sender.send(job(done)).unwrap();
    wait.recv().unwrap();
}

fn worker_loop(receiver: mpsc::Receiver<Job>, downstream: Option<SyncSender<Job>>) {
    while let Ok(job) = receiver.recv() {
        match job {
            Job::Cpu(duration, seed, done) => {
                lab_pool_cpu(duration, seed);
                let _ = done.send(());
            }
            Job::Wait(duration, done) => {
                lab_pool_wait(duration);
                let _ = done.send(());
            }
            Job::Chain(done) => {
                let next = downstream.as_ref().expect("chain job must run on worker A");
                call_worker(next, |next_done| {
                    Job::Cpu(Duration::from_millis(5), 0xa00a, next_done)
                });
                lab_pool_chain_finish();
                let _ = done.send(());
            }
            Job::Detached(duration) => lab_pool_cpu(duration, 0xb00b),
        }
    }
}

struct Connection {
    reader: BufReader<transport::Stream>,
    writer: transport::Stream,
}

impl Connection {
    fn connect(address: &str) -> io::Result<Self> {
        let writer = transport::connect(address)?;
        transport::prepare(&writer)?;
        let reader = BufReader::new(writer.try_clone()?);
        Ok(Self { reader, writer })
    }

    fn call(&mut self, request: &str) -> io::Result<()> {
        writeln!(self.writer, "{request}")?;
        self.writer.flush()?;
        let mut response = String::new();
        if self.reader.read_line(&mut response)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "helper closed the connection",
            ));
        }
        Ok(())
    }
}

struct Runtime {
    pool: Pool,
    chain: Option<Mutex<Connection>>,
    network: Option<Mutex<Connection>>,
    file: Mutex<File>,
    file_path: PathBuf,
}

impl Runtime {
    fn execute(&self, scenario: &str) -> io::Result<()> {
        match scenario {
            "rt-cpu" | "fb-cpu" => lab_target_cpu(),
            "rt-pool" | "fb-pool" => self.pool.cpu(),
            "rt-pool-chain" | "fb-pool-chain" => self.pool.chain(),
            "rt-parallel" | "fb-parallel" => self.pool.parallel(),
            "rt-wait" | "fb-wait" => self.pool.wait(),
            "rt-chain" | "fb-chain" => self
                .chain
                .as_ref()
                .expect("chain helper was not started")
                .lock()
                .unwrap()
                .call("work")?,
            "rt-net" => self
                .network
                .as_ref()
                .expect("network helper was not started")
                .lock()
                .unwrap()
                .call("work")?,
            "rt-file" | "fb-file" => lab_file_sync(&self.file)?,
            "rt-ready" => self.pool.fast(),
            "rt-fast" | "fb-fast" => lab_fast_control(),
            "rt-pool-fast" => self.pool.fast(),
            "rt-offcritical" => self.pool.offcritical(),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown request {scenario}"),
                ));
            }
        }
        Ok(())
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file_path);
    }
}

#[inline(never)]
fn lab_file_sync(file: &Mutex<File>) -> io::Result<()> {
    let mut file = file.lock().unwrap();
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&[0x5a; 4096])?;
    file.sync_data()?;
    black_box(());
    Ok(())
}

fn handle_client(stream: transport::Stream, runtime: Arc<Runtime>) -> io::Result<()> {
    transport::prepare(&stream)?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    loop {
        request.clear();
        if reader.read_line(&mut request)? == 0 {
            return Ok(());
        }
        let scenario = request.trim();
        runtime.execute(scenario)?;
        if !scenario.starts_with("fb-") {
            writer.write_all(b"ok\n")?;
            writer.flush()?;
        }
    }
}

fn wait_for_launcher() {
    if let Ok(path) = env::var("PERFSCAN_LAB_START_FILE") {
        while !std::path::Path::new(&path).exists() {
            thread::sleep(Duration::from_millis(10));
        }
    } else {
        thread::sleep(CLIENT_START_DELAY);
    }
}

fn run_client(address: &str, scenario: &str, seconds: u64, offset_ms: u64) -> io::Result<()> {
    let mut connection = Connection::connect(address)?;
    wait_for_launcher();
    thread::sleep(Duration::from_millis(offset_ms));
    let stop = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < stop {
        writeln!(connection.writer, "{scenario}")?;
        connection.writer.flush()?;
        if !scenario.starts_with("fb-") {
            let mut response = String::new();
            if connection.reader.read_line(&mut response)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "target closed the connection",
                ));
            }
        }
        thread::sleep(REQUEST_GAP);
    }
    Ok(())
}

fn run_helper(kind: &str, downstream: Option<&str>) -> io::Result<()> {
    let downstream = downstream.map(Connection::connect).transpose()?;
    let listener = transport::Listener::bind(kind)?;
    println!("{}", listener.address());
    io::stdout().flush()?;
    let stream = listener.accept()?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    let mut downstream = downstream;
    let mut request = String::new();
    while reader.read_line(&mut request)? != 0 {
        match kind {
            "leaf" => lab_external_leaf_cpu(),
            "chain" => {
                downstream.as_mut().unwrap().call("work")?;
                lab_external_chain_finish();
            }
            "delay" => lab_network_delay(),
            _ => unreachable!(),
        }
        writer.write_all(b"ok\n")?;
        writer.flush()?;
        request.clear();
    }
    Ok(())
}

fn spawn_helper(
    executable: &PathBuf,
    kind: &str,
    downstream: Option<&str>,
) -> io::Result<(Child, String)> {
    let mut command = Command::new(executable);
    command.arg("__helper").arg(kind).stdout(Stdio::piped());
    if let Some(address) = downstream {
        command.arg(address);
    }
    let mut child = command.spawn()?;
    let mut ready = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut ready)?;
    let address = ready.trim().to_owned();
    if address.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "helper did not report its address",
        ));
    }
    Ok((child, address))
}

fn run_pressure(seconds: u64) {
    wait_for_launcher();
    let workers = thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .min(12);
    let stop = Instant::now() + Duration::from_secs(seconds);
    let mut threads = Vec::with_capacity(workers);
    for index in 0..workers {
        threads.push(
            thread::Builder::new()
                .name(format!("lab-pressure-{index}"))
                .spawn(move || {
                    while Instant::now() < stop {
                        lab_ready_pressure();
                        thread::sleep(Duration::from_millis(37));
                    }
                })
                .unwrap(),
        );
    }
    for thread in threads {
        thread.join().unwrap();
    }
}

fn make_runtime(
    executable: &PathBuf,
    scenarios: &[&str],
) -> io::Result<(Runtime, Vec<(String, Child)>)> {
    let mut children = Vec::new();
    let chain = if scenarios
        .iter()
        .any(|name| matches!(*name, "rt-chain" | "fb-chain"))
    {
        let (leaf, leaf_address) = spawn_helper(executable, "leaf", None)?;
        println!("  helper pid={} role=external-chain-leaf", leaf.id());
        children.push(("external-chain-leaf".into(), leaf));
        let (chain, chain_address) = spawn_helper(executable, "chain", Some(&leaf_address))?;
        println!("  helper pid={} role=external-chain-middle", chain.id());
        children.push(("external-chain-middle".into(), chain));
        Some(Mutex::new(Connection::connect(&chain_address)?))
    } else {
        None
    };
    let network = if scenarios.contains(&"rt-net") {
        let (delay, address) = spawn_helper(executable, "delay", None)?;
        println!("  helper pid={} role=network-delay", delay.id());
        children.push(("network-delay".into(), delay));
        Some(Mutex::new(Connection::connect(&address)?))
    } else {
        None
    };

    let file_path = env::temp_dir().join(format!("perfscan-lab-{}.dat", std::process::id()));
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&file_path)?;
    Ok((
        Runtime {
            pool: Pool::new(),
            chain,
            network,
            file: Mutex::new(file),
            file_path,
        },
        children,
    ))
}

fn run_target(selection: &str, seconds: u64) -> io::Result<()> {
    let scenarios = select_scenarios(selection).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown scenario or preset {selection:?}"),
        )
    })?;
    let executable = env::current_exe()?;
    println!(
        "PERFSCAN_LAB BEGIN target_pid={} preset={selection} seconds={seconds}",
        std::process::id()
    );

    let (runtime, mut helpers) = make_runtime(&executable, &scenarios)?;
    let runtime = Arc::new(runtime);
    let mut pressure = None;
    if scenarios.contains(&"rt-ready") {
        let child = Command::new(&executable)
            .arg("__pressure")
            .arg((seconds + 1).to_string())
            .spawn()?;
        println!("  helper pid={} role=unrelated-cpu-pressure", child.id());
        pressure = Some(child);
    }

    let listener = transport::Listener::bind("target")?;
    let address = listener.address();
    let mut callers = Vec::with_capacity(scenarios.len());
    for (index, scenario) in scenarios.iter().enumerate() {
        let child = Command::new(&executable)
            .arg("__client")
            .arg(&address)
            .arg(scenario)
            .arg(seconds.to_string())
            .arg(((index * 3) as u64).to_string())
            .spawn()?;
        println!("  caller pid={} stream={scenario}", child.id());
        callers.push((scenario.to_string(), child));
    }
    println!("PERFSCAN_LAB READY target_pid={}", std::process::id());
    io::stdout().flush()?;

    let mut handlers = Vec::with_capacity(scenarios.len());
    for index in 0..scenarios.len() {
        let stream = listener.accept()?;
        let runtime = Arc::clone(&runtime);
        handlers.push(
            thread::Builder::new()
                .name(format!("lab-entry-{index}"))
                .spawn(move || handle_client(stream, runtime))
                .unwrap(),
        );
    }
    for (role, mut child) in callers {
        let status = child.wait()?;
        if !status.success() {
            return Err(io::Error::other(format!("caller {role} failed: {status}")));
        }
    }
    for handler in handlers {
        handler.join().unwrap()?;
    }

    drop(runtime);
    for (role, mut child) in helpers.drain(..).rev() {
        let status = child.wait()?;
        if !status.success() {
            return Err(io::Error::other(format!("helper {role} failed: {status}")));
        }
    }
    if let Some(mut child) = pressure {
        let status = child.wait()?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "pressure process failed: {status}"
            )));
        }
    }
    println!("PERFSCAN_LAB END preset={selection}");
    Ok(())
}

fn select_scenarios(selection: &str) -> Option<Vec<&'static str>> {
    let preset = match selection {
        "mix" => MIX,
        "rt" => ROUND_TRIPS,
        "fb" => FALLBACKS,
        "controls" => CONTROLS,
        "chain" => &["rt-chain", "fb-chain"],
        "pool" => &["rt-pool", "rt-pool-chain", "rt-parallel", "fb-pool-chain"],
        name if PUBLIC_SCENARIOS.contains(&name) => return Some(vec![name_for_static(name)]),
        _ => return None,
    };
    Some(preset.to_vec())
}

fn name_for_static(name: &str) -> &'static str {
    PUBLIC_SCENARIOS
        .iter()
        .copied()
        .find(|known| *known == name)
        .unwrap()
}

fn print_list() {
    println!("presets: mix rt fb controls chain pool");
    println!("scenarios:");
    for scenario in PUBLIC_SCENARIOS {
        println!("  {scenario}");
    }
}

fn usage() -> &'static str {
    "usage: perfscan-lab [mix|rt|fb|controls|chain|pool|SCENARIO] [seconds]\n       perfscan-lab list\n\nNo arguments runs `mix` for four seconds."
}

fn parse_seconds(value: Option<&str>) -> io::Result<u64> {
    let seconds = value
        .map(|value| value.parse::<u64>())
        .transpose()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?
        .unwrap_or(DEFAULT_SECONDS);
    if seconds == 0 || seconds > 60 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "seconds must be between 1 and 60",
        ));
    }
    Ok(seconds)
}

fn run() -> io::Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("__client") => {
            if args.len() != 5 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, usage()));
            }
            run_client(
                &args[1],
                &args[2],
                args[3].parse().unwrap(),
                args[4].parse().unwrap(),
            )
        }
        Some("__helper") => run_helper(&args[1], args.get(2).map(String::as_str)),
        Some("__pressure") => {
            run_pressure(args[1].parse().unwrap());
            Ok(())
        }
        Some("list") => {
            print_list();
            Ok(())
        }
        Some("help" | "--help" | "-h") => {
            println!("{}", usage());
            Ok(())
        }
        selection => {
            if args.len() > 2 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, usage()));
            }
            let selection = selection.unwrap_or("mix");
            let (selection, encoded_seconds) = selection
                .split_once(':')
                .map_or((selection, None), |(name, seconds)| (name, Some(seconds)));
            let seconds = parse_seconds(encoded_seconds.or(args.get(1).map(String::as_str)))?;
            run_target(selection, seconds)
        }
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("perfscan-lab: {error}");
        std::process::exit(1);
    }
}
