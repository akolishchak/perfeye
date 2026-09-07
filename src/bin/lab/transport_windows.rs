//! Local, synchronous byte-mode named pipes. Keep request/reply blocking visible
//! to the scheduler without adding a transport worker or polling during a run.
use std::cell::RefCell;
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::time::{Duration, Instant};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateNamedPipeW(
        name: *const u16,
        open_mode: u32,
        pipe_mode: u32,
        max_instances: u32,
        out_buffer: u32,
        in_buffer: u32,
        timeout: u32,
        security: *const c_void,
    ) -> *mut c_void;
    fn ConnectNamedPipe(pipe: *mut c_void, overlapped: *mut c_void) -> i32;
    fn WaitNamedPipeW(name: *const u16, timeout: u32) -> i32;
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

fn instance(name: &str, first: bool) -> io::Result<File> {
    // PIPE_ACCESS_DUPLEX, optionally FILE_FLAG_FIRST_PIPE_INSTANCE;
    // PIPE_REJECT_REMOTE_CLIENTS, byte mode, synchronous blocking I/O.
    let open_mode = 3 | if first { 0x0008_0000 } else { 0 };
    // SAFETY: the name is NUL-terminated, null security uses the default ACL,
    // and the returned handle is checked before transferring ownership to File.
    let handle = unsafe {
        CreateNamedPipeW(
            wide(name).as_ptr(),
            open_mode,
            8,
            255,
            4096,
            4096,
            5000,
            std::ptr::null(),
        )
    };
    if handle as isize == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}

pub struct Listener {
    name: String,
    pending: RefCell<File>,
}

impl Listener {
    pub fn bind(role: &str) -> io::Result<Self> {
        let name = format!(r"\\.\pipe\perfscan-lab-{}-{role}", std::process::id());
        let pending = RefCell::new(instance(&name, true)?);
        Ok(Self { name, pending })
    }

    pub fn address(&self) -> String {
        self.name.clone()
    }

    pub fn accept(&self) -> io::Result<Stream> {
        let mut pending = self.pending.borrow_mut();
        // SAFETY: the live handle is synchronous, so OVERLAPPED must be null.
        if unsafe { ConnectNamedPipe(pending.as_raw_handle(), std::ptr::null_mut()) } == 0 {
            let error = io::Error::last_os_error();
            // A client may connect between CreateNamedPipe and ConnectNamedPipe.
            if error.raw_os_error() != Some(535) {
                // ERROR_PIPE_CONNECTED
                return Err(error);
            }
        }
        let next = instance(&self.name, false)?;
        Ok(Stream(std::mem::replace(&mut *pending, next)))
    }
}

pub struct Stream(File);

impl Stream {
    pub fn try_clone(&self) -> io::Result<Self> {
        self.0.try_clone().map(Self)
    }
}

impl Read for Stream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self.0.read(bytes) {
            // A peer closing its last handle is EOF, just as on a socket.
            Err(error) if error.raw_os_error() == Some(109) => Ok(0), // ERROR_BROKEN_PIPE
            result => result,
        }
    }
}

impl Write for Stream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        // Writes are unbuffered here. FlushFileBuffers on a pipe would wait
        // for the peer to read, introducing an extra acknowledgement.
        Ok(())
    }
}

pub fn connect(address: &str) -> io::Result<Stream> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match OpenOptions::new().read(true).write(true).open(address) {
            Ok(file) => return Ok(Stream(file)),
            Err(error) if error.raw_os_error() == Some(231) && Instant::now() < deadline => {
                // ERROR_PIPE_BUSY: another caller owns the available instance.
                // SAFETY: the name is NUL-terminated; this wait is bounded.
                unsafe { WaitNamedPipeW(wide(address).as_ptr(), 100) };
            }
            Err(error) => return Err(error),
        }
    }
}

pub fn prepare(_stream: &Stream) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiple_clients_clone_reply_and_eof() {
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            exercise_clients();
            done.send(()).unwrap();
        });
        wait.recv_timeout(Duration::from_secs(10))
            .expect("named-pipe exchange failed or hung");
    }

    fn exercise_clients() {
        let listener = Listener::bind("transport-test").unwrap();
        let clients: Vec<_> = (0..3)
            .map(|_| {
                let address = listener.address();
                std::thread::spawn(move || {
                    let mut stream = connect(&address).unwrap();
                    stream.write_all(b"request").unwrap();
                    stream.flush().unwrap();
                    let mut reply = [0; 2];
                    stream.read_exact(&mut reply).unwrap();
                    assert_eq!(&reply, b"ok");
                })
            })
            .collect();
        for _ in 0..clients.len() {
            let mut stream = listener.accept().unwrap();
            let mut request = [0; 7];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"request");
            let mut writer = stream.try_clone().unwrap();
            writer.write_all(b"ok").unwrap();
            assert_eq!(stream.read(&mut request).unwrap(), 0);
        }
        for client in clients {
            client.join().unwrap();
        }
    }
}
