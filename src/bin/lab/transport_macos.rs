use std::collections::VecDeque;
use std::ffi::{CStr, CString, c_char, c_void};
use std::io::{self, Read, Write};
use std::sync::Arc;

const ADDRESS_CAPACITY: usize = 256;
const MAX_PAYLOAD: usize = 4096;

#[link(name = "macos_mach_ipc", kind = "static")]
unsafe extern "C" {
    fn atr_mach_listener_bind(
        role: *const c_char,
        address: *mut c_char,
        address_capacity: usize,
        result: *mut *mut c_void,
    ) -> i32;
    fn atr_mach_listener_accept(listener: *mut c_void, result: *mut *mut c_void) -> i32;
    fn atr_mach_listener_destroy(listener: *mut c_void);
    fn atr_mach_stream_connect(address: *const c_char, result: *mut *mut c_void) -> i32;
    fn atr_mach_stream_send(stream: *mut c_void, bytes: *const u8, length: usize) -> i32;
    fn atr_mach_stream_receive(
        stream: *mut c_void,
        bytes: *mut u8,
        capacity: usize,
        length: *mut usize,
    ) -> i32;
    fn atr_mach_stream_destroy(stream: *mut c_void);
}

fn mach_result(operation: &str, code: i32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{operation} failed with Mach error {code}"
        )))
    }
}

struct Inner(usize);

impl Drop for Inner {
    fn drop(&mut self) {
        // SAFETY: the handle came from the C transport and this is its final owner.
        unsafe { atr_mach_stream_destroy(self.0 as *mut c_void) };
    }
}

pub struct Stream {
    inner: Arc<Inner>,
    pending: VecDeque<u8>,
    eof: bool,
}

impl Stream {
    fn from_handle(handle: *mut c_void) -> Self {
        Self {
            inner: Arc::new(Inner(handle as usize)),
            pending: VecDeque::new(),
            eof: false,
        }
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            inner: Arc::clone(&self.inner),
            pending: VecDeque::new(),
            eof: self.eof,
        })
    }
}

impl Read for Stream {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if !self.pending.is_empty() {
            let length = output.len().min(self.pending.len());
            for byte in &mut output[..length] {
                *byte = self.pending.pop_front().unwrap();
            }
            return Ok(length);
        }
        if self.eof {
            return Ok(0);
        }

        let mut message = [0_u8; MAX_PAYLOAD];
        let mut length = 0;
        // SAFETY: the shared handle remains alive and both output pointers are writable.
        let code = unsafe {
            atr_mach_stream_receive(
                self.inner.0 as *mut c_void,
                message.as_mut_ptr(),
                message.len(),
                &mut length,
            )
        };
        mach_result("Mach receive", code)?;
        if length == 0 {
            self.eof = true;
            return Ok(0);
        }

        let copied = output.len().min(length);
        output[..copied].copy_from_slice(&message[..copied]);
        self.pending.extend(&message[copied..length]);
        Ok(copied)
    }
}

impl Write for Stream {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        let length = input.len().min(MAX_PAYLOAD);
        // SAFETY: the shared handle remains alive and the input slice is readable.
        let code =
            unsafe { atr_mach_stream_send(self.inner.0 as *mut c_void, input.as_ptr(), length) };
        mach_result("Mach send", code)?;
        Ok(length)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct Listener {
    handle: usize,
    address: String,
}

impl Listener {
    pub fn bind(role: &str) -> io::Result<Self> {
        let role = CString::new(role)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid role"))?;
        let mut address = [0 as c_char; ADDRESS_CAPACITY];
        let mut handle = std::ptr::null_mut();
        // SAFETY: all pointers refer to live writable/readable values for this call.
        let code = unsafe {
            atr_mach_listener_bind(
                role.as_ptr(),
                address.as_mut_ptr(),
                address.len(),
                &mut handle,
            )
        };
        mach_result("Mach listener bind", code)?;
        // SAFETY: a successful bind writes a terminated string into `address`.
        let address = unsafe { CStr::from_ptr(address.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        Ok(Self {
            handle: handle as usize,
            address,
        })
    }

    pub fn address(&self) -> String {
        self.address.clone()
    }

    pub fn accept(&self) -> io::Result<Stream> {
        let mut handle = std::ptr::null_mut();
        // SAFETY: the listener is alive and `handle` is writable.
        let code = unsafe { atr_mach_listener_accept(self.handle as *mut c_void, &mut handle) };
        mach_result("Mach accept", code)?;
        Ok(Stream::from_handle(handle))
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // SAFETY: this listener owns the handle and drops it exactly once.
        unsafe { atr_mach_listener_destroy(self.handle as *mut c_void) };
    }
}

pub fn connect(address: &str) -> io::Result<Stream> {
    let address = CString::new(address)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid address"))?;
    let mut handle = std::ptr::null_mut();
    // SAFETY: `address` is terminated and `handle` is writable.
    let code = unsafe { atr_mach_stream_connect(address.as_ptr(), &mut handle) };
    mach_result("Mach connect", code)?;
    Ok(Stream::from_handle(handle))
}

pub fn prepare(_stream: &Stream) -> io::Result<()> {
    Ok(())
}
