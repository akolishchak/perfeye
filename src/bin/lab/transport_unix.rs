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
        let path =
            std::env::temp_dir().join(format!("perfscan-lab-{}-{role}.sock", std::process::id()));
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
