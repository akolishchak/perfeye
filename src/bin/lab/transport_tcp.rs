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
