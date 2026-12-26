//! A network that answers from memory: a transport whose answers a test
//! scripts, and which remembers what it was asked.

use std::io::Read;
use std::sync::{Arc, Mutex};

use cardanowall::verifier::fetch::{
    FetchTransport, OutboundError, TransportAnswer, TransportRequest,
};

/// Makes the body of one answer, anew for every request.
pub type MakeBody = Arc<dyn Fn() -> Box<dyn Read + Send> + Send + Sync>;

/// What the network answers to one request.
#[derive(Clone)]
pub enum Reply {
    /// A status and the whole body.
    Body(u16, Vec<u8>),
    /// A redirect: the status and the Location header.
    Redirect(u16, String),
    /// No answer: the request fails with this message.
    Fail(String),
    /// A status and a body that is made while it is read. `length` is the
    /// size the answer announces.
    Stream {
        status: u16,
        length: Option<u64>,
        make: MakeBody,
    },
}

impl Reply {
    /// HTTP 200 with `body`.
    pub fn ok(body: impl AsRef<[u8]>) -> Self {
        Reply::Body(200, body.as_ref().to_vec())
    }

    /// HTTP 200 with `value` as compact JSON.
    pub fn json(value: &serde_json::Value) -> Self {
        Reply::Body(200, serde_json::to_vec(value).expect("JSON"))
    }

    /// A request that gets no answer.
    pub fn fail() -> Self {
        Reply::Fail("connection refused".to_string())
    }

    /// HTTP 200 with a body that is made while it is read.
    pub fn stream(
        length: Option<u64>,
        make: impl Fn() -> Box<dyn Read + Send> + Send + Sync + 'static,
    ) -> Self {
        Reply::Stream {
            status: 200,
            length,
            make: Arc::new(make),
        }
    }
}

/// One request the network received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

type Answer = Box<dyn Fn(&Asked) -> Reply + Send + Sync>;

/// A transport that answers from a script and remembers every request.
pub struct Net {
    answer: Answer,
    asked: Mutex<Vec<Asked>>,
}

impl Net {
    /// A network whose answer to each request `answer` decides.
    pub fn new(answer: impl Fn(&Asked) -> Reply + Send + Sync + 'static) -> Self {
        Self {
            answer: Box::new(answer),
            asked: Mutex::new(Vec::new()),
        }
    }

    /// A network that knows exactly the listed addresses. Any other request
    /// gets no answer.
    pub fn of(routes: Vec<(String, Reply)>) -> Self {
        Self::new(move |asked| {
            routes
                .iter()
                .find(|(url, _)| *url == asked.url)
                .map_or_else(
                    || Reply::Fail(format!("nothing is listed for {}", asked.url)),
                    |(_, reply)| reply.clone(),
                )
        })
    }

    /// A network that answers nobody.
    pub fn silent() -> Self {
        Self::new(|_| Reply::fail())
    }

    /// Every request so far, in the order received.
    pub fn asked(&self) -> Vec<Asked> {
        self.asked.lock().expect("lock").clone()
    }

    /// The address of every request so far, in the order received.
    pub fn urls(&self) -> Vec<String> {
        self.asked().into_iter().map(|asked| asked.url).collect()
    }

    /// How many requests went to an address that starts with `prefix`.
    pub fn count(&self, prefix: &str) -> usize {
        self.urls()
            .iter()
            .filter(|url| url.starts_with(prefix))
            .count()
    }
}

impl FetchTransport for Net {
    fn fetch(
        &self,
        url: &str,
        request: &TransportRequest<'_>,
    ) -> Result<TransportAnswer, OutboundError> {
        let asked = Asked {
            method: request.method.as_str().to_string(),
            url: url.to_string(),
            headers: request.headers.to_vec(),
            body: request.body.map(str::to_string),
        };
        self.asked.lock().expect("lock").push(asked.clone());
        match (self.answer)(&asked) {
            Reply::Body(status, body) => {
                let mut answer = TransportAnswer::new(status, body.clone());
                answer.content_length = Some(body.len() as u64);
                Ok(answer)
            }
            Reply::Redirect(status, location) => {
                let mut answer = TransportAnswer::new(status, Vec::new());
                answer.location = Some(location);
                Ok(answer)
            }
            Reply::Fail(message) => Err(OutboundError::Transport {
                url: url.to_string(),
                message,
            }),
            Reply::Stream {
                status,
                length,
                make,
            } => Ok(TransportAnswer {
                status,
                location: None,
                content_range: None,
                content_length: length,
                body: make(),
            }),
        }
    }
}

/// A body of `length` bytes that is made while it is read: byte `i` is
/// `(i % 251) as u8`. Nothing of it is held anywhere.
pub struct Generated {
    at: u64,
    length: u64,
}

impl Generated {
    pub fn new(length: u64) -> Self {
        Self { at: 0, length }
    }

    /// The byte at position `at` of every generated body.
    pub fn byte_at(at: u64) -> u8 {
        (at % 251) as u8
    }
}

impl Read for Generated {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let left = self.length - self.at;
        let count = (buffer.len() as u64).min(left) as usize;
        for (offset, slot) in buffer[..count].iter_mut().enumerate() {
            *slot = Self::byte_at(self.at + offset as u64);
        }
        self.at += count as u64;
        Ok(count)
    }
}

/// A body that hands out `good` bytes and then breaks off.
pub struct BreaksOff {
    left: u64,
}

impl BreaksOff {
    pub fn after(good: u64) -> Self {
        Self { left: good }
    }
}

impl Read for BreaksOff {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "the connection was reset",
            ));
        }
        let count = (buffer.len() as u64).min(self.left) as usize;
        buffer[..count].fill(7);
        self.left -= count as u64;
        Ok(count)
    }
}
