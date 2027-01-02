//! The WebSocket connection of a nes session, binary frames only, no compression. The client never
//! sends a WebSocket ping.
//!
//! A node's connection runs over `wss://`: the dial gives a TLS stream ([`crate::tls::wss`],
//! [`crate::tls::wss_planned`], [`crate::tls::wss_expecting`]) and the WebSocket is opened inside
//! it. The upgrade request is written for the `ws` scheme, which is never sent as such; the stream
//! under it is TLS. A [`Dial`] that gives a plain TCP stream ([`tcp`], [`tcp_bound`]) is the
//! building block the TLS dials are made on, and the tests' in-memory streams use it directly; no
//! node configuration reaches a session through one.
//!
//! The upgrade request and the frame format come from tungstenite; the frames are read here, as
//! the reference's WebSocket library reads them on the client side, because the receive limit is
//! connection state that changes while the connection is open. A data frame's declared length is
//! checked against the limit in force when its header is read, before its payload is read, and
//! is added to the lengths of the earlier frames of the same message. A frame above the limit
//! fails the connection with close code 1009, a frame that breaks the protocol with 1002, and a
//! text message or close reason that is not UTF-8 with 1007.

use std::future::Future;
use std::io::{self, Cursor};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio::time::sleep;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::{Response, generate_request};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::handshake::machine::TryParse;
use tokio_tungstenite::tungstenite::protocol::frame::FrameHeader;
use tokio_tungstenite::tungstenite::protocol::frame::coding::{Control, Data, OpCode};

/// The longest upgrade response read: the header limit of the reference's HTTP parser.
const MAX_RESPONSE: usize = 16 * 1024;
/// The largest length the reference reads exactly (2^53 - 1); a longer frame fails with 1009.
const MAX_LENGTH: u64 = (1 << 53) - 1;
const PROTOCOL: Received = Received::Failed(1002);
const TOO_BIG: Received = Received::Failed(1009);
const NOT_UTF8: Received = Received::Failed(1007);

/// A byte stream a connection runs on: TCP, or an in-memory pipe in tests.
pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Stream for T {}

/// Opens the byte stream to an address.
pub type Dial = Arc<
    dyn Fn(SocketAddr) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn Stream>>> + Send>>
        + Send
        + Sync,
>;

/// Streams over TCP, without Nagle's delay, as the reference's sockets are.
pub fn tcp() -> Dial {
    Arc::new(|address| {
        Box::pin(async move {
            let stream = TcpStream::connect(address).await?;
            stream.set_nodelay(true)?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    })
}

/// Streams over TCP whose sockets are bound to `local` (any port) before they connect, so that the
/// peer sees `local` as the source: a forger's `localAddress` option, and in a devnet the node's
/// own loopback address. An address of the other family than `local`'s fails with
/// [`io::ErrorKind::InvalidInput`]; a `local` that is not an address of this host fails at the
/// bind.
pub fn tcp_bound(local: IpAddr) -> Dial {
    Arc::new(move |address: SocketAddr| {
        Box::pin(async move {
            let socket = match (local, address) {
                (IpAddr::V4(_), SocketAddr::V4(_)) => TcpSocket::new_v4()?,
                (IpAddr::V6(_), SocketAddr::V6(_)) => TcpSocket::new_v6()?,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("cannot reach {address} from {local}: the address families differ"),
                    ));
                }
            };
            socket.bind(SocketAddr::new(local, 0))?;
            let stream = socket.connect(address).await?;
            stream.set_nodelay(true)?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    })
}

/// What the connection received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// A binary message.
    Binary(Vec<u8>),
    /// A text message, which the nes client refuses.
    Text,
    /// A WebSocket ping frame, with its payload.
    Ping(Vec<u8>),
    /// A WebSocket pong frame.
    Pong,
    /// The server's close frame with its code (1005 when it had none), or `None` when the stream
    /// ended or failed.
    Closed(Option<u16>),
    /// The server broke the WebSocket protocol, or sent a message above the limit: the
    /// connection fails with this close code.
    Failed(u16),
}

/// Open the WebSocket on `stream`: the upgrade request for `ws://<address>/`, then the server's
/// response, which must accept the upgrade with no extension and no subprotocol.
pub async fn open(
    mut stream: Box<dyn Stream>,
    address: SocketAddr,
) -> io::Result<(Reader, Writer)> {
    let request = format!("ws://{address}/").into_client_request();
    let (request, key) =
        generate_request(request.map_err(io::Error::other)?).map_err(io::Error::other)?;
    stream.write_all(&request).await?;
    stream.flush().await?;
    let mut buffer = Vec::new();
    let response = loop {
        if let Some((size, response)) = Response::try_parse(&buffer).map_err(io::Error::other)? {
            buffer.drain(..size);
            break response;
        }
        if buffer.len() > MAX_RESPONSE || stream.read_buf(&mut buffer).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    };
    let header = |name: &str| response.headers().get(name).map(|value| value.as_bytes());
    let upgraded = response.status().as_u16() == 101
        && header("Upgrade").is_some_and(|value| value.eq_ignore_ascii_case(b"websocket"))
        && header("Sec-WebSocket-Accept") == Some(derive_accept_key(key.as_bytes()).as_bytes())
        && header("Sec-WebSocket-Extensions").is_none()
        && header("Sec-WebSocket-Protocol").is_none();
    if !upgraded {
        return Err(io::Error::other("the server refused the WebSocket upgrade"));
    }
    let (half, write) = tokio::io::split(stream);
    let (frame, message, fragmented, total) = (None, Vec::new(), None, 0);
    let reader = Reader {
        half,
        buffer,
        taken: 0,
        frame,
        message,
        fragmented,
        total,
        #[cfg(test)]
        drains: 0,
    };
    Ok((reader, Writer::spawn(write)))
}

/// The most capacity the read buffer keeps between messages: one large message grew it to twice
/// its size, which the connection then held for its life.
const KEPT_BUFFER: usize = 64 * 1024;

/// The receiving side of a connection.
pub struct Reader {
    half: ReadHalf<Box<dyn Stream>>,
    /// The bytes read; those before `taken` belong to frames already taken.
    buffer: Vec<u8>,
    taken: usize,
    /// The frame whose header was read and checked, and its payload length.
    frame: Option<(FrameHeader, usize)>,
    /// The payloads of the current message's frames so far.
    message: Vec<u8>,
    /// The kind of a fragmented message in progress.
    fragmented: Option<Data>,
    /// The declared lengths of the current message's frames so far.
    total: u64,
    /// How often the buffer's front was drained, for the tests.
    #[cfg(test)]
    drains: u32,
}

impl Reader {
    /// The next message or control frame. A data frame is checked against `limit` when its header
    /// has been read. Cancel safe: what was read and checked is kept for the next call.
    pub async fn next(&mut self, limit: usize) -> Received {
        loop {
            if self.frame.is_none() {
                let mut cursor = Cursor::new(self.pending());
                match FrameHeader::parse(&mut cursor) {
                    Err(_) => return PROTOCOL,
                    Ok(None) => {}
                    Ok(Some((header, length))) => {
                        let used = usize::try_from(cursor.position()).unwrap_or(usize::MAX);
                        self.taken = self.taken.saturating_add(used).min(self.buffer.len());
                        match self.check(&header, length, limit) {
                            Ok(length) => self.frame = Some((header, length)),
                            Err(failed) => return failed,
                        }
                    }
                }
            }
            let pending = self.pending().len();
            if let Some((header, length)) = self.frame.take_if(|(_, n)| *n <= pending) {
                let payload = self.pending().get(..length).unwrap_or_default().to_vec();
                self.taken = self.taken.saturating_add(length);
                self.compact();
                if let Some(received) = self.complete(&header, payload) {
                    return received;
                }
                continue;
            }
            self.compact();
            if matches!(self.half.read_buf(&mut self.buffer).await, Ok(0) | Err(_)) {
                return Received::Closed(None);
            }
        }
    }

    /// The bytes read and not yet taken as frames.
    fn pending(&self) -> &[u8] {
        self.buffer.get(self.taken..).unwrap_or_default()
    }

    /// Drop the bytes of the frames taken once they are half the buffer or more, as the server's
    /// reader does, so that the bytes moved are never more than those taken: a run of small frames
    /// costs no more than their bytes. The buffer is also cut back to [`KEPT_BUFFER`] when a large
    /// message leaves it larger.
    fn compact(&mut self) {
        if self.taken > 0 && self.taken.saturating_mul(2) >= self.buffer.len() {
            #[cfg(test)]
            {
                self.drains += 1;
            }
            self.buffer.drain(..self.taken);
            self.taken = 0;
            self.buffer.shrink_to(KEPT_BUFFER);
        }
    }

    /// The payload length of an acceptable frame, checked in the reference's order.
    fn check(
        &mut self,
        header: &FrameHeader,
        length: u64,
        limit: usize,
    ) -> Result<usize, Received> {
        let allowed = match header.opcode {
            OpCode::Data(Data::Continue) => self.fragmented.is_some(),
            OpCode::Data(_) => self.fragmented.is_none(),
            OpCode::Control(_) => header.is_final && length <= 125,
        };
        if !allowed || header.rsv1 || header.rsv2 || header.rsv3 || header.mask.is_some() {
            return Err(PROTOCOL);
        }
        if length > MAX_LENGTH {
            return Err(TOO_BIG);
        }
        if let OpCode::Data(data) = header.opcode {
            self.total = self.total.saturating_add(length);
            if self.total > u64::try_from(limit).unwrap_or(u64::MAX) {
                return Err(TOO_BIG);
            }
            if !header.is_final && self.fragmented.is_none() {
                self.fragmented = Some(data);
            }
        }
        usize::try_from(length).map_err(|_| TOO_BIG)
    }

    /// A frame's payload has been read: a control frame, or the end of a message.
    fn complete(&mut self, header: &FrameHeader, payload: Vec<u8>) -> Option<Received> {
        let data = match header.opcode {
            OpCode::Control(Control::Close) => return Some(close(&payload)),
            OpCode::Control(Control::Ping) => return Some(Received::Ping(payload)),
            OpCode::Control(Control::Pong) => return Some(Received::Pong),
            OpCode::Control(Control::Reserved(_)) => return Some(PROTOCOL),
            OpCode::Data(data) => data,
        };
        self.message.extend_from_slice(&payload);
        if !header.is_final {
            return None;
        }
        self.total = 0;
        let message = std::mem::take(&mut self.message);
        Some(match self.fragmented.take().unwrap_or(data) {
            Data::Binary => Received::Binary(message),
            Data::Text if std::str::from_utf8(&message).is_ok() => Received::Text,
            Data::Text => NOT_UTF8,
            Data::Continue | Data::Reserved(_) => PROTOCOL,
        })
    }
}

/// A close frame, whose code must be one a close frame may carry, with a UTF-8 reason.
fn close(payload: &[u8]) -> Received {
    let Some((code, reason)) = payload.split_first_chunk::<2>() else {
        return if payload.is_empty() {
            Received::Closed(Some(1005))
        } else {
            PROTOCOL
        };
    };
    let code = u16::from_be_bytes(*code);
    if !matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999) {
        return PROTOCOL;
    }
    match std::str::from_utf8(reason) {
        Ok(_) => Received::Closed(Some(code)),
        Err(_) => NOT_UTF8,
    }
}

/// How long the frames still queued may take once the writer is dropped, as on the server's side: a
/// peer that stops reading holds no block after its session.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
/// How much of a frame's shared payload is copied and masked at a time.
const PIECE: usize = 64 * 1024;

/// A frame to write.
struct Queued {
    /// The frame's header, and the masked bytes of its message before `payload`.
    front: Vec<u8>,
    /// The rest of the message, not masked: other connections may send the same bytes.
    payload: Arc<Vec<u8>>,
    /// The mask, from the first byte of `payload` on.
    mask: [u8; 4],
}

impl Queued {
    /// Write the frame, one piece at a time: only the piece is a copy of the payload.
    async fn write(self, half: &mut WriteHalf<Box<dyn Stream>>) -> io::Result<()> {
        let mut piece = self.front;
        for part in self.payload.chunks(PIECE) {
            push_masked(&mut piece, part, self.mask);
            half.write_all(&piece).await?;
            piece.clear();
        }
        // The front of a frame without a payload; else nothing is left.
        half.write_all(&piece).await
    }
}

/// Append `bytes` to `frame`, with `mask` applied from their first byte on.
fn push_masked(frame: &mut Vec<u8>, bytes: &[u8], mask: [u8; 4]) {
    let start = frame.len();
    frame.extend_from_slice(bytes);
    let copied = frame.get_mut(start..).unwrap_or_default();
    let (words, rest) = copied.as_chunks_mut::<4>();
    for word in words {
        *word = (u32::from_ne_bytes(*word) ^ u32::from_ne_bytes(mask)).to_ne_bytes();
    }
    for (byte, mask) in rest.iter_mut().zip(mask) {
        *byte ^= mask;
    }
}

/// The sending side of a connection: frames are masked and queued to a task that writes them in
/// order, so a sender never waits for the network. Dropping the writer ends the connection's
/// writes after the queued frames, or 30 s later.
#[derive(Debug)]
pub struct Writer {
    queue: mpsc::UnboundedSender<Queued>,
    /// Dropped with the writer: the time for the queued frames then begins.
    _open: oneshot::Sender<()>,
    task: AbortHandle,
}

impl Writer {
    fn spawn(mut half: WriteHalf<Box<dyn Stream>>) -> Writer {
        let (queue, mut frames) = mpsc::unbounded_channel::<Queued>();
        let (open, dropped) = oneshot::channel();
        let writes = async move {
            while let Some(frame) = frames.recv().await {
                // Flushed: the TLS stream keeps what a full socket did not take until its next
                // write or a flush, so the end of the last frame would wait for the next one.
                if frame.write(&mut half).await.is_err() || half.flush().await.is_err() {
                    return;
                }
            }
            let _ = half.shutdown().await;
        };
        let task = tokio::spawn(async move {
            let late = async {
                let _ = dropped.await;
                sleep(DRAIN_TIMEOUT).await;
            };
            tokio::select! { () = writes => {}, () = late => {} }
        });
        let task = task.abort_handle();
        Writer {
            queue,
            _open: open,
            task,
        }
    }

    /// Send `bytes` as one binary frame.
    pub fn binary(&self, bytes: Vec<u8>) {
        self.message(bytes, Arc::default());
    }

    /// Send `head` and then `payload` as one binary frame. The payload is not copied whole, so
    /// that a message to many peers is held once.
    pub fn message(&self, head: Vec<u8>, payload: Arc<Vec<u8>>) {
        self.send(OpCode::Data(Data::Binary), head, payload);
    }

    /// Answer a WebSocket ping with a pong carrying its payload.
    pub fn pong(&self, payload: Vec<u8>) {
        self.send(OpCode::Control(Control::Pong), payload, Arc::default());
    }

    /// Send a close frame, with `code` when given, and end the connection's writes.
    pub fn close(self, code: Option<u16>) {
        let payload = code.map(|code| code.to_be_bytes().to_vec());
        let payload = payload.unwrap_or_default();
        self.send(OpCode::Control(Control::Close), payload, Arc::default());
    }

    /// Drop the connection at once, with whatever is still queued.
    pub fn terminate(self) {
        self.task.abort();
    }

    fn send(&self, opcode: OpCode, head: Vec<u8>, payload: Arc<Vec<u8>>) {
        let mut mask: [u8; 4] = rand::random();
        let header = FrameHeader {
            opcode,
            mask: Some(mask),
            ..FrameHeader::default()
        };
        let mut front = Vec::with_capacity(head.len().saturating_add(14));
        let length = head.len().saturating_add(payload.len());
        let _ = header.format(length as u64, &mut front);
        push_masked(&mut front, &head, mask);
        mask.rotate_left(head.len() % 4);
        let _ = self.queue.send(Queued {
            front,
            payload,
            mask,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader over one end of an in-memory pipe, and the other end.
    fn reader() -> (Reader, tokio::io::DuplexStream) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (half, _write) = tokio::io::split(Box::new(client) as Box<dyn Stream>);
        let reader = Reader {
            half,
            buffer: Vec::new(),
            taken: 0,
            frame: None,
            message: Vec::new(),
            fragmented: None,
            total: 0,
            drains: 0,
        };
        (reader, server)
    }

    #[tokio::test]
    async fn a_large_message_leaves_no_large_buffer_behind() {
        let (mut reader, mut server) = reader();
        let length = 4 * 1024 * 1024;
        tokio::spawn(async move {
            let mut header = vec![0x82, 127];
            header.extend_from_slice(&u64::try_from(length).unwrap().to_be_bytes());
            server.write_all(&header).await.unwrap();
            server.write_all(&vec![7; length]).await.unwrap();
            server.write_all(&[0x82, 1, 9]).await.unwrap();
            // Keep the stream open until the reader is done.
            std::future::pending::<()>().await;
        });
        assert_eq!(
            reader.next(8 * 1024 * 1024).await,
            Received::Binary(vec![7; length])
        );
        assert!(
            reader.buffer.capacity() <= KEPT_BUFFER,
            "{}",
            reader.buffer.capacity()
        );
        assert_eq!(
            reader.next(8 * 1024 * 1024).await,
            Received::Binary(vec![9])
        );
    }

    #[tokio::test]
    async fn a_run_of_empty_fragments_is_parsed_with_few_compactions_of_the_buffer() {
        let (mut reader, _server) = reader();
        // A first fragment, 10,000 empty continuation frames and a final one, all in the buffer
        // at once, as one read of a connection can bring a part of them: as on the server.
        let mut bytes = vec![0x02, 3, 7, 7, 7];
        for _ in 0..10_000 {
            bytes.extend_from_slice(&[0x00, 0x00]);
        }
        bytes.extend_from_slice(&[0x80, 1, 9]);
        reader.buffer = bytes;
        assert_eq!(reader.next(1024).await, Received::Binary(vec![7, 7, 7, 9]));
        assert!(
            reader.drains <= 32,
            "the front of the buffer was drained {} times",
            reader.drains
        );
    }
}
