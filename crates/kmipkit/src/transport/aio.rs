//! The transports of the asynchronous client
//! ([`aio::Client`](crate::aio::Client)), on the tokio runtime: the same two
//! as the synchronous one, TLS and HTTPS, with the same
//! [`TlsConfig`], the same OpenSSL and the same bytes on the connection.
//!
//! Only reading and writing are different. What is written, where a message
//! ends and what an HTTP response means are decided by the code the
//! synchronous transports use ([`tls`](super::tls), [`https`](super::https)).
//!
//! The timeout of the [`TlsConfig`] is the longest each step may take: the
//! handshake, writing a request, and each part of reading its response.
//! Opening the connection has its own
//! ([`TlsConfig::connect_timeout`]), which is the same unless set: finding
//! the addresses of the host may take that long, and so may connecting to
//! each of them, as in the synchronous transports.
//! [`TlsConfig::exchange_timeout`], 120 seconds unless told otherwise,
//! bounds a whole exchange.

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::net::TcpStream;
use tokio::task::coop::has_budget_remaining;
use tokio_openssl::SslStream;
use zeroize::Zeroizing;

use super::encoding::{document_ends, grow_towards};
use super::https::{
    Body, DEFAULT_PATH, Head, MAX_LINE, Response, chunk_end, chunk_size, interim_seen, is_interim,
    request_head, status, text_line, too_large,
};
use super::lines::without_query;
use super::tls::{
    DEFAULT_EXCHANGE_TIMEOUT, LOOK, LOOK_TIME, LOOKS, TlsConfig, TlsDetails, with_verification,
};
use super::{Encoding, Error, Received, lines, sessions};
use crate::codec::Naming;
use crate::ttlv::{self, Limits};

/// What [`AsyncTransport::exchange_keeping_text`] returns: the exchange,
/// which happens when awaited.
pub type Exchange<'a> = Pin<Box<dyn Future<Output = Result<Received, Error>> + Send + 'a>>;

/// What [`AsyncTransport::close`] returns: the closing, which happens when
/// awaited.
pub type Closing<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// A way of exchanging messages with one server without blocking a thread:
/// what [`Transport`](super::Transport) is for the synchronous client.
///
/// Anything that implements it can be given to
/// [`aio::Client::over`](crate::aio::Client::over).
pub trait AsyncTransport: Send {
    /// Sends `request`, a message in TTLV, and returns the response to it,
    /// in TTLV and, if the connection uses JSON or XML, as it was written
    /// there.
    ///
    /// If its connection is lost it fails, and does not open another by itself: the
    /// library cannot see that, and a [`purge`](crate::aio::Client::purge) would destroy
    /// an object through a connection on which nobody looked at it.
    ///
    /// After an error the connection is in an unknown state and must not be
    /// used again, except after the three errors that
    /// [`Transport::exchange`](super::Transport::exchange) names, which
    /// leave it as it was. The future may be dropped before it ends (a
    /// timeout, `select!`): the connection is then in an unknown state too,
    /// and the client drops the transport.
    fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> Exchange<'a>;

    /// Like [`exchange_keeping_text`](AsyncTransport::exchange_keeping_text),
    /// writing and reading JSON and XML for this exchange as `naming` says
    /// instead of as the transport was told: what
    /// [`Transport::exchange_naming`](super::Transport::exchange_naming)
    /// is for the synchronous client. The default ignores `naming`.
    fn exchange_naming<'a>(&'a mut self, request: &'a [u8], naming: &'a Naming) -> Exchange<'a> {
        let _ = naming;
        self.exchange_keeping_text(request)
    }

    /// Closes the connection in order, before the transport is dropped:
    /// what dropping does for a synchronous transport, and cannot do for
    /// one that has to wait without blocking. The client calls it when it
    /// closes a connection itself. Does nothing unless told otherwise.
    fn close(&mut self) -> Closing<'_> {
        Box::pin(async {})
    }

    /// The encoding the messages travel in on the connection, if the
    /// transport knows it. The client tells it with a refusal of the server
    /// ([`client::Sent`](crate::client::Sent)), for a hint that fits how
    /// the request was written. `None`, the default: not known.
    fn encoding(&self) -> Option<Encoding> {
        None
    }

    /// Told, before the exchange of a call that has a time limit of its own
    /// ([`Call::timeout`](crate::client::Call::timeout)), how long that
    /// exchange may take; `None` is no limit. For a transport that passes it
    /// on: the client ends the exchange by itself when the time is over. The
    /// default ignores it.
    fn limit_next_exchange(&mut self, limit: Option<Duration>) {
        let _ = limit;
    }

    /// The next exchange opens no connection: it goes on the one there is or does
    /// not leave. For a transport that opens another inside an exchange.
    #[doc(hidden)]
    fn keep_connection(&mut self) {}

    /// How long an exchange may take if its call does not say; `None` is no
    /// limit. A client over a transport of the program
    /// ([`aio::Client::over`](crate::aio::Client::over)) ends the exchange
    /// then, with kind [`Timeout`](crate::ErrorKind::Timeout), and drops the
    /// transport. The default is 120 seconds
    /// ([`DEFAULT_EXCHANGE_TIMEOUT`]).
    fn exchange_timeout(&self) -> Option<Duration> {
        Some(DEFAULT_EXCHANGE_TIMEOUT)
    }

    /// What [`Transport::tls_details`](super::Transport::tls_details) is
    /// for the synchronous client. `None`, the default: not TLS, or not
    /// known.
    fn tls_details(&self) -> Option<TlsDetails> {
        None
    }

    /// What [`Transport::can_be_reused`](super::Transport::can_be_reused)
    /// is for the synchronous client.
    #[doc(hidden)]
    fn can_be_reused(&mut self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async { true })
    }
}

impl<T: AsyncTransport + ?Sized> AsyncTransport for Box<T> {
    fn can_be_reused(&mut self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        (**self).can_be_reused()
    }

    fn tls_details(&self) -> Option<TlsDetails> {
        (**self).tls_details()
    }

    fn limit_next_exchange(&mut self, limit: Option<Duration>) {
        (**self).limit_next_exchange(limit);
    }

    fn keep_connection(&mut self) {
        (**self).keep_connection();
    }

    fn exchange_timeout(&self) -> Option<Duration> {
        (**self).exchange_timeout()
    }

    fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> Exchange<'a> {
        (**self).exchange_keeping_text(request)
    }

    fn exchange_naming<'a>(&'a mut self, request: &'a [u8], naming: &'a Naming) -> Exchange<'a> {
        (**self).exchange_naming(request, naming)
    }

    fn close(&mut self) -> Closing<'_> {
        (**self).close()
    }

    fn encoding(&self) -> Option<Encoding> {
        (**self).encoding()
    }
}

/// Tells the other end that this one is closing the connection, as TLS
/// asks (`close_notify`), for as long as `timeout` allows and without
/// waiting for its answer.
async fn say_goodbye(stream: &mut SslStream<TcpStream>, timeout: Option<Duration>) {
    let _ = timed(timeout, stream.shutdown()).await;
}

/// What [`still_open`](super::tls::still_open) is for the synchronous
/// transports.
async fn still_open(stream: &mut SslStream<TcpStream>, encoding: Encoding) -> bool {
    // A socket is read only once the runtime knows that it has something,
    // and a runtime that was doing something else (or nothing, between two
    // `block_on`) has not looked: it does when a task yields.
    tokio::task::yield_now().await;
    still_open_within(stream, encoding, LOOK_TIME).await
}

async fn still_open_within(
    stream: &mut SslStream<TcpStream>,
    encoding: Encoding,
    limit: Duration,
) -> bool {
    let started = Instant::now();
    let mut bytes = Zeroizing::new([0; LOOK]);
    std::future::poll_fn(|context| {
        for _ in 0..LOOKS {
            let mut read = ReadBuf::new(&mut bytes[..]);
            match Pin::new(&mut *stream).poll_read(context, &mut read) {
                // The runtime lets a task read only so many times before it yields,
                // which is also what stops OpenSSL here: nothing was seen yet.
                Poll::Pending if !has_budget_remaining() => {
                    if started.elapsed() >= limit {
                        return Poll::Ready(false);
                    }
                    context.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Pending => return Poll::Ready(true),
                Poll::Ready(Ok(()))
                    if !read.filled().is_empty() && encoding.may_follow(read.filled()) => {}
                Poll::Ready(_) => break,
            }
        }
        Poll::Ready(false)
    })
    .await
}

/// Waits for `step`, for as long as `timeout` allows.
async fn timed<T>(
    timeout: Option<Duration>,
    step: impl Future<Output = io::Result<T>>,
) -> Result<T, Error> {
    match timeout {
        None => Ok(step.await?),
        Some(limit) => match tokio::time::timeout(limit, step).await {
            Ok(done) => Ok(done?),
            Err(_) => Err(Error::Io(io::ErrorKind::TimedOut.into())),
        },
    }
}

/// Waits for `step`, bounded by `deadline` if there is one: what is left
/// of a whole exchange ([`TlsConfig::exchange_timeout`]).
async fn before<T>(
    deadline: Option<tokio::time::Instant>,
    step: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    match deadline {
        None => step.await,
        Some(deadline) => match tokio::time::timeout_at(deadline, step).await {
            Ok(done) => done,
            Err(_) => Err(Error::Io(io::ErrorKind::TimedOut.into())),
        },
    }
}

/// The moment an exchange that starts now must end by, if it is bounded.
fn deadline(limit: Option<Duration>) -> Option<tokio::time::Instant> {
    limit.and_then(|limit| tokio::time::Instant::now().checked_add(limit))
}

/// Connects to the first address of `host` that accepts, as
/// `TcpStream::connect` does, with the error of a host that has no address
/// told apart as the synchronous transports tell it. Finding the addresses
/// may take `timeout`, and so may each address: as the synchronous
/// transports give it to each.
async fn connect_tcp(host: &str, port: u16, timeout: Option<Duration>) -> Result<TcpStream, Error> {
    connect_tcp_once(host, port, timeout)
        .await
        .map_err(|error| super::opening(host, port, error))
}

async fn connect_tcp_once(
    host: &str,
    port: u16,
    timeout: Option<Duration>,
) -> Result<TcpStream, Error> {
    let addresses = timed(timeout, async {
        tokio::net::lookup_host((host, port))
            .await
            .map_err(|error| super::tls::unresolved(host, error))
    })
    .await?;
    let mut last_error = None;
    for address in addresses {
        match timed(timeout, TcpStream::connect(address)).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        Error::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{host} has no address"),
        ))
    }))
}

/// Opens a TCP connection to `host:port` and completes the TLS handshake
/// on it.
async fn open(host: &str, port: u16, config: &TlsConfig) -> Result<SslStream<TcpStream>, Error> {
    let mut offered = true;
    let mut opened = open_once(host, port, config, &mut offered).await;
    // Whatever the failure is, one of time too: some servers never answer.
    if let (true, Err(error)) = (offered, &opened) {
        lines::whole_handshake(host, port, error);
        opened = open_once(host, port, config, &mut false)
            .await
            .inspect(|stream| sessions::offer_no_more(stream.ssl()));
    }
    opened.inspect_err(|error| lines::not_opened(host, port, error))
}

/// `offer` is whether a TLS session may be offered, and then whether one was.
async fn open_once(
    host: &str,
    port: u16,
    config: &TlsConfig,
    offer: &mut bool,
) -> Result<SslStream<TcpStream>, Error> {
    let may_offer = std::mem::take(offer);
    super::tls::check_address(host, port)?;
    config.check_timeouts()?;
    let mut session = config.session(host)?;
    let timeout = config.time_allowed();
    let tcp = connect_tcp(host, port, config.time_to_connect()).await?;
    tcp.set_nodelay(true)?;
    // Before a session is chosen: the program's logger may take its time.
    config.log_handshaking(host, port);
    *offer = sessions::begin(&mut session, config.server(host, port), may_offer);
    let mut stream = SslStream::new(session, tcp).map_err(|e| super::tls::refused_settings(&e))?;
    let handshake = Pin::new(&mut stream).connect();
    let done = match timeout {
        None => handshake.await,
        Some(limit) => match tokio::time::timeout(limit, handshake).await {
            Ok(done) => done,
            Err(_) => {
                let error = super::tls::no_handshake_in_time();
                return Err(super::opening(host, port, error));
            }
        },
    };
    done.map_err(|e| Error::Handshake(with_verification(&e, stream.ssl().verify_result())))?;
    lines::handshaken(host, port, stream.ssl());
    Ok(stream)
}

/// Writes a whole message.
async fn write(
    stream: &mut SslStream<TcpStream>,
    parts: &[&[u8]],
    timeout: Option<Duration>,
) -> Result<(), Error> {
    timed(timeout, async {
        for part in parts {
            stream.write_all(part).await?;
        }
        stream.flush().await
    })
    .await
}

/// [`encoding::read_growing`](super::encoding::read_growing), for an
/// asynchronous stream: a length the server announced and did not send costs
/// no memory.
async fn read_growing(
    stream: &mut (impl AsyncRead + Unpin),
    message: &mut Zeroizing<Vec<u8>>,
    length: usize,
) -> io::Result<()> {
    let end = message.len() + length;
    while message.len() < end {
        let range = grow_towards(message, end);
        stream.read_exact(&mut message[range]).await?;
    }
    Ok(())
}

/// Reads one message in `encoding` from a stream that has nothing else to
/// say where the message ends (TLS without HTTP): what `Encoding::read_from`
/// does for the synchronous transport. The message, and the chunks it is
/// read in, are erased when dropped, also if reading fails or is given up.
/// With it, whether nothing that cannot follow it came with it.
async fn read_message(
    stream: &mut (impl AsyncRead + Unpin),
    encoding: Encoding,
    limits: &Limits,
    timeout: Option<Duration>,
) -> Result<(Zeroizing<Vec<u8>>, bool), Error> {
    let Some(mut end) = encoding.document_end() else {
        // TTLV carries its length.
        let mut header = [0; ttlv::HEADER_LEN];
        timed(timeout, stream.read_exact(&mut header)).await?;
        let length = ttlv::message_length(&header, limits).map_err(Error::Framing)?;
        let mut message = Zeroizing::new(header.to_vec());
        let rest = length - ttlv::HEADER_LEN;
        timed(timeout, read_growing(stream, &mut message, rest)).await?;
        return Ok((message, true));
    };
    let mut document = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0; 8192]);
    loop {
        let read = timed(timeout, stream.read(&mut chunk[..])).await?;
        // Nothing follows a response but, at most, a line break: this client
        // does not exchange roles with the server.
        if let Some(last) = document_ends(&mut document, &chunk[..read], end.as_mut(), limits)? {
            return Ok((document, encoding.may_follow(&chunk[last..read])));
        }
    }
}

/// An open TLS connection to a KMIP server, for the asynchronous client:
/// what [`TlsTransport`](super::tls::TlsTransport) is for the synchronous
/// one.
pub struct AsyncTlsTransport {
    stream: SslStream<TcpStream>,
    /// Whether nothing unexpected came with the last response.
    in_step: bool,
    encoding: Encoding,
    names: Naming,
    limits: Limits,
    timeout: Option<Duration>,
    /// [`TlsConfig::exchange_timeout`].
    exchange_timeout: Option<Duration>,
    /// [`AsyncTransport::limit_next_exchange`].
    next_limit: Option<Option<Duration>>,
}

impl AsyncTlsTransport {
    /// Opens a connection to `host:port` and completes the TLS handshake.
    pub async fn connect(
        host: &str,
        port: u16,
        config: &TlsConfig,
    ) -> Result<AsyncTlsTransport, Error> {
        Ok(AsyncTlsTransport {
            stream: open(host, port, config).await?,
            in_step: true,
            encoding: Encoding::Ttlv,
            names: Naming::default(),
            limits: config.response_limits(),
            timeout: config.time_allowed(),
            exchange_timeout: config.time_for_exchange(),
            next_limit: None,
        })
    }

    /// Writes and reads messages in `encoding` instead of TTLV, for servers
    /// that offer the JSON or XML profile on this port.
    pub fn with_encoding(mut self, encoding: Encoding) -> AsyncTlsTransport {
        self.encoding = encoding;
        self
    }

    /// Says which vendors' names are read in JSON and XML messages, and
    /// whether their items are written by name instead of in hexadecimal
    /// (see [`Naming`]). Nothing changes in TTLV.
    pub fn with_naming(mut self, names: Naming) -> AsyncTlsTransport {
        self.names = names;
        self
    }

    /// The TLS version in use, such as `"TLSv1.3"`.
    pub fn tls_version(&self) -> &'static str {
        self.stream.ssl().version_str()
    }

    /// The cipher suite in use, by its OpenSSL name.
    pub fn cipher_suite(&self) -> Option<&'static str> {
        self.stream
            .ssl()
            .current_cipher()
            .map(|cipher| cipher.name())
    }

    /// What TLS agreed on for this connection: version, cipher suite and
    /// key exchange group.
    pub fn details(&self) -> TlsDetails {
        TlsDetails::of(self.stream.ssl())
    }

    /// One exchange, writing and reading JSON and XML as `naming` says, or
    /// as the transport was told.
    async fn exchange(
        &mut self,
        request: &[u8],
        naming: Option<&Naming>,
    ) -> Result<Received, Error> {
        // Taken first: it is for this exchange, whatever happens to it.
        let limit = self.next_limit.take().unwrap_or(self.exchange_timeout);
        let names = naming.unwrap_or(&self.names);
        let request = self.encoding.write(request, names)?;
        let (stream, encoding, limits, timeout) =
            (&mut self.stream, self.encoding, &self.limits, self.timeout);
        let (response, in_step) = before(deadline(limit), async {
            write(stream, &[&request], timeout).await?;
            lines::wrote(request.len(), encoding);
            read_message(stream, encoding, limits, timeout).await
        })
        .await?;
        self.in_step = in_step;
        lines::read(response.len(), self.encoding);
        self.encoding
            .read_keeping_text(response, &self.limits, names)
    }
}

impl AsyncTransport for AsyncTlsTransport {
    fn encoding(&self) -> Option<Encoding> {
        Some(self.encoding)
    }

    fn tls_details(&self) -> Option<TlsDetails> {
        Some(self.details())
    }

    fn limit_next_exchange(&mut self, limit: Option<Duration>) {
        self.next_limit = Some(limit);
    }

    fn exchange_timeout(&self) -> Option<Duration> {
        self.exchange_timeout
    }

    fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> Exchange<'a> {
        Box::pin(self.exchange(request, None))
    }

    fn exchange_naming<'a>(&'a mut self, request: &'a [u8], naming: &'a Naming) -> Exchange<'a> {
        Box::pin(self.exchange(request, Some(naming)))
    }

    fn close(&mut self) -> Closing<'_> {
        Box::pin(say_goodbye(&mut self.stream, self.timeout))
    }

    fn can_be_reused(&mut self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async { self.in_step && still_open(&mut self.stream, self.encoding).await })
    }
}

impl fmt::Debug for AsyncTlsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncTlsTransport")
            .field("tls_version", &self.tls_version())
            .field("cipher_suite", &self.cipher_suite())
            .field("encoding", &self.encoding)
            .finish()
    }
}

/// An HTTPS connection to a KMIP server, for the asynchronous client: what
/// [`HttpsTransport`](super::https::HttpsTransport) is for the synchronous
/// one.
pub struct AsyncHttpsTransport {
    host: String,
    port: u16,
    config: TlsConfig,
    path: String,
    encoding: Encoding,
    names: Naming,
    /// `None` after the server closed the connection.
    stream: Option<SslStream<TcpStream>>,
    /// What TLS agreed on for the last connection opened.
    details: TlsDetails,
    /// [`AsyncTransport::limit_next_exchange`].
    next_limit: Option<Option<Duration>>,
    /// [`AsyncTransport::keep_connection`].
    keeps: bool,
}

impl AsyncHttpsTransport {
    /// Opens a connection to `host:port` and completes the TLS handshake.
    /// Requests go to [`DEFAULT_PATH`] in TTLV until told otherwise.
    pub async fn connect(
        host: &str,
        port: u16,
        config: &TlsConfig,
    ) -> Result<AsyncHttpsTransport, Error> {
        let stream = open(host, port, config).await?;
        Ok(AsyncHttpsTransport {
            details: TlsDetails::of(stream.ssl()),
            stream: Some(stream),
            next_limit: None,
            keeps: false,
            host: host.to_string(),
            port,
            config: config.clone(),
            path: DEFAULT_PATH.to_string(),
            encoding: Encoding::Ttlv,
            names: Naming::default(),
        })
    }

    /// Sends requests to this path instead of `/kmip`.
    pub fn with_path(mut self, path: impl Into<String>) -> AsyncHttpsTransport {
        self.path = path.into();
        self
    }

    /// Writes and reads messages in `encoding` instead of TTLV.
    pub fn with_encoding(mut self, encoding: Encoding) -> AsyncHttpsTransport {
        self.encoding = encoding;
        self
    }

    /// Says which vendors' names are read in JSON and XML messages, and
    /// whether their items are written by name instead of in hexadecimal
    /// (see [`Naming`]). Nothing changes in TTLV.
    pub fn with_naming(mut self, names: Naming) -> AsyncHttpsTransport {
        self.names = names;
        self
    }

    /// One exchange, writing and reading JSON and XML as `naming` says, or
    /// as the transport was told.
    async fn exchange(
        &mut self,
        request: &[u8],
        naming: Option<&Naming>,
    ) -> Result<Received, Error> {
        let names = naming.unwrap_or(&self.names);
        // Taken first: it is for this exchange, whatever happens to it.
        let limit = self
            .next_limit
            .take()
            .unwrap_or(self.config.time_for_exchange());
        let keeps = std::mem::take(&mut self.keeps);
        let limits = self.config.response_limits();
        let timeout = self.config.time_allowed();
        let body: Zeroizing<Vec<u8>> = self.encoding.write(request, names)?;
        let head = request_head(&self.path, &self.host, self.port, self.encoding, body.len())?;
        // Nothing follows a body: no encoding says otherwise.
        let kept = match self.stream.take() {
            Some(mut kept) => still_open(&mut kept, Encoding::Ttlv).await.then_some(kept),
            None => None,
        };
        let mut stream = match kept {
            Some(stream) => stream,
            None if keeps => return Err(crate::client::connection_lost()),
            None => {
                let stream = open(&self.host, self.port, &self.config).await?;
                self.details = TlsDetails::of(stream.ssl());
                stream
            }
        };
        // If this fails or is given up, the connection is dropped, and so
        // closed.
        let response = before(deadline(limit), async {
            write(&mut stream, &[head.as_bytes(), &body], timeout).await?;
            lines::posted(&self.path, body.len(), self.encoding);
            read_response(&mut stream, &limits, timeout).await
        })
        .await?;
        lines::answered(&response);
        let keep_alive = response.keep_alive;
        // After an answer that is not a message the connection is closed.
        let message = response.message(self.encoding);
        if keep_alive && message.is_ok() {
            self.stream = Some(stream);
        } else {
            say_goodbye(&mut stream, timeout).await;
        }
        let message = message?;
        self.encoding.read_keeping_text(message, &limits, names)
    }
}

impl AsyncTransport for AsyncHttpsTransport {
    fn keep_connection(&mut self) {
        self.keeps = true;
    }

    fn encoding(&self) -> Option<Encoding> {
        Some(self.encoding)
    }

    /// Those of the last connection opened: each request may open another,
    /// with the same settings.
    fn tls_details(&self) -> Option<TlsDetails> {
        Some(self.details.clone())
    }

    fn limit_next_exchange(&mut self, limit: Option<Duration>) {
        self.next_limit = Some(limit);
    }

    fn exchange_timeout(&self) -> Option<Duration> {
        self.config.time_for_exchange()
    }

    fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> Exchange<'a> {
        Box::pin(self.exchange(request, None))
    }

    fn exchange_naming<'a>(&'a mut self, request: &'a [u8], naming: &'a Naming) -> Exchange<'a> {
        Box::pin(self.exchange(request, Some(naming)))
    }

    fn close(&mut self) -> Closing<'_> {
        Box::pin(async {
            if let Some(mut stream) = self.stream.take() {
                say_goodbye(&mut stream, self.config.time_allowed()).await;
            }
        })
    }
}

impl fmt::Debug for AsyncHttpsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncHttpsTransport")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("path", &without_query(&self.path))
            .field("encoding", &self.encoding)
            .field("connected", &self.stream.is_some())
            .finish()
    }
}

/// Reads one line of the head of an HTTP message, without its line break.
async fn read_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    timeout: Option<Duration>,
) -> Result<String, Error> {
    let mut line = Vec::new();
    let mut limited = reader.take(MAX_LINE as u64 + 1);
    timed(timeout, limited.read_until(b'\n', &mut line)).await?;
    text_line(line)
}

/// Reads one HTTP response. Without a length, its body is everything until
/// the server closes the connection.
async fn read_response(
    stream: &mut (impl AsyncRead + Unpin),
    limits: &Limits,
    timeout: Option<Duration>,
) -> Result<Response, Error> {
    // Nothing follows a response until the next request is sent: a
    // connection on which something does is not used again.
    let mut reader = BufReader::new(stream);
    // Interim answers (1xx but 101) are skipped, as the synchronous
    // transport skips them (`https::Response::read`).
    let mut interim = 0;
    let (status, reason, version) = loop {
        let (status, reason, version) = status(&read_line(&mut reader, timeout).await?)?;
        if !is_interim(status) {
            break (status, reason, version);
        }
        interim_seen(&mut interim)?;
        let mut head = Head::new(&version);
        loop {
            let line = read_line(&mut reader, timeout).await?;
            if line.is_empty() {
                break;
            }
            head.header(&line)?;
        }
    };
    if status != 200 {
        return Ok(Response::without_body(status, reason));
    }
    let mut head = Head::new(&version);
    loop {
        let line = read_line(&mut reader, timeout).await?;
        if line.is_empty() {
            break;
        }
        head.header(&line)?;
    }

    // A body that grows leaves no copy behind.
    let mut body = Zeroizing::new(Vec::new());
    let mut cut = false;
    match head.body(true, limits)? {
        Body::Chunked => loop {
            let line = read_line(&mut reader, timeout).await?;
            let size = chunk_size(&line, body.len(), limits)?;
            if size == 0 {
                // Trailers, if any, up to the empty line.
                loop {
                    let line = read_line(&mut reader, timeout).await?;
                    if line.is_empty() {
                        break;
                    }
                    head.trailer(&line)?;
                }
                break;
            }
            timed(timeout, read_growing(&mut reader, &mut body, size)).await?;
            chunk_end(&read_line(&mut reader, timeout).await?)?;
        },
        Body::Sized(length) => {
            timed(timeout, read_growing(&mut reader, &mut body, length)).await?;
        }
        Body::ToTheEnd => {
            let mut chunk = Zeroizing::new([0; 8192]);
            loop {
                let read = match timed(timeout, reader.read(&mut chunk[..])).await {
                    Ok(0) => break,
                    Ok(read) => read,
                    // What a connection closed without the TLS notice is
                    // (`From<io::Error> for Error`).
                    Err(Error::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
                        cut = true;
                        break;
                    }
                    Err(error) => return Err(error),
                };
                if read > limits.size() - body.len() {
                    return Err(too_large(limits));
                }
                super::append_erasing(&mut body, &chunk[..read]);
            }
        }
        Body::Empty => {}
    }
    Ok(Response {
        status,
        reason,
        body,
        // What came after it is lost with the reader.
        keep_alive: head.keep_alive && reader.buffer().is_empty(),
        cut,
    })
}

#[cfg(test)]
mod tests {
    use std::task::Context;

    use super::*;

    /// Gives what it has, then nothing, and keeps the most it was asked for.
    struct Announced<'a> {
        sent: &'a [u8],
        most: usize,
    }

    impl AsyncRead for Announced<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.most = self.most.max(out.remaining());
            Pin::new(&mut self.sent).poll_read(context, out)
        }
    }

    /// One that is quiet is open also for a task that has no reads left, as one of
    /// many calls awaited together; the time ends a look that never sees the end.
    #[tokio::test]
    async fn a_look_at_a_connection_has_a_time() {
        use crate::transport::tls::tests::with_a_key;
        use openssl::ssl::SslMethod;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).await;
        let accepted = listener.accept().await.unwrap().0;
        let mut client = SslStream::new(with_a_key(SslMethod::tls_client()), tcp.unwrap()).unwrap();
        let mut server = SslStream::new(with_a_key(SslMethod::tls_server()), accepted).unwrap();
        let (connected, served) = tokio::join!(
            Pin::new(&mut client).connect(),
            Pin::new(&mut server).accept()
        );
        connected.unwrap();
        served.unwrap();

        for (limit, open) in [(LOOK_TIME, true), (Duration::ZERO, false)] {
            tokio::task::yield_now().await;
            std::future::poll_fn(|context| {
                while has_budget_remaining() {
                    let step = std::pin::pin!(tokio::task::coop::consume_budget());
                    let _ = step.poll(context);
                }
                Poll::Ready(())
            })
            .await;
            let found = still_open_within(&mut client, Encoding::Ttlv, limit).await;
            assert_eq!(found, open, "{limit:?}");
        }
        drop(server);
        let until = Instant::now() + Duration::from_secs(10);
        while still_open(&mut client, Encoding::Ttlv).await {
            assert!(Instant::now() < until, "still open");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn an_announced_length_reserves_nothing_before_it_arrives() {
        let limits = Limits::default();
        let length = limits.max_message_size;
        let mut ttlv = vec![0x42, 0x00, 0x7B, 0x01];
        ttlv.extend_from_slice(&u32::try_from(length - 8).unwrap().to_be_bytes());
        let sized = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n");
        let chunk = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{length:x}\r\n");
        for (what, head) in [
            ("TTLV", ttlv.as_slice()),
            ("Content-Length", sized.as_bytes()),
            ("chunk", chunk.as_bytes()),
        ] {
            for arrived in [0, 100_000] {
                let mut sent = head.to_vec();
                sent.resize(head.len() + arrived, 7);
                let mut stream = Announced {
                    sent: &sent,
                    most: 0,
                };
                let failed = if what == "TTLV" {
                    let read = read_message(&mut stream, Encoding::Ttlv, &limits, None);
                    read.await.err()
                } else {
                    read_response(&mut stream, &limits, None).await.err()
                };
                assert!(
                    matches!(&failed, Some(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof),
                    "{what}: {failed:?}"
                );
                assert!(
                    stream.most <= arrived.max(8192) * 2,
                    "{what}: asked for {} bytes when {arrived} had arrived",
                    stream.most
                );
            }
        }
        // One that does arrive is read whole.
        ttlv.resize(length, 7);
        let read = read_message(&mut ttlv.as_slice(), Encoding::Ttlv, &limits, None).await;
        assert_eq!(read.unwrap().0.as_slice(), ttlv);
    }
}
