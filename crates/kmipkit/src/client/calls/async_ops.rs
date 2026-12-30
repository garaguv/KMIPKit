//! Asynchronous operation tracking helpers (*Poll*, *Cancel*, *Process*,
//! *Query Asynchronous Requests*).

use std::io;
use std::time::{Duration, Instant};

use super::Call;
use crate::client::{Client, Error};
use crate::protocol::operations::{Operation, Response};
use crate::spec::AsynchronousIndicator;
use crate::transport;

/// Options controlling [`Client::poll_until_done`] and [`Call::send_and_wait`].
#[derive(Debug, Clone)]
pub struct AsyncPollOptions {
    /// Delay between consecutive *Poll* requests (default: 250 ms).
    pub poll_interval: Duration,
    /// Overall wall-clock timeout waiting for completion (default: 60 s).
    pub timeout: Duration,
    /// Optional cap on the number of *Poll* attempts (`None` = unlimited within `timeout`).
    pub max_attempts: Option<usize>,
    /// If true, sends *Process* once before polling (KMIP 2.1 / 3.0).
    pub trigger_process: bool,
}

impl Default for AsyncPollOptions {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_millis(250),
            timeout: Duration::from_secs(60),
            max_attempts: None,
            trigger_process: false,
        }
    }
}

impl AsyncPollOptions {
    /// Creates default polling options (250 ms interval, 60 s timeout).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the delay between *Poll* attempts.
    pub fn poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    /// Sets the maximum total time to wait for completion.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets an upper bound on the number of *Poll* requests.
    pub fn max_attempts(mut self, attempts: usize) -> Self {
        self.max_attempts = Some(attempts);
        self
    }

    /// Sends *Process* once before polling (for servers that hold queued jobs).
    pub fn trigger_process(mut self, trigger: bool) -> Self {
        self.trigger_process = trigger;
        self
    }
}

impl Client {
    /// Polls an asynchronous operation until it completes, fails, or times out,
    /// decoding the completed *Poll* payload into the typed response `R`.
    pub fn poll_until_done<R: Response>(
        &mut self,
        correlation_value: impl Into<Vec<u8>>,
        options: AsyncPollOptions,
    ) -> Result<R, Error> {
        let corr = correlation_value.into();
        if options.trigger_process {
            let _ = self.process(corr.clone()).send()?;
        }
        let deadline = Instant::now() + options.timeout;
        let mut attempts: usize = 0;
        loop {
            attempts += 1;
            match self.poll(corr.clone()).send() {
                Ok(polled) => {
                    return polled
                        .response::<R>(self.version())
                        .map_err(Error::InvalidResponse);
                }
                Err(Error::Pending(_)) => {
                    if let Some(max) = options.max_attempts
                        && attempts >= max
                    {
                        return Err(Error::Transport(transport::Error::Io(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!(
                                "asynchronous KMIP operation still pending after {attempts} poll attempts"
                            ),
                        ))));
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(Error::Transport(transport::Error::Io(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "asynchronous KMIP operation timed out while polling",
                        ))));
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    let sleep_for = options.poll_interval.min(remaining);
                    if !sleep_for.is_zero() {
                        std::thread::sleep(sleep_for);
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }
}

impl<O: Operation> Call<'_, O> {
    /// Sends this call (setting `AsynchronousIndicator::Optional` if unset)
    /// and automatically polls until completion if the server returns
    /// [`Error::Pending`].
    pub fn send_and_wait(mut self, options: AsyncPollOptions) -> Result<O::Response, Error> {
        if self.options.asynchronous.is_none() {
            self.options.asynchronous = Some(AsynchronousIndicator::Optional);
        }
        let client = self.client;
        match client.send_one(&self.request, &self.options) {
            Ok(resp) => Ok(resp),
            Err(Error::Pending(corr)) => client.poll_until_done::<O::Response>(corr, options),
            Err(err) => Err(err),
        }
    }
}
