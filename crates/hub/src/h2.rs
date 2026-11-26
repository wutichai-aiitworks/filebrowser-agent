//! gRPC client over exactly one, already-established HTTP/2 connection.
//!
//! tonic's own `Channel` dials (and redials) by address. A hub session must
//! instead reuse the single connection the agent dialled, and must never
//! open a new one. So the generated clients run on [`H2Channel`], a thin
//! tower `Service` over hyper's HTTP/2 `SendRequest` for that connection.
//! When the connection ends, every call fails, and a new session needs the
//! agent to reconnect.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use fbagent_core::limits::{KEEPALIVE_INTERVAL, KEEPALIVE_TIMEOUT, MAX_HEADER_BYTES};
use hyper::body::Incoming;
use hyper::client::conn::http2::{self, Connection, SendRequest};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tonic::body::Body;
use tonic::codegen::Service;
use tonic::codegen::http::{Request, Response};

/// A cloneable gRPC transport over one HTTP/2 client connection.
#[derive(Clone, Debug)]
pub struct H2Channel(SendRequest<Body>);

type ResponseFuture =
    Pin<Box<dyn Future<Output = Result<Response<Incoming>, hyper::Error>> + Send>>;

impl Service<Request<Body>> for H2Channel {
    type Response = Response<Incoming>;
    type Error = hyper::Error;
    type Future = ResponseFuture;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        Box::pin(self.0.send_request(req))
    }
}

/// The connection future; it must be polled (spawned) for calls to make
/// progress, and dropping it closes the connection.
pub type H2Connection<T> = Connection<TokioIo<T>, Body, TokioExecutor>;

/// Runs the HTTP/2 client handshake on `io` with the protocol's caps and
/// keepalive. Server push stays disabled (hyper's client default), so the
/// peer cannot open streams towards us either.
pub async fn handshake<T>(io: T) -> Result<(H2Channel, H2Connection<T>), hyper::Error>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut b = http2::Builder::new(TokioExecutor::new());
    b.timer(TokioTimer::new())
        .max_header_list_size(MAX_HEADER_BYTES)
        .keep_alive_interval(KEEPALIVE_INTERVAL)
        .keep_alive_timeout(KEEPALIVE_TIMEOUT)
        .keep_alive_while_idle(true);
    let (send, conn) = b.handshake(TokioIo::new(io)).await?;
    Ok((H2Channel(send), conn))
}
