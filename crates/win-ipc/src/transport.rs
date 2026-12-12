use super::{
    async_frame::{read_body, read_frame, read_prefix, timed_out, write_frame},
    Frame, FrameError, INTERNAL_V2_VERSION, PROTOCOL_VERSION,
};
use std::{io, os::windows::io::AsHandle, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::NamedPipeServer,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{sleep, timeout},
};
use win_common::cancel_pipe_io;
pub use win_common::{PipeEndpoint, PipePeer};

const RESPONSE_ACK: u8 = 0x06;
const MAX_ACTIVE_REQUESTS: usize = 15;
const CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(25);
const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_PIPE_BUSY: i32 = 231;

/// A broker listener. Creates the first named pipe instance at bind time.
pub struct PipeListener {
    endpoint: PipeEndpoint,
    listener: NamedPipeServer,
    permits: Arc<Semaphore>,
    agent: Option<win_common::ServicePeer>,
}

impl PipeListener {
    pub fn bind_broker() -> io::Result<Self> {
        Self::bind(PipeEndpoint::Broker, None)
    }

    pub fn bind_internal(agent_image: impl Into<PathBuf>) -> io::Result<Self> {
        Self::bind(
            PipeEndpoint::Internal,
            Some(win_common::ServicePeer::internal_agent(agent_image)?),
        )
    }

    pub fn bind_internal_v2(agent_image: impl Into<PathBuf>) -> io::Result<Self> {
        Self::bind(
            PipeEndpoint::InternalV2,
            Some(win_common::ServicePeer::internal_agent(agent_image)?),
        )
    }

    fn bind(endpoint: PipeEndpoint, agent: Option<win_common::ServicePeer>) -> io::Result<Self> {
        Ok(Self {
            endpoint,
            listener: endpoint.first_instance()?,
            permits: Arc::new(Semaphore::new(MAX_ACTIVE_REQUESTS)),
            agent,
        })
    }

    /// Accepts a connection within the deadline and reserves one in-flight slot.
    /// Call receive promptly, or drop the returned connection to free its slot.
    pub async fn accept(&mut self, wait: Duration) -> io::Result<PendingRequest> {
        timeout(wait, async {
            let permit = self
                .permits
                .clone()
                .acquire_owned()
                .await
                .map_err(io::Error::other)?;
            self.listener.connect().await?;
            // Keep the name claimed continuously, including during request handling.
            let successor = match self.endpoint.next_instance(&self.listener) {
                Ok(instance) => instance,
                Err(error) => {
                    let _ = self.listener.disconnect();
                    return Err(error);
                }
            };
            let connection = std::mem::replace(&mut self.listener, successor);
            Ok(PendingRequest {
                connection: Connection(connection),
                permit,
                endpoint: self.endpoint,
                agent: self.agent.clone(),
            })
        })
        .await
        .map_err(|_| timed_out())?
    }
}

pub struct PendingRequest {
    connection: Connection<NamedPipeServer>,
    permit: OwnedSemaphorePermit,
    endpoint: PipeEndpoint,
    agent: Option<win_common::ServicePeer>,
}

impl PendingRequest {
    /// Reads a bounded frame and authenticates the Windows peer before
    /// making the payload available to the application.
    pub async fn receive(mut self, wait: Duration) -> Result<PipeRequest, FrameError> {
        let version = version(self.endpoint);
        let (peer, frame) = if self.endpoint == PipeEndpoint::InternalV2 {
            // Windows impersonates the client of the most recent read. Read
            // only the small prefix before authenticating the service.
            timeout(wait, async {
                let length = read_prefix(&mut self.connection.0, version).await?;
                let peer = self.authenticate()?;
                let frame = read_body(&mut self.connection.0, version, length).await?;
                Ok::<_, FrameError>((peer, frame))
            })
            .await
            .map_err(|_| timed_out())??
        } else {
            let frame =
                super::async_frame::read_frame_with_timeout(&mut self.connection.0, wait, version)
                    .await?;
            (self.authenticate()?, frame)
        };
        Ok(PipeRequest {
            connection: self.connection,
            _permit: self.permit,
            peer,
            frame,
        })
    }

    fn authenticate(&self) -> io::Result<PipePeer> {
        let peer = PipePeer::capture(&self.connection.0)?;
        if let Some(agent) = &self.agent {
            agent.verify_agent(&peer)?;
        } else if peer.identity.session_id == 0
            || !peer.identity.is_interactive()
            || peer.identity.logon_sid().is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "broker caller must be in an interactive logon session",
            ));
        }
        Ok(peer)
    }
}

pub struct PipeRequest {
    connection: Connection<NamedPipeServer>,
    _permit: OwnedSemaphorePermit,
    peer: PipePeer,
    frame: Frame,
}

impl PipeRequest {
    pub fn peer(&self) -> &PipePeer {
        &self.peer
    }

    pub fn frame(&self) -> &Frame {
        &self.frame
    }

    /// Returns one response, waiting for the peer's delivery acknowledgement.
    pub async fn respond(mut self, response: &Frame, wait: Duration) -> Result<(), FrameError> {
        response.require_version(self.frame.version())?;
        response.require_codec(self.frame.codec())?;
        timeout(wait, async {
            write_frame(&mut self.connection.0, response).await?;
            if self.connection.0.read_u8().await? != RESPONSE_ACK {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid response acknowledgement",
                )
                .into());
            }
            Ok(())
        })
        .await
        .map_err(|_| timed_out())?
    }
}

#[derive(Clone, Debug)]
pub struct PipeClient {
    endpoint: PipeEndpoint,
    broker: win_common::ServicePeer,
}

impl PipeClient {
    pub fn broker() -> Self {
        Self {
            endpoint: PipeEndpoint::Broker,
            broker: win_common::ServicePeer::broker(),
        }
    }

    pub fn internal(broker_image: impl Into<PathBuf>) -> io::Result<Self> {
        Ok(Self {
            endpoint: PipeEndpoint::Internal,
            broker: win_common::ServicePeer::internal_broker(broker_image)?,
        })
    }

    pub fn internal_v2(broker_image: impl Into<PathBuf>) -> io::Result<Self> {
        Ok(Self {
            endpoint: PipeEndpoint::InternalV2,
            broker: win_common::ServicePeer::internal_broker(broker_image)?,
        })
    }

    /// Performs one authenticated exchange with a deadline covering connection,
    /// request, response, and acknowledgement.
    pub async fn exchange(&self, request: &Frame, wait: Duration) -> Result<Frame, FrameError> {
        let version = version(self.endpoint);
        request.require_version(version)?;
        timeout(wait, async {
            let mut pipe = loop {
                match self.endpoint.open_client() {
                    Ok(pipe) => break Connection(pipe),
                    Err(err)
                        if matches!(
                            err.raw_os_error(),
                            Some(ERROR_FILE_NOT_FOUND | ERROR_PIPE_BUSY)
                        ) =>
                    {
                        sleep(CONNECT_RETRY_INTERVAL).await;
                    }
                    Err(err) => return Err(err.into()),
                }
            };
            self.endpoint.verify_server(&pipe.0, &self.broker)?;
            write_frame(&mut pipe.0, request).await?;
            let response = read_frame(&mut pipe.0, version).await?;
            response.require_codec(request.codec())?;
            pipe.0.write_u8(RESPONSE_ACK).await?;
            // Wait for server closure after ACK. This also ensures the queued
            // overlapped write completes before the client drops its handle.
            match pipe.0.read_u8().await {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
                    ) =>
                {
                    Ok(response)
                }
                Err(error) => Err(error.into()),
                Ok(_) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected bytes after IPC response",
                )
                .into()),
            }
        })
        .await
        .map_err(|_| timed_out())?
    }
}

struct Connection<T: AsHandle>(T);

impl<T: AsHandle> Drop for Connection<T> {
    fn drop(&mut self) {
        cancel_pipe_io(&self.0);
    }
}

fn version(endpoint: PipeEndpoint) -> u8 {
    match endpoint {
        PipeEndpoint::InternalV2 => INTERNAL_V2_VERSION,
        PipeEndpoint::Broker | PipeEndpoint::Internal => PROTOCOL_VERSION,
    }
}
