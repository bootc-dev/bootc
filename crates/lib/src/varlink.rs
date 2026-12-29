//! [Varlink](https://varlink.org) interface for driving bootc from other programs.
//!
//! There is no daemon: the client starts its own bootc process with a
//! connected socket, following the systemd socket activation protocol, and
//! the process exits once that connection closes. This is what
//! `varlinkctl call exec:/usr/bin/bootc ...` does.

use std::os::fd::{FromRawFd as _, IntoRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;

use anyhow::{Context as _, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use zlink::introspect;

use crate::spec::Host;

/// `Host` can't be described in the varlink IDL: `ImageSignature` has a
/// variant with data, and `grub-cc` isn't a valid name there. Declare it as an
/// untyped object; its format is the JSON schema of `bootc status --json`.
impl introspect::Type for Host {
    const TYPE: &'static zlink::idl::Type<'static> = &zlink::idl::Type::ForeignObject;
}

/// Reply to `containers.bootc.GetStatus`.
#[derive(Debug, Serialize, Deserialize, introspect::Type)]
struct GetStatusReply {
    /// The same object as `bootc status --json --format-version=1`, described
    /// by host-v1.schema.json in the bootc documentation
    status: Host,
}

/// Errors of the `containers.bootc` interface.
#[derive(Debug, zlink::ReplyError, introspect::ReplyError)]
#[zlink(interface = "containers.bootc")]
enum Error {
    /// The operation failed
    Failed {
        /// Human-readable description of the failure, not meant to be parsed
        message: String,
    },
}

impl From<anyhow::Error> for Error {
    fn from(e: anyhow::Error) -> Self {
        Self::Failed {
            message: format!("{e:#}"),
        }
    }
}

// Calls that don't fit the methods below, such as an unknown method with
// parameters, close the connection instead of getting an error reply. The fix
// is in zlink, after 0.10.2: https://github.com/z-galaxy/zlink/issues/392
#[derive(Debug)]
struct Service;

#[zlink::service(
    interface = "containers.bootc",
    vendor = "containers",
    product = "bootc",
    version = env!("CARGO_PKG_VERSION"),
    url = "https://bootc.dev"
)]
impl Service {
    /// Get the status of the host. On a booted host, this requires root
    async fn get_status(&self) -> Result<GetStatusReply, Error> {
        let status = crate::status::get_host().await?;
        Ok(GetStatusReply { status })
    }
}

/// Take the socket passed by the process that activated us, if any.
fn activation_socket() -> Result<Option<UnixStream>> {
    let fds = libsystemd::activation::receive_descriptors(true)
        .map_err(|e| anyhow!("Receiving activation file descriptors: {e}"))?;
    let Some(fd) = fds.into_iter().next() else {
        return Ok(None);
    };
    // SAFETY: The activation protocol gives us ownership of this descriptor,
    // and `into_raw_fd` consumed the only other handle to it.
    #[allow(unsafe_code)]
    let fd = unsafe { OwnedFd::from_raw_fd(fd.into_raw_fd()) };
    Ok(Some(fd.into()))
}

/// Serve varlink on `socket` until the client disconnects.
async fn serve(socket: UnixStream) -> Result<()> {
    ensure!(
        !rustix::net::sockopt::socket_acceptconn(&socket)?,
        "The activation socket is a listening one, but bootc needs a connected one; \
         a systemd socket unit must set Accept=yes"
    );
    socket.set_nonblocking(true)?;
    let socket = tokio::net::UnixStream::from_std(socket)?;
    let socket = zlink::tokio::unix::Stream::try_from(socket)?;
    zlink::Server::new(zlink::ReadyListener::new(socket), Service)
        .run()
        .await
        .context("Serving varlink")
}

/// If this process was started with an activation socket, serve varlink on it
/// and return `true` once the client is done.
pub(crate) async fn serve_if_activated() -> Result<bool> {
    if std::env::var_os("LISTEN_FDS").is_none() {
        return Ok(false);
    }
    // This may re-execute the process, so it must come before we take the
    // socket: doing that sets close-on-exec on it and clears `LISTEN_FDS`.
    if let Err(e) = crate::status::prepare_for_status() {
        // The methods that need this will fail the same way, and report it to
        // the client.
        tracing::debug!("Preparing to serve varlink: {e:#}");
    }
    let Some(socket) = activation_socket()? else {
        return Ok(false);
    };
    serve(socket).await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Talk to an in-process server the way a client does: NUL-terminated
    /// JSON messages on a socket, then disconnect.
    async fn call(method: &str, parameters: serde_json::Value) -> Result<serde_json::Value> {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

        let (client, server) = UnixStream::pair()?;
        client.set_nonblocking(true)?;
        let client = tokio::net::UnixStream::from_std(client)?;
        let request = serde_json::json!({ "method": method, "parameters": parameters });
        let exchange = async move {
            let mut client = BufReader::new(client);
            client.write_all(request.to_string().as_bytes()).await?;
            client.write_all(b"\0").await?;
            let mut reply = Vec::new();
            client.read_until(b'\0', &mut reply).await?;
            ensure!(reply.pop() == Some(b'\0'), "Truncated reply");
            serde_json::from_slice(&reply).context("Parsing reply")
        };
        // This only returns if the server stops once the client disconnects.
        let (served, reply) = tokio::join!(serve(server), exchange);
        served?;
        reply
    }

    #[tokio::test]
    async fn test_introspection() -> Result<()> {
        let info = call("org.varlink.service.GetInfo", serde_json::json!({})).await?;
        assert_eq!(info["parameters"]["product"], "bootc");
        assert_eq!(
            info["parameters"]["interfaces"],
            serde_json::json!(["containers.bootc", "org.varlink.service"])
        );

        let description = call(
            "org.varlink.service.GetInterfaceDescription",
            serde_json::json!({ "interface": "containers.bootc" }),
        )
        .await?;
        let description = description["parameters"]["description"].as_str().unwrap();
        for expected in [
            "interface containers.bootc",
            "method GetStatus() -> (",
            "status: object",
            "error Failed (",
        ] {
            assert!(
                description.contains(expected),
                "{expected:?} not in {description}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_listening_socket() -> Result<()> {
        let td = tempfile::tempdir()?;
        let listener = std::os::unix::net::UnixListener::bind(td.path().join("sock"))?;
        let err = serve(OwnedFd::from(listener).into()).await.unwrap_err();
        assert!(err.to_string().contains("Accept=yes"), "{err:#}");
        Ok(())
    }
}
