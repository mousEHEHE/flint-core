//! Agent forwarding (`ssh -A`): the server opens an `auth-agent@openssh.com`
//! channel for every request a program on it makes to `$SSH_AUTH_SOCK`, and
//! each one is joined to a new connection to the local agent. Keys never
//! leave the agent; it only signs.

use russh::client::{ChannelOpenHandle, Msg};
use russh::{Channel, ChannelOpenFailure};

pub(crate) async fn join_to_agent(channel: Channel<Msg>, reply: ChannelOpenHandle) {
    let mut agent = match crate::ssh_agent::connect().await {
        Ok(agent) => agent,
        Err(e) => {
            tracing::warn!(%e, "agent forwarding: no local SSH agent to forward to");
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
            return;
        }
    };
    reply.accept().await;
    tracing::debug!(id = ?channel.id(), "forwarded agent request");
    // Dropping the stream closes the channel.
    let mut server = channel.into_stream();
    if let Err(e) = tokio::io::copy_bidirectional(&mut server, &mut agent).await {
        tracing::debug!(%e, "forwarded agent request ended");
    }
}
