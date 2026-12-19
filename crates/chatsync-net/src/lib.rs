pub mod hub;
pub mod lan;
pub mod pairing;
pub mod s3;
pub mod updater;

pub use hub::LocalHubMailbox;
pub use lan::{send_pack_lan, spawn_lan_discovery, spawn_lan_server, DiscoveredPeer, LanMessage};
pub use pairing::{
    open_vault_key_for_pair, pair_connect_and_send, read_pair_body, seal_accept_proof,
    seal_vault_key_for_pair, verify_accept_proof, write_pair_frame, EphemeralPairKey,
    PairWireMsg, PAIR_MAGIC,
};
pub use s3::{GetObjectResult, S3Error, S3MailboxClient};
pub use updater::{
    is_newer_version, is_writable_installer_dir, parse_semver, spawn_installer_update,
    ReleaseAssetInfo, ReleaseInfo, UpdateCheckOutcome, UpdateClient,
};

use chatsync_core::SyncMode;

/// Decide the fastest, cheapest route for the current flush.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteDecision {
    DirectLanOnly,
    LanHubOnly,
    CloudR2Only,
    WaitOffline,
    Paused,
}

pub fn choose_route(
    mode: SyncMode,
    has_lan_peer: bool,
    has_lan_hub: bool,
    has_cloud: bool,
    cloud_circuit_tripped: bool,
    force_cloud_checkpoint: bool,
) -> RouteDecision {
    let cloud_ok = has_cloud && !cloud_circuit_tripped;
    match mode {
        SyncMode::Paused => RouteDecision::Paused,
        SyncMode::LanOnly => {
            if has_lan_peer {
                RouteDecision::DirectLanOnly
            } else if has_lan_hub {
                RouteDecision::LanHubOnly
            } else {
                RouteDecision::WaitOffline
            }
        }
        SyncMode::CloudOnly => {
            if cloud_ok {
                RouteDecision::CloudR2Only
            } else {
                RouteDecision::WaitOffline
            }
        }
        SyncMode::Auto => {
            if force_cloud_checkpoint && cloud_ok {
                return RouteDecision::CloudR2Only;
            }
            if has_lan_peer {
                RouteDecision::DirectLanOnly
            } else if has_lan_hub {
                RouteDecision::LanHubOnly
            } else if cloud_ok {
                RouteDecision::CloudR2Only
            } else {
                RouteDecision::WaitOffline
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_prefers_lan_over_cloud_when_two_pcs_awake() {
        assert_eq!(
            choose_route(SyncMode::Auto, true, false, true, false, false),
            RouteDecision::DirectLanOnly
        );
        // Lazy checkpoint explicitly flushes to R2 for closed-PC handoff.
        assert_eq!(
            choose_route(SyncMode::Auto, true, false, true, false, true),
            RouteDecision::CloudR2Only
        );
        // Peer closed -> falls back seamlessly to R2.
        assert_eq!(
            choose_route(SyncMode::Auto, false, false, true, false, false),
            RouteDecision::CloudR2Only
        );
        // Circuit breaker prevents runaway R2 charges.
        assert_eq!(
            choose_route(SyncMode::Auto, false, false, true, true, false),
            RouteDecision::WaitOffline
        );
        // LAN-only strictly blocks R2 even when peer offline.
        assert_eq!(
            choose_route(SyncMode::LanOnly, false, false, true, false, false),
            RouteDecision::WaitOffline
        );
        // Cloud-only bypasses broken hotel Wi-Fi LAN peers.
        assert_eq!(
            choose_route(SyncMode::CloudOnly, true, false, true, false, false),
            RouteDecision::CloudR2Only
        );
    }
}
