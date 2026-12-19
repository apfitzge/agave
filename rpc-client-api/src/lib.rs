#![allow(clippy::arithmetic_side_effects)]

pub mod client_error;
pub mod custom_error;
pub mod response;
pub use solana_rpc_client_types::{config, error_object, filter, request};

#[cfg(test)]
mod tests {
    use crate::config::{RpcBlockConfig, RpcTransactionConfig};

    #[test]
    fn test_omit_signatures_config_reexport() {
        let block_cfg: RpcBlockConfig =
            serde_json::from_str(r#"{"omitSignatures":true}"#).unwrap();
        assert_eq!(block_cfg.omit_signatures, Some(true));

        let tx_cfg: RpcTransactionConfig =
            serde_json::from_str(r#"{"omitSignatures":true}"#).unwrap();
        assert_eq!(tx_cfg.omit_signatures, Some(true));
    }
}
