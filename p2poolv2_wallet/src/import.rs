// SPDX-FileCopyrightText: 2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Import descriptors into a wallet tied to a P2Poolv2 Electrum server's
//! share chain.
//!
//! Import only orders the steps. The wallet checks the descriptors and owns
//! the database, including the saved Electrum config, and the Electrum module
//! reads the chain identity.

use crate::electrum::{ElectrumError, fetch_chain_identity};
use crate::{ElectrumConfig, Wallet, WalletDescriptors, WalletError};
use bitcoin::Network;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;
use tracing::warn;

/// Errors produced when importing a wallet.
#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    /// The descriptors or network were rejected, a file already exists at
    /// the wallet path, or the wallet could not be created.
    #[error(transparent)]
    Wallet(#[from] WalletError),
    /// The chain identity could not be read from the Electrum server.
    #[error(transparent)]
    Electrum(#[from] ElectrumError),
    /// The wallet path or its parent directory could not be accessed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Create a wallet at `path` from descriptors, tied to the share chain a
/// P2Poolv2 Electrum server reports, and save `electrum_config` with it.
///
/// The network, the descriptors and the path are checked before the server is
/// contacted, and the server must be on `network`. A descriptor with private
/// keys is logged as a warning, and the wallet saves only its public
/// descriptor. Anything already at
/// `path`, including a dangling symbolic link or a wallet another import
/// created meanwhile, is reported as `WalletError::AlreadyExists` and left
/// unchanged. Missing parent directories are created, and stay if the import
/// fails. The wallet creates and cleans up its own file.
pub fn import_wallet(
    path: &Path,
    descriptor: &str,
    change_descriptor: Option<&str>,
    network: Network,
    electrum_config: &ElectrumConfig,
) -> Result<(), ImportError> {
    //* Check the network and descriptors, warn about private keys, and refuse an occupied path, all before contacting the server.
    let descriptors = WalletDescriptors::parse(descriptor, change_descriptor, network)?;
    if descriptors.keychain_with_private_keys().is_some() {
        warn!(
            "The descriptor contains private keys. The wallet saves only the public descriptor, so the private keys are not kept after this import."
        );
    }
    if path_is_occupied(path)? {
        return Err(ImportError::Wallet(WalletError::AlreadyExists));
    }

    //* Pin the share chain genesis the Electrum server reports for `network`.
    let chain = fetch_chain_identity(&electrum_config.url, network)?;

    //* Create the wallet with its Electrum config at `path`, then close it.
    if let Some(directory) = path.parent() {
        fs::create_dir_all(directory)?;
    }
    Wallet::create_from_descriptors(
        path,
        descriptors,
        chain.sharechain_genesis_hash,
        Some(electrum_config),
    )?;
    Ok(())
}

/// Whether anything, including a dangling symbolic link, exists at `path`.
fn path_is_occupied(path: &Path) -> Result<bool, ImportError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(ImportError::Io(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroUsize;
    use tempfile::tempdir;

    const RECEIVE: &str = "tr(79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)";

    #[test]
    fn import_rejects_an_occupied_path_and_leaves_the_file_unchanged() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("wallet.sqlite");
        let electrum_config = ElectrumConfig {
            url: "tcp://127.0.0.1:1".to_owned(),
            batch_size: NonZeroUsize::new(10).unwrap(),
        };
        fs::write(&path, b"not a wallet").unwrap();
        //* The path is reported as taken before the server is contacted, and the file keeps its bytes.
        assert!(matches!(
            import_wallet(&path, RECEIVE, None, Network::Signet, &electrum_config),
            Err(ImportError::Wallet(WalletError::AlreadyExists))
        ));
        assert_eq!(fs::read(&path).unwrap(), b"not a wallet");
    }
}
