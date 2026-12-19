use crate::crypto::VaultKey;
use keyring::Entry;
use thiserror::Error;

const SERVICE: &str = "chatsync";
const VAULT_KEY_USER: &str = "vault_key";
const CLOUD_SECRET_USER: &str = "cloud_secret_access_key";

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("OS keyring error: {0}")]
    Keyring(#[from] keyring::Error),
    #[error("invalid stored vault key: {0}")]
    InvalidKey(String),
}

pub fn store_secret(name: &str, value: &str) -> Result<(), SecretError> {
    let entry = Entry::new(SERVICE, name)?;
    entry.set_password(value)?;
    Ok(())
}

pub fn load_secret(name: &str) -> Result<Option<String>, SecretError> {
    let entry = Entry::new(SERVICE, name)?;
    match entry.get_password() {
        Ok(val) => Ok(Some(val)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn delete_secret(name: &str) -> Result<(), SecretError> {
    let entry = Entry::new(SERVICE, name)?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub fn load_or_create_vault_key(home_scoped_id: &str) -> Result<VaultKey, SecretError> {
    let account = format!("{VAULT_KEY_USER}:{home_scoped_id}");
    if let Some(code) = load_secret(&account)? {
        return VaultKey::from_pairing_code(&code)
            .map_err(|e| SecretError::InvalidKey(e.to_string()));
    }
    let key = VaultKey::generate();
    store_secret(&account, &key.to_pairing_code())?;
    Ok(key)
}

pub fn save_vault_key(home_scoped_id: &str, key: &VaultKey) -> Result<(), SecretError> {
    let account = format!("{VAULT_KEY_USER}:{home_scoped_id}");
    store_secret(&account, &key.to_pairing_code())
}

pub fn store_cloud_secret(home_scoped_id: &str, secret: &str) -> Result<(), SecretError> {
    let account = format!("{CLOUD_SECRET_USER}:{home_scoped_id}");
    store_secret(&account, secret)
}

pub fn load_cloud_secret(home_scoped_id: &str) -> Result<Option<String>, SecretError> {
    let account = format!("{CLOUD_SECRET_USER}:{home_scoped_id}");
    load_secret(&account)
}
