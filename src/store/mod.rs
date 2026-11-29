mod fd;
mod gpg;
mod metadata;

use std::{
    collections::BTreeMap,
    io,
    os::fd::{AsRawFd, OwnedFd},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rand::{distributions::Alphanumeric, Rng};
use tokio::sync::Mutex;
use tracing::warn;
use zeroize::Zeroizing;

pub use gpg::{Gpg, MAX_SECRET_BYTES};
pub use metadata::{
    validate_alias, validate_attributes, validate_id, validate_label, CollectionMeta, ItemMeta,
    Metadata, DEFAULT_ALIAS, DEFAULT_COLLECTION_ID, DEFAULT_COLLECTION_LABEL, MAX_ATTRIBUTES,
    MAX_ATTR_KEY_BYTES, MAX_ATTR_VALUE_BYTES, MAX_COLLECTIONS, MAX_ITEMS_PER_COLLECTION,
    MAX_LABEL_BYTES, METADATA_VERSION,
};

use crate::{Error, Result};

const METADATA_FILE: &str = "metadata.json";
const METADATA_TEMP_PREFIX: &str = ".tmp-metadata-";
const ITEM_TEMP_PREFIX: &str = ".tmp-item-";
const MAX_METADATA_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_GPG_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_RECIPIENTS: usize = 64;
const MAX_RECIPIENTS_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub struct Store {
    root: Arc<OwnedFd>,
    path: PathBuf,
    meta: Mutex<Metadata>,
    gpg_timeout: Duration,
    // A GPG store cannot prove that its secret key is usable without running
    // gpg. Start pessimistic and clear the flag only after a real decryption,
    // so clients see Locked=true and call Unlock instead of assuming that an
    // empty result means "no password".
    locked: AtomicBool,
    unlock_lock: Mutex<()>,
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub metadata: Metadata,
}

impl Store {
    pub fn open(path: PathBuf) -> Result<Self> {
        Self::open_with_timeout(path, DEFAULT_GPG_TIMEOUT)
    }

    pub fn open_with_timeout(path: PathBuf, gpg_timeout: Duration) -> Result<Self> {
        if !path.is_absolute() {
            return Err(Error::Store("store path must be absolute".into()));
        }
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| Error::Store(format!("cannot stat store {}: {e}", path.display())))?;
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
            return Err(Error::Store(format!(
                "{} is not a real directory",
                path.display()
            )));
        }
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err(Error::Store(format!(
                "{} is not owned by this user",
                path.display()
            )));
        }
        let root = fd::open_dir_path(&path)
            .map_err(|e| Error::Store(format!("cannot open store {}: {e}", path.display())))?;
        let stat = fd::fstat(root.as_raw_fd())?;
        if stat.st_mode & 0o777 != 0o700 {
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .map_err(|e| Error::Store(format!("cannot tighten store permissions: {e}")))?;
        }
        if stat.st_uid != unsafe { libc::geteuid() } {
            return Err(Error::Store(format!(
                "{} is not owned by this user",
                path.display()
            )));
        }

        let root = Arc::new(root);
        cleanup_temp_files(root.as_raw_fd())?;
        let scanned = scan_store(root.as_raw_fd())?;
        let metadata = match load_metadata(root.as_raw_fd())? {
            Some(metadata) => {
                let mut metadata = metadata;
                if !metadata.collections.contains_key(DEFAULT_COLLECTION_ID) {
                    let now = now();
                    metadata.collections.insert(
                        DEFAULT_COLLECTION_ID.to_string(),
                        CollectionMeta {
                            label: DEFAULT_COLLECTION_LABEL.to_string(),
                            created: now,
                            modified: now,
                            items: BTreeMap::new(),
                        },
                    );
                    metadata
                        .aliases
                        .insert(DEFAULT_ALIAS.to_string(), DEFAULT_COLLECTION_ID.to_string());
                    write_metadata(root.as_raw_fd(), &metadata)?;
                }
                metadata
            }
            None => {
                if scanned.has_data {
                    return Err(Error::Store("store has items but no metadata.json".into()));
                }
                let metadata = Metadata::new_default(now());
                fd::mkdir_at(root.as_raw_fd(), DEFAULT_COLLECTION_ID)?;
                write_metadata(root.as_raw_fd(), &metadata)?;
                metadata
            }
        };
        if let Some(invalid) = scanned.invalid.first() {
            warn!("ignoring invalid store entry '{invalid}'");
        }
        Ok(Self {
            root,
            path,
            meta: Mutex::new(metadata),
            gpg_timeout,
            locked: AtomicBool::new(true),
            unlock_lock: Mutex::new(()),
        })
    }

    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::SeqCst)
    }

    /// Marks the store locked. The GPG agent is not asked to drop cached
    /// passphrases; the next decryption may still succeed without a prompt.
    pub fn lock(&self) {
        self.locked.store(true, Ordering::SeqCst);
    }

    /// Runs a decryption to make gpg-agent ask for the PGP card PIN. This
    /// blocks until pinentry returns, which is why the Secret Service Unlock
    /// call is synchronous in this provider.
    pub async fn unlock(&self) -> Result<()> {
        let _guard = self.unlock_lock.lock().await;
        if !self.is_locked() {
            return Ok(());
        }

        let first = {
            let meta = self.meta.lock().await;
            meta.collections.iter().find_map(|(collection, entry)| {
                entry
                    .items
                    .keys()
                    .next()
                    .map(|item| (collection.clone(), item.clone()))
            })
        };
        let Some((collection, item)) = first else {
            // An empty store has no secret that requires the key.
            self.locked.store(false, Ordering::SeqCst);
            return Ok(());
        };

        let ciphertext = self.read_item(&collection, &item)?;
        match self.decrypt(&ciphertext).await {
            Ok(_) => Ok(()),
            Err(e) => {
                self.locked.store(true, Ordering::SeqCst);
                Err(e)
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub async fn snapshot(&self) -> Snapshot {
        Snapshot {
            metadata: self.meta.lock().await.clone(),
        }
    }

    pub async fn collections(&self) -> Vec<String> {
        self.meta.lock().await.collections.keys().cloned().collect()
    }

    pub async fn collection(&self, collection_id: &str) -> Result<CollectionMeta> {
        validate_id(collection_id)?;
        self.meta
            .lock()
            .await
            .collections
            .get(collection_id)
            .cloned()
            .ok_or_else(|| Error::NotFound(format!("collection '{collection_id}' does not exist")))
    }

    pub async fn create_collection(
        &self,
        label: Option<String>,
        alias: Option<String>,
    ) -> Result<String> {
        let label = label.unwrap_or_else(|| "Untitled Collection".into());
        validate_label(&label)?;
        if let Some(alias) = &alias {
            validate_alias(alias)?;
        }

        let mut meta = self.meta.lock().await;
        if let Some(alias) = &alias {
            if let Some(target) = meta.aliases.get(alias).cloned() {
                if meta.collections.contains_key(&target) {
                    if let Some(collection) = meta.collections.get_mut(&target) {
                        collection.label = label;
                        collection.modified = now();
                    }
                    self.persist_locked(&meta)?;
                    return Ok(target);
                }
            }
        }
        if meta.collections.len() >= MAX_COLLECTIONS {
            return Err(Error::Store("too many collections".into()));
        }

        let id = loop {
            let id = format!("c_{}", random_id(24));
            if !meta.collections.contains_key(&id) && !self.path.join(&id).exists() {
                break id;
            }
        };
        fd::mkdir_at(self.root.as_raw_fd(), &id)
            .map_err(|e| Error::Store(format!("cannot create collection directory: {e}")))?;
        let timestamp = now();
        meta.collections.insert(
            id.clone(),
            CollectionMeta {
                label: label.clone(),
                created: timestamp,
                modified: timestamp,
                items: BTreeMap::new(),
            },
        );
        let mut alias_rollback = None;
        if let Some(alias) = alias {
            let old = meta.aliases.insert(alias.clone(), id.clone());
            alias_rollback = Some((alias, old));
        }
        if let Err(e) = self.persist_locked(&meta) {
            meta.collections.remove(&id);
            if let Some((alias, old)) = alias_rollback {
                match old {
                    Some(old) => {
                        meta.aliases.insert(alias, old);
                    }
                    None => {
                        meta.aliases.remove(&alias);
                    }
                }
            }
            let _ = fd::remove_dir_at(self.root.as_raw_fd(), &id);
            return Err(e);
        }
        Ok(id)
    }

    pub async fn set_alias(&self, alias: &str, target: Option<String>) -> Result<()> {
        validate_alias(alias)?;
        let mut meta = self.meta.lock().await;
        match target {
            Some(target) => {
                if !meta.collections.contains_key(&target) {
                    return Err(Error::NotFound(format!(
                        "collection '{target}' does not exist"
                    )));
                }
                meta.aliases.insert(alias.to_string(), target);
            }
            None => {
                meta.aliases.remove(alias);
            }
        }
        self.persist_locked(&meta)
    }

    pub async fn alias_target(&self, alias: &str) -> Option<String> {
        self.meta.lock().await.aliases.get(alias).cloned()
    }

    pub async fn aliases_for(&self, collection_id: &str) -> Vec<String> {
        self.meta.lock().await.aliases_for(collection_id)
    }

    pub async fn search(&self, attributes: &BTreeMap<String, String>) -> Vec<(String, String)> {
        let meta = self.meta.lock().await;
        let mut out = Vec::new();
        for (collection_id, collection) in &meta.collections {
            for (item_id, item) in &collection.items {
                if attributes.is_empty()
                    || attributes
                        .iter()
                        .all(|(k, v)| item.attributes.get(k) == Some(v))
                {
                    out.push((collection_id.clone(), item_id.clone()));
                }
            }
        }
        out
    }

    pub async fn create_item(
        &self,
        collection_id: &str,
        label: Option<String>,
        plaintext: &[u8],
        attributes: BTreeMap<String, String>,
    ) -> Result<String> {
        validate_id(collection_id)?;
        let label = label.unwrap_or_else(|| "Untitled Secret".into());
        validate_label(&label)?;
        validate_attributes(&attributes)?;
        let ciphertext = self.encrypt(plaintext).await?;

        let mut meta = self.meta.lock().await;
        let (item_id, old_modified) = {
            let collection = meta.collections.get_mut(collection_id).ok_or_else(|| {
                Error::NotFound(format!("collection '{collection_id}' does not exist"))
            })?;
            if collection.items.len() >= MAX_ITEMS_PER_COLLECTION {
                return Err(Error::Store("too many items".into()));
            }
            let item_id = loop {
                let id = format!("i_{}", random_id(24));
                if !collection.items.contains_key(&id) {
                    break id;
                }
            };
            self.write_item(collection_id, &item_id, &ciphertext)?;
            let timestamp = now();
            let old_modified = collection.modified;
            collection.items.insert(
                item_id.clone(),
                ItemMeta {
                    label,
                    attributes,
                    created: timestamp,
                    modified: timestamp,
                },
            );
            collection.modified = timestamp;
            (item_id, old_modified)
        };
        let snapshot = meta.clone();
        if let Err(e) = self.persist_locked(&snapshot) {
            if let Some(collection) = meta.collections.get_mut(collection_id) {
                collection.items.remove(&item_id);
                collection.modified = old_modified;
            }
            let _ = self.remove_item_file(collection_id, &item_id);
            return Err(e);
        }
        Ok(item_id)
    }

    pub async fn set_secret(
        &self,
        collection_id: &str,
        item_id: &str,
        plaintext: &[u8],
    ) -> Result<()> {
        validate_id(collection_id)?;
        validate_id(item_id)?;
        {
            let meta = self.meta.lock().await;
            if meta
                .collections
                .get(collection_id)
                .and_then(|c| c.items.get(item_id))
                .is_none()
            {
                return Err(Error::NotFound("item does not exist".into()));
            }
        }
        let ciphertext = self.encrypt(plaintext).await?;
        let mut meta = self.meta.lock().await;
        let collection = meta
            .collections
            .get_mut(collection_id)
            .ok_or_else(|| Error::NotFound("collection does not exist".into()))?;
        let item = collection
            .items
            .get_mut(item_id)
            .ok_or_else(|| Error::NotFound("item does not exist".into()))?;
        self.write_item(collection_id, item_id, &ciphertext)?;
        item.modified = now();
        collection.modified = now();
        self.persist_locked(&meta)
    }

    pub async fn read_secret(
        &self,
        collection_id: &str,
        item_id: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        validate_id(collection_id)?;
        validate_id(item_id)?;
        {
            let meta = self.meta.lock().await;
            if meta
                .collections
                .get(collection_id)
                .and_then(|c| c.items.get(item_id))
                .is_none()
            {
                return Err(Error::NotFound("item does not exist".into()));
            }
        }
        if self.is_locked() {
            // Serialize the first gpg call so a burst of reads cannot open
            // several pinentry prompts at once.
            self.unlock().await?;
        }
        let ciphertext = self.read_item(collection_id, item_id)?;
        self.decrypt(&ciphertext).await
    }

    pub async fn delete_item(&self, collection_id: &str, item_id: &str) -> Result<()> {
        validate_id(collection_id)?;
        validate_id(item_id)?;
        let mut meta = self.meta.lock().await;
        let collection = meta
            .collections
            .get_mut(collection_id)
            .ok_or_else(|| Error::NotFound("collection does not exist".into()))?;
        collection
            .items
            .remove(item_id)
            .ok_or_else(|| Error::NotFound("item does not exist".into()))?;
        collection.modified = now();
        self.persist_locked(&meta)?;
        drop(meta);
        self.remove_item_file(collection_id, item_id)
    }

    pub async fn delete_collection(&self, collection_id: &str) -> Result<()> {
        validate_id(collection_id)?;
        if collection_id == DEFAULT_COLLECTION_ID {
            return Err(Error::InvalidInput(
                "the default collection cannot be deleted".into(),
            ));
        }
        let mut meta = self.meta.lock().await;
        if meta.collections.remove(collection_id).is_none() {
            return Err(Error::NotFound("collection does not exist".into()));
        }
        meta.aliases.retain(|_, target| target != collection_id);
        self.persist_locked(&meta)?;
        drop(meta);
        self.remove_collection_dir(collection_id)
    }

    pub async fn set_item_label(
        &self,
        collection_id: &str,
        item_id: &str,
        label: String,
    ) -> Result<()> {
        validate_label(&label)?;
        let mut meta = self.meta.lock().await;
        let collection = meta
            .collections
            .get_mut(collection_id)
            .ok_or_else(|| Error::NotFound("collection does not exist".into()))?;
        let item = collection
            .items
            .get_mut(item_id)
            .ok_or_else(|| Error::NotFound("item does not exist".into()))?;
        item.label = label;
        item.modified = now();
        collection.modified = now();
        self.persist_locked(&meta)
    }

    pub async fn set_item_attributes(
        &self,
        collection_id: &str,
        item_id: &str,
        attributes: BTreeMap<String, String>,
    ) -> Result<()> {
        validate_attributes(&attributes)?;
        let mut meta = self.meta.lock().await;
        let collection = meta
            .collections
            .get_mut(collection_id)
            .ok_or_else(|| Error::NotFound("collection does not exist".into()))?;
        let item = collection
            .items
            .get_mut(item_id)
            .ok_or_else(|| Error::NotFound("item does not exist".into()))?;
        item.attributes = attributes;
        item.modified = now();
        collection.modified = now();
        self.persist_locked(&meta)
    }

    pub async fn set_collection_label(&self, collection_id: &str, label: String) -> Result<()> {
        validate_label(&label)?;
        let mut meta = self.meta.lock().await;
        let collection = meta
            .collections
            .get_mut(collection_id)
            .ok_or_else(|| Error::NotFound("collection does not exist".into()))?;
        collection.label = label;
        collection.modified = now();
        self.persist_locked(&meta)
    }

    pub async fn item(&self, collection_id: &str, item_id: &str) -> Result<ItemMeta> {
        let meta = self.meta.lock().await;
        meta.collections
            .get(collection_id)
            .and_then(|c| c.items.get(item_id))
            .cloned()
            .ok_or_else(|| Error::NotFound("item does not exist".into()))
    }

    pub async fn find_by_attributes(
        &self,
        collection_id: &str,
        attributes: &BTreeMap<String, String>,
    ) -> Option<String> {
        let meta = self.meta.lock().await;
        let collection = meta.collections.get(collection_id)?;
        collection
            .items
            .iter()
            .find(|(_, item)| {
                attributes
                    .iter()
                    .all(|(k, v)| item.attributes.get(k) == Some(v))
            })
            .map(|(id, _)| id.clone())
    }

    async fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let recipients = self.read_recipients()?;
        let gpg = Gpg::new(recipients, self.gpg_timeout);
        gpg.encrypt(plaintext).await
    }

    async fn decrypt(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let gpg = Gpg::new(Vec::new(), self.gpg_timeout);
        let result = gpg.decrypt(ciphertext).await;
        match &result {
            Ok(_) => self.locked.store(false, Ordering::SeqCst),
            Err(Error::Locked(_)) => self.locked.store(true, Ordering::SeqCst),
            Err(_) => {}
        }
        result
    }

    fn read_recipients(&self) -> Result<Vec<String>> {
        let fd = match fd::open_file_at(self.root.as_raw_fd(), ".gpg-id", libc::O_RDONLY, 0) {
            Ok(fd) => fd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(Error::Store("store has no .gpg-id; cannot encrypt".into()))
            }
            Err(e) => return Err(e.into()),
        };
        let stat = fd::fstat(fd.as_raw_fd())?;
        if !fd::is_regular(&stat) || stat.st_uid != unsafe { libc::geteuid() } {
            return Err(Error::Store("invalid .gpg-id file".into()));
        }
        if stat.st_size as usize > MAX_RECIPIENTS_BYTES {
            return Err(Error::Store(".gpg-id is too large".into()));
        }
        let bytes = fd::read_fd(fd.as_raw_fd(), MAX_RECIPIENTS_BYTES)?;
        let text =
            String::from_utf8(bytes).map_err(|_| Error::Store(".gpg-id is not UTF-8".into()))?;
        let mut recipients = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.chars().any(char::is_control) || line.len() > 1024 {
                return Err(Error::Store("invalid recipient in .gpg-id".into()));
            }
            recipients.push(line.to_string());
            if recipients.len() > MAX_RECIPIENTS {
                return Err(Error::Store("too many GPG recipients".into()));
            }
        }
        if recipients.is_empty() {
            return Err(Error::Store(
                "store has no GPG recipients; cannot encrypt".into(),
            ));
        }
        Ok(recipients)
    }

    fn read_item(&self, collection_id: &str, item_id: &str) -> Result<Vec<u8>> {
        let dir = fd::open_dir_at(self.root.as_raw_fd(), collection_id)
            .map_err(|e| map_io(e, "collection does not exist"))?;
        let name = format!("{item_id}.gpg");
        let file = fd::open_file_at(dir.as_raw_fd(), &name, libc::O_RDONLY, 0)
            .map_err(|e| map_io(e, "item does not exist"))?;
        let stat = fd::fstat(file.as_raw_fd())?;
        if !fd::is_regular(&stat) {
            return Err(Error::Store("item is not a regular file".into()));
        }
        if stat.st_size as usize > MAX_SECRET_BYTES {
            return Err(Error::Store("item is too large".into()));
        }
        Ok(fd::read_fd(file.as_raw_fd(), MAX_SECRET_BYTES)?)
    }

    fn write_item(&self, collection_id: &str, item_id: &str, ciphertext: &[u8]) -> Result<()> {
        let dir = open_or_create_collection(self.root.as_raw_fd(), collection_id)?;
        let temp = format!("{ITEM_TEMP_PREFIX}{}", random_id(16));
        let temp_fd = fd::open_file_at(
            dir.as_raw_fd(),
            &temp,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )?;
        let result = (|| -> Result<()> {
            fd::write_all_fd(temp_fd.as_raw_fd(), ciphertext)?;
            fd::fsync_fd(temp_fd.as_raw_fd())?;
            fd::rename_at(
                dir.as_raw_fd(),
                &temp,
                dir.as_raw_fd(),
                &format!("{item_id}.gpg"),
            )?;
            fd::fsync_fd(dir.as_raw_fd())?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fd::unlink_at(dir.as_raw_fd(), &temp);
        }
        result
    }

    fn remove_item_file(&self, collection_id: &str, item_id: &str) -> Result<()> {
        let dir = match fd::open_dir_at(self.root.as_raw_fd(), collection_id) {
            Ok(dir) => dir,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        match fd::unlink_at(dir.as_raw_fd(), &format!("{item_id}.gpg")) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn remove_collection_dir(&self, collection_id: &str) -> Result<()> {
        let dir = match fd::open_dir_at(self.root.as_raw_fd(), collection_id) {
            Ok(dir) => dir,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        for name in fd::read_dir_names(dir.as_raw_fd())? {
            if name.ends_with(".gpg") {
                let _ = fd::unlink_at(dir.as_raw_fd(), &name);
            }
        }
        fd::remove_dir_at(self.root.as_raw_fd(), collection_id)?;
        Ok(())
    }

    fn persist_locked(&self, meta: &Metadata) -> Result<()> {
        meta.validate()?;
        write_metadata(self.root.as_raw_fd(), meta)
    }

    #[cfg(test)]
    pub fn root_fd(&self) -> &OwnedFd {
        &self.root
    }
}

fn map_io(err: io::Error, not_found: &str) -> Error {
    if err.kind() == io::ErrorKind::NotFound {
        Error::NotFound(not_found.to_string())
    } else {
        Error::Io(err)
    }
}

fn open_or_create_collection(root: i32, collection_id: &str) -> Result<OwnedFd> {
    validate_id(collection_id)?;
    match fd::open_dir_at(root, collection_id) {
        Ok(dir) => Ok(dir),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fd::mkdir_at(root, collection_id)?;
            Ok(fd::open_dir_at(root, collection_id)?)
        }
        Err(e) => Err(e.into()),
    }
}

fn load_metadata(root: i32) -> Result<Option<Metadata>> {
    let file = match fd::open_file_at(root, METADATA_FILE, libc::O_RDONLY, 0) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let stat = fd::fstat(file.as_raw_fd())?;
    if !fd::is_regular(&stat) || stat.st_uid != unsafe { libc::geteuid() } {
        return Err(Error::Store("invalid metadata.json".into()));
    }
    if stat.st_mode & 0o077 != 0 {
        return Err(Error::Store(
            "metadata.json must not be accessible by group or others".into(),
        ));
    }
    if stat.st_size as usize > MAX_METADATA_BYTES {
        return Err(Error::Store("metadata.json is too large".into()));
    }
    let bytes = fd::read_fd(file.as_raw_fd(), MAX_METADATA_BYTES)?;
    Ok(Some(Metadata::from_json(&bytes)?))
}

fn write_metadata(root: i32, meta: &Metadata) -> Result<()> {
    let bytes = meta.to_json()?;
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(Error::Store(
            "metadata.json would exceed the size limit".into(),
        ));
    }
    let temp = format!("{METADATA_TEMP_PREFIX}{}", random_id(16));
    let file = fd::open_file_at(
        root,
        &temp,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )?;
    let result = (|| -> Result<()> {
        fd::write_all_fd(file.as_raw_fd(), &bytes)?;
        fd::fsync_fd(file.as_raw_fd())?;
        fd::rename_at(root, &temp, root, METADATA_FILE)?;
        fd::fsync_fd(root)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fd::unlink_at(root, &temp);
    }
    result
}

struct ScanResult {
    has_data: bool,
    invalid: Vec<String>,
}

fn cleanup_temp_files(root: i32) -> Result<()> {
    for name in fd::read_dir_names(root)? {
        if name.starts_with(METADATA_TEMP_PREFIX) {
            let _ = fd::unlink_at(root, &name);
            continue;
        }
        if name.starts_with('.') {
            continue;
        }
        if validate_id(&name).is_err() {
            continue;
        }
        let Ok(stat) = fd::fstatat(root, &name, 0) else {
            continue;
        };
        if !fd::is_dir(&stat) {
            continue;
        }
        let dir = fd::open_dir_at(root, &name)?;
        for item in fd::read_dir_names(dir.as_raw_fd())? {
            if item.starts_with(ITEM_TEMP_PREFIX) {
                let _ = fd::unlink_at(dir.as_raw_fd(), &item);
            }
        }
    }
    Ok(())
}

fn scan_store(root: i32) -> Result<ScanResult> {
    let mut has_data = false;
    let mut invalid = Vec::new();
    for name in fd::read_dir_names(root)? {
        if name == METADATA_FILE || name == ".gpg-id" {
            continue;
        }
        let stat = match fd::fstatat(root, &name, 0) {
            Ok(stat) => stat,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        if fd::is_dir(&stat) {
            if validate_id(&name).is_err() {
                invalid.push(name.clone());
                continue;
            }
            let dir = fd::open_dir_at(root, &name)?;
            for item in fd::read_dir_names(dir.as_raw_fd())? {
                if item.starts_with(ITEM_TEMP_PREFIX) {
                    continue;
                }
                if item.ends_with(".gpg") {
                    has_data = true;
                }
            }
        } else if fd::is_regular(&stat) {
            has_data = true;
        } else {
            invalid.push(name);
        }
    }
    Ok(ScanResult { has_data, invalid })
}

fn random_id(len: usize) -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_store() -> (tempfile::TempDir, Store) {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("store");
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = Store::open(path).unwrap();
        (tmp, store)
    }

    #[tokio::test]
    async fn initializes_default_collection() {
        let (_tmp, store) = temp_store();
        assert_eq!(store.collections().await, vec!["Default".to_string()]);
        assert_eq!(
            store.alias_target("default").await.as_deref(),
            Some("Default")
        );
    }

    #[tokio::test]
    async fn collection_ids_are_not_labels() {
        let (_tmp, store) = temp_store();
        let id = store
            .create_collection(Some("../evil/absolute".into()), None)
            .await
            .unwrap();
        assert!(validate_id(&id).is_ok());
        assert!(!id.contains('/'));
        assert!(!store.path().join("evil").exists());
    }

    #[tokio::test]
    async fn rejects_invalid_alias() {
        let (_tmp, store) = temp_store();
        assert!(store
            .set_alias("../evil", Some("Default".into()))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn ignores_invalid_collection_directories() {
        let (tmp, store) = temp_store();
        drop(store);
        std::fs::create_dir(tmp.path().join("store/bad:name")).unwrap();
        let store = Store::open(tmp.path().join("store")).unwrap();
        assert!(store.collections().await.contains(&"Default".into()));
        assert!(!store.collections().await.contains(&"bad:name".into()));
    }

    #[tokio::test]
    async fn rejects_symlinked_store_root() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, tmp.path().join("store")).unwrap();
        assert!(Store::open(tmp.path().join("store")).is_err());
    }

    #[test]
    fn rejects_fifo_metadata_without_blocking() {
        use std::{ffi::CString, os::unix::ffi::OsStrExt, sync::mpsc, time::Duration};

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("store");
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let metadata = path.join("metadata.json");
        let c_metadata = CString::new(metadata.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_metadata.as_ptr(), 0o600) }, 0);

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(Store::open(path).is_err());
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(1)),
            Ok(true),
            "Store::open must reject a FIFO without blocking"
        );
    }

    #[tokio::test]
    async fn metadata_rejects_missing_alias_target() {
        let (tmp, store) = temp_store();
        let path = tmp.path().join("store/metadata.json");
        drop(store);
        let raw = std::fs::read_to_string(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        value["aliases"]["bad"] = serde_json::json!("Missing");
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(Store::open(tmp.path().join("store")).is_err());
    }
}
