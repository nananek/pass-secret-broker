use std::{collections::HashMap, sync::Arc};

use zbus::{
    fdo, interface, message::Header, names::OwnedUniqueName, object_server::ObjectServer, Array,
    Connection, OwnedObjectPath, OwnedVariant as OwnedValue, Variant,
};

use crate::{
    secret_service::{
        auth::SharedBrokerAuth,
        map_secret_store_error,
        objects::{Collection, Item},
        paths,
        session::{map_store_error, spawn_cleanup, Session},
        transfer::{Secret, Transfer},
        SecretError,
    },
    store::{validate_alias, Store},
};

#[derive(Debug)]
pub struct Service {
    pub store: Arc<Store>,
    pub auth: SharedBrokerAuth,
}

impl Service {
    pub async fn init(
        store: Arc<Store>,
        auth: SharedBrokerAuth,
        connection: &Connection,
    ) -> fdo::Result<Self> {
        let object_server = connection.object_server();
        object_server
            .at(
                paths::BASE,
                Service {
                    store: store.clone(),
                    auth: auth.clone(),
                },
            )
            .await?;
        for collection in store.collections().await {
            register_collection(object_server, store.clone(), auth.clone(), &collection).await?;
        }
        Ok(Self { store, auth })
    }
}

async fn register_collection(
    object_server: &ObjectServer,
    store: Arc<Store>,
    auth: SharedBrokerAuth,
    id: &str,
) -> fdo::Result<()> {
    let collection = Collection {
        store: store.clone(),
        auth: auth.clone(),
        id: id.to_string(),
    };
    let path = paths::collection(id).map_err(map_store_error)?;
    object_server.at(&path, collection.clone()).await?;

    let meta = store.collection(id).await.map_err(map_store_error)?;
    for item_id in meta.items.keys() {
        add_item(object_server, store.clone(), auth.clone(), id, item_id).await?;
    }
    for alias in store.aliases_for(id).await {
        let alias_path = paths::alias(&alias).map_err(map_store_error)?;
        object_server.at(&alias_path, collection.clone()).await?;
        for item_id in meta.items.keys() {
            if let Ok(path) = paths::alias_item(&alias, item_id) {
                let item = Item {
                    store: store.clone(),
                    auth: auth.clone(),
                    collection_id: id.to_string(),
                    item_id: item_id.clone(),
                };
                object_server.at(&path, item.clone()).await?;
            }
        }
    }
    Ok(())
}

async fn add_item(
    object_server: &ObjectServer,
    store: Arc<Store>,
    auth: SharedBrokerAuth,
    collection_id: &str,
    item_id: &str,
) -> fdo::Result<()> {
    let item = Item {
        store: store.clone(),
        auth: auth.clone(),
        collection_id: collection_id.to_string(),
        item_id: item_id.to_string(),
    };
    let path = paths::item(collection_id, item_id).map_err(map_store_error)?;
    object_server.at(&path, item.clone()).await?;
    for alias in store.aliases_for(collection_id).await {
        if let Ok(path) = paths::alias_item(&alias, item_id) {
            object_server.at(&path, item.clone()).await?;
        }
    }
    Ok(())
}

fn normalize_alias(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut underscore = false;
    for ch in raw.chars().flat_map(char::to_lowercase) {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
            underscore = false;
        } else if !underscore {
            out.push('_');
            underscore = true;
        }
    }
    let out = out.trim_matches('_').to_string();
    if out.is_empty() {
        None
    } else {
        Some(out.chars().take(32).collect())
    }
}

#[interface(name = "org.freedesktop.Secret.Service")]
impl Service {
    async fn open_session(
        &self,
        algorithm: String,
        input: OwnedValue,
        #[zbus(header)] header: Header<'_>,
        #[zbus(object_server)] object_server: &ObjectServer,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<(Variant<'_>, OwnedObjectPath)> {
        self.auth.authorize(Some(&header)).await?;
        let client: OwnedUniqueName = header
            .sender()
            .cloned()
            .ok_or_else(|| fdo::Error::AccessDenied("missing sender".into()))?
            .into();
        let (transfer, output) = match algorithm.as_str() {
            "plain" => (Transfer::plain(), Variant::from("")),
            "dh-ietf1024-sha256-aes128-cbc-pkcs7" => {
                let array = input.downcast_ref::<Array>().map_err(|_| {
                    fdo::Error::InvalidArgs("session input must be an array of bytes".into())
                })?;
                let bytes: Vec<u8> = array.try_into().map_err(|_| {
                    fdo::Error::InvalidArgs("session input must be an array of bytes".into())
                })?;
                let (transfer, public) = Transfer::dh(&bytes).map_err(map_store_error)?;
                (transfer, Variant::from(public))
            }
            _ => {
                return Err(fdo::Error::NotSupported(
                    "unsupported session algorithm".into(),
                ))
            }
        };
        let id = random_id(24);
        let path = paths::session(&id).map_err(map_store_error)?;
        let session = Session::new(transfer, client.clone(), path.clone());
        object_server.at(&path, session).await?;
        spawn_cleanup(connection.clone(), client, path.clone()).await;
        Ok((output, path))
    }

    async fn create_collection(
        &self,
        properties: HashMap<String, OwnedValue>,
        alias: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(object_server)] object_server: &ObjectServer,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<(OwnedObjectPath, OwnedObjectPath)> {
        self.auth.authorize(Some(&header)).await?;
        let label = properties
            .get("org.freedesktop.Secret.Collection.Label")
            .and_then(|v| v.downcast_ref::<String>().ok());
        let alias = normalize_alias(&alias).filter(|a| validate_alias(a).is_ok());
        let id = self
            .store
            .create_collection(label, alias.clone())
            .await
            .map_err(map_store_error)?;
        register_collection(object_server, self.store.clone(), self.auth.clone(), &id).await?;
        let path = paths::collection(&id).map_err(map_store_error)?;
        connection
            .emit_signal(
                None::<String>,
                paths::BASE,
                "org.freedesktop.Secret.Service",
                "CollectionCreated",
                &(path.clone(),),
            )
            .await?;
        Ok((path, paths::empty()))
    }

    async fn search_items(
        &self,
        attributes: HashMap<String, String>,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>)> {
        self.auth.authorize(Some(&header)).await?;
        let attributes: std::collections::BTreeMap<String, String> =
            attributes.into_iter().collect();
        let items = self
            .store
            .search(&attributes)
            .await
            .into_iter()
            .filter_map(|(collection, item)| paths::item(&collection, &item).ok())
            .collect();
        Ok((items, Vec::new()))
    }

    async fn unlock(
        &self,
        objects: Vec<OwnedObjectPath>,
        #[zbus(header)] header: Header<'_>,
    ) -> std::result::Result<(Vec<OwnedObjectPath>, OwnedObjectPath), SecretError> {
        self.auth.authorize(Some(&header)).await?;
        self.store.unlock().await.map_err(map_secret_store_error)?;
        Ok((objects, paths::empty()))
    }

    async fn lock(
        &self,
        objects: Vec<OwnedObjectPath>,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<(Vec<OwnedObjectPath>, OwnedObjectPath)> {
        self.auth.authorize(Some(&header)).await?;
        self.store.lock();
        Ok((objects, paths::empty()))
    }

    async fn change_lock(
        &self,
        _collection: OwnedObjectPath,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<OwnedObjectPath> {
        self.auth.authorize(Some(&header)).await?;
        Ok(paths::empty())
    }

    async fn get_secrets(
        &self,
        items: Vec<OwnedObjectPath>,
        session: OwnedObjectPath,
        #[zbus(header)] header: Header<'_>,
        #[zbus(object_server)] object_server: &ObjectServer,
    ) -> std::result::Result<HashMap<OwnedObjectPath, Secret>, SecretError> {
        self.auth.authorize(Some(&header)).await?;
        let session = object_server
            .interface::<_, Session>(&session)
            .await
            .map_err(|_| fdo::Error::Failed("invalid secret session".into()))?;
        let session = session.get().await;
        session.authorize(&header)?;

        let mut out = HashMap::new();
        for path in items {
            let item = object_server
                .interface::<_, Item>(&path)
                .await
                .map_err(|_| fdo::Error::UnknownObject("item does not exist".into()))?;
            let item = item.get().await;
            let plaintext = self
                .store
                .read_secret(&item.collection_id, &item.item_id)
                .await
                .map_err(map_secret_store_error)?;
            out.insert(path, session.encrypt(&plaintext[..], &header)?);
        }
        Ok(out)
    }

    async fn read_alias(
        &self,
        name: String,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<OwnedObjectPath> {
        self.auth.authorize(Some(&header)).await?;
        let Some(alias) = normalize_alias(&name) else {
            return Ok(paths::empty());
        };
        match self.store.alias_target(&alias).await {
            Some(id) => paths::collection(&id).map_err(map_store_error),
            None => Ok(paths::empty()),
        }
    }

    async fn set_alias(
        &self,
        name: String,
        collection: OwnedObjectPath,
        #[zbus(header)] header: Header<'_>,
        #[zbus(object_server)] object_server: &ObjectServer,
    ) -> fdo::Result<()> {
        self.auth.authorize(Some(&header)).await?;
        let Some(alias) = normalize_alias(&name) else {
            return Err(fdo::Error::InvalidArgs("empty alias".into()));
        };
        let old = self.store.alias_target(&alias).await;
        if let Some(old) = old {
            if let Ok(path) = paths::alias(&alias) {
                let _ = object_server.remove::<Collection, _>(path).await;
            }
            if let Ok(meta) = self.store.collection(&old).await {
                for item in meta.items.keys() {
                    if let Ok(path) = paths::alias_item(&alias, item) {
                        let _ = object_server.remove::<Item, _>(path).await;
                    }
                }
            }
        }

        let target = if collection.as_str() == "/" {
            None
        } else {
            let iface = object_server
                .interface::<_, Collection>(&collection)
                .await
                .map_err(|_| fdo::Error::UnknownObject("collection does not exist".into()))?;
            let iface = iface.get().await;
            Some(iface.id.clone())
        };
        self.store
            .set_alias(&alias, target.clone())
            .await
            .map_err(map_store_error)?;
        if let Some(id) = target {
            let collection = Collection {
                store: self.store.clone(),
                auth: self.auth.clone(),
                id: id.clone(),
            };
            let alias_path = paths::alias(&alias).map_err(map_store_error)?;
            object_server.at(&alias_path, collection).await?;
            if let Ok(meta) = self.store.collection(&id).await {
                for item in meta.items.keys() {
                    let item = Item {
                        store: self.store.clone(),
                        auth: self.auth.clone(),
                        collection_id: id.clone(),
                        item_id: item.clone(),
                    };
                    if let Ok(path) = paths::alias_item(&alias, &item.item_id) {
                        object_server.at(&path, item.clone()).await?;
                    }
                }
            }
        }
        Ok(())
    }

    #[zbus(property)]
    async fn collections(
        &self,
        #[zbus(header)] header: Option<Header<'_>>,
    ) -> fdo::Result<Vec<OwnedObjectPath>> {
        self.auth.authorize(header.as_ref()).await?;
        Ok(self
            .store
            .collections()
            .await
            .into_iter()
            .filter_map(|id| paths::collection(&id).ok())
            .collect())
    }
}

fn random_id(len: usize) -> String {
    use rand::{distributions::Alphanumeric, Rng};
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}
