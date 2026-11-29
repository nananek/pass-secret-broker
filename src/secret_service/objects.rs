use std::{collections::HashMap, sync::Arc};

use zbus::{
    fdo, interface, message::Header, object_server::ObjectServer, Connection, Dict, ObjectPath,
    OwnedObjectPath, OwnedVariant as OwnedValue,
};

use crate::{
    secret_service::{
        auth::SharedBrokerAuth,
        map_secret_store_error, paths,
        session::{map_store_error, Session},
        transfer::Secret,
        SecretError,
    },
    store::Store,
};

#[derive(Clone, Debug)]
pub struct Collection {
    pub store: Arc<Store>,
    pub auth: SharedBrokerAuth,
    pub id: String,
}

#[derive(Clone, Debug)]
pub struct Item {
    pub store: Arc<Store>,
    pub auth: SharedBrokerAuth,
    pub collection_id: String,
    pub item_id: String,
}

impl Collection {
    fn path(&self) -> fdo::Result<OwnedObjectPath> {
        paths::collection(&self.id).map_err(map_store_error)
    }

    fn item_path(&self, item_id: &str) -> fdo::Result<OwnedObjectPath> {
        paths::item(&self.id, item_id).map_err(map_store_error)
    }

    async fn add_item_object(
        &self,
        object_server: &ObjectServer,
        item_id: &str,
    ) -> fdo::Result<()> {
        let item = Item {
            store: self.store.clone(),
            auth: self.auth.clone(),
            collection_id: self.id.clone(),
            item_id: item_id.to_string(),
        };
        let path = self.item_path(item_id)?;
        object_server.at(&path, item.clone()).await?;
        for alias in self.store.aliases_for(&self.id).await {
            if let Ok(alias_path) = paths::alias_item(&alias, item_id) {
                object_server.at(&alias_path, item.clone()).await?;
            }
        }
        Ok(())
    }

    async fn remove_item_object(
        &self,
        object_server: &ObjectServer,
        item_id: &str,
    ) -> fdo::Result<()> {
        if let Ok(path) = self.item_path(item_id) {
            let _ = object_server.remove::<Item, _>(path).await;
        }
        for alias in self.store.aliases_for(&self.id).await {
            if let Ok(path) = paths::alias_item(&alias, item_id) {
                let _ = object_server.remove::<Item, _>(path).await;
            }
        }
        Ok(())
    }

    async fn emit(&self, connection: &Connection, member: &str, item_id: &str) -> fdo::Result<()> {
        let collection_path = self.path()?;
        let item_path = self.item_path(item_id)?;
        connection
            .emit_signal(
                None::<String>,
                collection_path.as_str(),
                "org.freedesktop.Secret.Collection",
                member,
                &(item_path,),
            )
            .await?;
        Ok(())
    }
}

#[interface(name = "org.freedesktop.Secret.Collection")]
impl Collection {
    async fn create_item(
        &self,
        properties: HashMap<String, OwnedValue>,
        secret: Secret,
        replace: bool,
        #[zbus(header)] header: Header<'_>,
        #[zbus(object_server)] object_server: &ObjectServer,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<(OwnedObjectPath, OwnedObjectPath)> {
        self.auth.authorize(Some(&header)).await?;
        let session = object_server
            .interface::<_, Session>(&secret.session)
            .await
            .map_err(|_| fdo::Error::Failed("invalid secret session".into()))?;
        let session = session.get().await;
        let plaintext = session.decrypt(&secret, &header)?;

        let label = properties
            .get("org.freedesktop.Secret.Item.Label")
            .and_then(|v| v.downcast_ref::<String>().ok());
        let attributes = properties
            .get("org.freedesktop.Secret.Item.Attributes")
            .and_then(|v| v.downcast_ref::<Dict>().ok())
            .and_then(|d| HashMap::<String, String>::try_from(d).ok())
            .unwrap_or_default();
        let attributes: std::collections::BTreeMap<String, String> =
            attributes.into_iter().collect();

        if replace {
            if let Some(existing) = self.store.find_by_attributes(&self.id, &attributes).await {
                self.store
                    .set_secret(&self.id, &existing, &plaintext)
                    .await
                    .map_err(map_store_error)?;
                if let Some(label) = label {
                    self.store
                        .set_item_label(&self.id, &existing, label)
                        .await
                        .map_err(map_store_error)?;
                }
                self.emit(connection, "ItemChanged", &existing).await?;
                return Ok((self.item_path(&existing)?, paths::empty()));
            }
        }

        let item_id = self
            .store
            .create_item(&self.id, label, &plaintext, attributes)
            .await
            .map_err(map_store_error)?;
        self.add_item_object(object_server, &item_id).await?;
        self.emit(connection, "ItemCreated", &item_id).await?;
        Ok((self.item_path(&item_id)?, paths::empty()))
    }

    async fn search_items(
        &self,
        attributes: HashMap<String, String>,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<Vec<OwnedObjectPath>> {
        self.auth.authorize(Some(&header)).await?;
        let attributes: std::collections::BTreeMap<String, String> =
            attributes.into_iter().collect();
        let ids = self.store.search(&attributes).await;
        Ok(ids
            .into_iter()
            .filter(|(collection, _)| collection == &self.id)
            .filter_map(|(collection, item)| paths::item(&collection, &item).ok())
            .collect())
    }

    async fn delete(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
        #[zbus(object_server)] object_server: &ObjectServer,
    ) -> fdo::Result<OwnedObjectPath> {
        self.auth.authorize(Some(&header)).await?;
        let collection = self
            .store
            .collection(&self.id)
            .await
            .map_err(map_store_error)?;
        let aliases = self.store.aliases_for(&self.id).await;
        let items: Vec<String> = collection.items.keys().cloned().collect();
        self.store
            .delete_collection(&self.id)
            .await
            .map_err(map_store_error)?;

        if let Ok(path) = self.path() {
            let _ = object_server.remove::<Collection, _>(path.clone()).await;
            connection
                .emit_signal(
                    None::<String>,
                    "/org/freedesktop/secrets",
                    "org.freedesktop.Secret.Service",
                    "CollectionDeleted",
                    &(path,),
                )
                .await?;
        }
        for item in &items {
            if let Ok(path) = self.item_path(item) {
                let _ = object_server.remove::<Item, _>(path).await;
            }
        }
        for alias in aliases {
            if let Ok(path) = paths::alias(&alias) {
                let _ = object_server.remove::<Collection, _>(path).await;
            }
            for item in &items {
                if let Ok(path) = paths::alias_item(&alias, item) {
                    let _ = object_server.remove::<Item, _>(path).await;
                }
            }
        }
        Ok(paths::empty())
    }

    #[zbus(property)]
    async fn label(&self, #[zbus(header)] header: Option<Header<'_>>) -> fdo::Result<String> {
        self.auth.authorize(header.as_ref()).await?;
        Ok(self
            .store
            .collection(&self.id)
            .await
            .map_err(map_store_error)?
            .label)
    }

    #[zbus(property)]
    async fn set_label(
        &self,
        label: String,
        #[zbus(header)] header: Option<Header<'_>>,
    ) -> fdo::Result<()> {
        self.auth.authorize(header.as_ref()).await?;
        self.store
            .set_collection_label(&self.id, label)
            .await
            .map_err(map_store_error)
    }

    #[zbus(property)]
    async fn locked(&self, #[zbus(header)] header: Option<Header<'_>>) -> fdo::Result<bool> {
        self.auth.authorize(header.as_ref()).await?;
        Ok(self.store.is_locked())
    }

    #[zbus(property)]
    async fn created(&self, #[zbus(header)] header: Option<Header<'_>>) -> fdo::Result<u64> {
        self.auth.authorize(header.as_ref()).await?;
        Ok(self
            .store
            .collection(&self.id)
            .await
            .map_err(map_store_error)?
            .created)
    }

    #[zbus(property)]
    async fn modified(&self, #[zbus(header)] header: Option<Header<'_>>) -> fdo::Result<u64> {
        self.auth.authorize(header.as_ref()).await?;
        Ok(self
            .store
            .collection(&self.id)
            .await
            .map_err(map_store_error)?
            .modified)
    }

    #[zbus(property)]
    async fn items(
        &self,
        #[zbus(header)] header: Option<Header<'_>>,
    ) -> fdo::Result<Vec<OwnedObjectPath>> {
        self.auth.authorize(header.as_ref()).await?;
        Ok(self
            .store
            .collection(&self.id)
            .await
            .map_err(map_store_error)?
            .items
            .keys()
            .filter_map(|id| paths::item(&self.id, id).ok())
            .collect())
    }
}

#[interface(name = "org.freedesktop.Secret.Item")]
impl Item {
    async fn get_secret(
        &self,
        session: ObjectPath<'_>,
        #[zbus(header)] header: Header<'_>,
        #[zbus(object_server)] object_server: &ObjectServer,
    ) -> std::result::Result<(Secret,), SecretError> {
        self.auth.authorize(Some(&header)).await?;
        let session = object_server
            .interface::<_, Session>(&session)
            .await
            .map_err(|_| fdo::Error::Failed("invalid secret session".into()))?;
        let session = session.get().await;
        session.authorize(&header)?;
        let plaintext = self
            .store
            .read_secret(&self.collection_id, &self.item_id)
            .await
            .map_err(map_secret_store_error)?;
        Ok((session.encrypt(&plaintext[..], &header)?,))
    }

    async fn set_secret(
        &self,
        secret: Secret,
        #[zbus(header)] header: Header<'_>,
        #[zbus(object_server)] object_server: &ObjectServer,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<()> {
        self.auth.authorize(Some(&header)).await?;
        let session = object_server
            .interface::<_, Session>(&secret.session)
            .await
            .map_err(|_| fdo::Error::Failed("invalid secret session".into()))?;
        let session = session.get().await;
        let plaintext = session.decrypt(&secret, &header)?;
        self.store
            .set_secret(&self.collection_id, &self.item_id, &plaintext)
            .await
            .map_err(map_store_error)?;
        if let Ok(path) = paths::item(&self.collection_id, &self.item_id) {
            connection
                .emit_signal(
                    None::<String>,
                    path,
                    "org.freedesktop.Secret.Item",
                    "ItemChanged",
                    &(),
                )
                .await?;
        }
        Ok(())
    }

    async fn delete(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
        #[zbus(object_server)] object_server: &ObjectServer,
    ) -> fdo::Result<OwnedObjectPath> {
        self.auth.authorize(Some(&header)).await?;
        self.store
            .delete_item(&self.collection_id, &self.item_id)
            .await
            .map_err(map_store_error)?;
        let collection = Collection {
            store: self.store.clone(),
            auth: self.auth.clone(),
            id: self.collection_id.clone(),
        };
        let _ = collection
            .remove_item_object(object_server, &self.item_id)
            .await;
        if let Ok(path) = paths::item(&self.collection_id, &self.item_id) {
            connection
                .emit_signal(
                    None::<String>,
                    path,
                    "org.freedesktop.Secret.Item",
                    "ItemDeleted",
                    &(),
                )
                .await?;
        }
        Ok(paths::empty())
    }

    #[zbus(property)]
    async fn label(&self, #[zbus(header)] header: Option<Header<'_>>) -> fdo::Result<String> {
        self.auth.authorize(header.as_ref()).await?;
        Ok(self
            .store
            .item(&self.collection_id, &self.item_id)
            .await
            .map_err(map_store_error)?
            .label)
    }

    #[zbus(property)]
    async fn set_label(
        &self,
        label: String,
        #[zbus(header)] header: Option<Header<'_>>,
    ) -> fdo::Result<()> {
        self.auth.authorize(header.as_ref()).await?;
        self.store
            .set_item_label(&self.collection_id, &self.item_id, label)
            .await
            .map_err(map_store_error)
    }

    #[zbus(property)]
    async fn attributes(
        &self,
        #[zbus(header)] header: Option<Header<'_>>,
    ) -> fdo::Result<HashMap<String, String>> {
        self.auth.authorize(header.as_ref()).await?;
        Ok(self
            .store
            .item(&self.collection_id, &self.item_id)
            .await
            .map_err(map_store_error)?
            .attributes
            .into_iter()
            .collect())
    }

    #[zbus(property)]
    async fn set_attributes(
        &self,
        attributes: HashMap<String, String>,
        #[zbus(header)] header: Option<Header<'_>>,
    ) -> fdo::Result<()> {
        self.auth.authorize(header.as_ref()).await?;
        self.store
            .set_item_attributes(
                &self.collection_id,
                &self.item_id,
                attributes.into_iter().collect(),
            )
            .await
            .map_err(map_store_error)
    }

    #[zbus(property)]
    async fn locked(&self, #[zbus(header)] header: Option<Header<'_>>) -> fdo::Result<bool> {
        self.auth.authorize(header.as_ref()).await?;
        Ok(self.store.is_locked())
    }

    #[zbus(property)]
    async fn created(&self, #[zbus(header)] header: Option<Header<'_>>) -> fdo::Result<u64> {
        self.auth.authorize(header.as_ref()).await?;
        Ok(self
            .store
            .item(&self.collection_id, &self.item_id)
            .await
            .map_err(map_store_error)?
            .created)
    }

    #[zbus(property)]
    async fn modified(&self, #[zbus(header)] header: Option<Header<'_>>) -> fdo::Result<u64> {
        self.auth.authorize(header.as_ref()).await?;
        Ok(self
            .store
            .item(&self.collection_id, &self.item_id)
            .await
            .map_err(map_store_error)?
            .modified)
    }
}
