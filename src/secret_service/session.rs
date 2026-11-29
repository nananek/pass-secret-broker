use futures_util::StreamExt;
use zbus::{
    fdo::{self, DBusProxy},
    interface,
    message::Header,
    names::OwnedUniqueName,
    object_server::ObjectServer,
    Connection, OwnedObjectPath,
};
use zeroize::Zeroizing;

use crate::secret_service::transfer::{Secret, Transfer};

#[derive(Debug)]
pub struct Session {
    transfer: Transfer,
    client: OwnedUniqueName,
    path: OwnedObjectPath,
}

impl Session {
    pub fn new(transfer: Transfer, client: OwnedUniqueName, path: OwnedObjectPath) -> Self {
        Self {
            transfer,
            client,
            path,
        }
    }

    pub fn path(&self) -> &OwnedObjectPath {
        &self.path
    }

    pub fn authorize(&self, header: &Header<'_>) -> fdo::Result<()> {
        if header
            .sender()
            .map(|sender| sender.as_str() == self.client.as_str())
            .unwrap_or(false)
        {
            Ok(())
        } else {
            Err(fdo::Error::AccessDenied(
                "session belongs to another client".into(),
            ))
        }
    }

    pub fn decrypt(&self, secret: &Secret, header: &Header<'_>) -> fdo::Result<Zeroizing<Vec<u8>>> {
        self.authorize(header)?;
        if secret.session != self.path {
            return Err(fdo::Error::InvalidArgs(
                "secret session does not match".into(),
            ));
        }
        self.transfer.decrypt(secret).map_err(map_store_error)
    }

    pub fn encrypt(&self, plaintext: &[u8], header: &Header<'_>) -> fdo::Result<Secret> {
        self.authorize(header)?;
        self.transfer
            .encrypt(plaintext, &self.path)
            .map_err(map_store_error)
    }
}

#[interface(name = "org.freedesktop.Secret.Session")]
impl Session {
    async fn close(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(object_server)] object_server: &ObjectServer,
    ) -> fdo::Result<()> {
        self.authorize(&header)?;
        object_server.remove::<Self, _>(self.path.clone()).await?;
        Ok(())
    }
}

pub async fn spawn_cleanup(connection: Connection, client: OwnedUniqueName, path: OwnedObjectPath) {
    tokio::spawn(async move {
        let Ok(dbus) = DBusProxy::new(&connection).await else {
            return;
        };
        let name = client.to_string();
        let Ok(mut stream) = dbus
            .receive_name_owner_changed_with_args(&[(0, &name), (2, "")])
            .await
        else {
            return;
        };
        if stream.next().await.is_some() {
            let _ = connection.object_server().remove::<Session, _>(path).await;
        }
    });
}

pub fn map_store_error(error: crate::Error) -> fdo::Error {
    match error {
        crate::Error::NotFound(message) => fdo::Error::UnknownObject(message),
        crate::Error::InvalidInput(message) => fdo::Error::InvalidArgs(message),
        crate::Error::Store(message) | crate::Error::Gpg(message) => fdo::Error::Failed(message),
        crate::Error::Locked(message) => fdo::Error::Failed(message),
        crate::Error::Io(error) => fdo::Error::IOError(error.to_string()),
        other => fdo::Error::Failed(other.to_string()),
    }
}
