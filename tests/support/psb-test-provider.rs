#![allow(clippy::type_complexity)]

//! Minimal fake Secret Service provider used by the integration tests.
//!
//! It stores no secrets. Each app's provider returns items whose paths and
//! GetSecret payload contain its own app id, so a test can prove that app A's
//! calls never reach app B's provider.

#[cfg(feature = "test-support")]
mod imp {
    use std::{collections::HashMap, time::Duration};

    use clap::Parser;
    use zbus::{
        connection::Builder,
        message::Message,
        OwnedObjectPath,
        Variant,
    };

    #[derive(Debug, Parser)]
    struct Args {
        #[arg(long)]
        app: String,
    }

    struct Service {
        app: String,
        item: OwnedObjectPath,
        session: OwnedObjectPath,
    }

    struct Item {
        app: String,
    }

    struct Session;

    struct TestIface {
        app: String,
    }

    #[zbus::interface(name = "org.freedesktop.Secret.Service")]
    impl Service {
        fn search_items(
            &self,
            _attributes: HashMap<String, String>,
        ) -> (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) {
            (vec![self.item.clone()], vec![])
        }

        #[zbus(name = "GetSecrets")]
        fn get_secrets(
            &self,
            items: Vec<OwnedObjectPath>,
            session: OwnedObjectPath,
        ) -> HashMap<
            OwnedObjectPath,
            (OwnedObjectPath, Vec<u8>, String, Vec<u8>),
        > {
            let mut out = HashMap::new();
            for item in items {
                if item == self.item {
                    out.insert(
                        item,
                        (
                            session.clone(),
                            self.app.as_bytes().to_vec(),
                            "text/plain".to_string(),
                            vec![],
                        ),
                    );
                }
            }
            out
        }

        fn open_session(
            &self,
            _algorithm: String,
            _input: Variant<'_>,
        ) -> (Variant<'static>, OwnedObjectPath) {
            (
                Variant::from(String::new()),
                self.session.clone(),
            )
        }

        #[zbus(name = "ReadAlias")]
        fn read_alias(&self, _name: String) -> OwnedObjectPath {
            OwnedObjectPath::try_from("/org/freedesktop/secrets/collection/default")
                .unwrap()
        }

        #[zbus(name = "SetAlias")]
        fn set_alias(
            &self,
            _name: String,
            _collection: OwnedObjectPath,
        ) {
        }

        fn unlock(
            &self,
            objects: Vec<OwnedObjectPath>,
        ) -> (Vec<OwnedObjectPath>, OwnedObjectPath) {
            (
                objects,
                OwnedObjectPath::try_from("/org/freedesktop/secrets/prompt/unlock")
                    .unwrap(),
            )
        }

        fn lock(
            &self,
            objects: Vec<OwnedObjectPath>,
        ) -> (Vec<OwnedObjectPath>, OwnedObjectPath) {
            (
                objects,
                OwnedObjectPath::try_from("/org/freedesktop/secrets/prompt/lock")
                    .unwrap(),
            )
        }

        #[zbus(name = "ChangeLock")]
        fn change_lock(
            &self,
            _collection: OwnedObjectPath,
        ) -> OwnedObjectPath {
            OwnedObjectPath::try_from("/org/freedesktop/secrets/prompt/lock")
                .unwrap()
        }
    }

    #[zbus::interface(name = "org.freedesktop.Secret.Item")]
    impl Item {
        #[zbus(name = "GetSecret")]
        fn get_secret(
            &self,
            session: OwnedObjectPath,
        ) -> (OwnedObjectPath, Vec<u8>, String, Vec<u8>) {
            (
                session,
                self.app.as_bytes().to_vec(),
                "text/plain".to_string(),
                vec![],
            )
        }

        #[zbus(name = "SetSecret")]
        fn set_secret(
            &self,
            _secret: (OwnedObjectPath, Vec<u8>, String, Vec<u8>),
        ) {
        }

        fn delete(&self) -> OwnedObjectPath {
            OwnedObjectPath::try_from("/").unwrap()
        }

        #[zbus(property)]
        fn label(&self) -> String {
            format!("item for {}", self.app)
        }

        #[zbus(property)]
        fn attributes(&self) -> HashMap<String, String> {
            HashMap::from([
                ("app".to_string(), self.app.clone()),
                ("service".to_string(), "psb-test".to_string()),
            ])
        }

        #[zbus(property)]
        fn locked(&self) -> bool {
            false
        }
    }

    #[zbus::interface(name = "org.freedesktop.Secret.Session")]
    impl Session {
        fn close(&self) {}
    }

    #[zbus::interface(name = "org.example.Test")]
    impl TestIface {
        fn echo(&self, text: String) -> String {
            format!("{}:{}", self.app, text)
        }

        fn complex(
            &self,
            map: HashMap<String, String>,
            paths: Vec<OwnedObjectPath>,
            bytes: Vec<u8>,
        ) -> (HashMap<String, String>, Vec<OwnedObjectPath>, Vec<u8>)
        {
            (map, paths, bytes)
        }

        fn echo_variant(&self, value: Variant<'_>) -> String {
            format!("{}:{value}", self.app)
        }

    }

    pub fn main() {
        let args = Args::parse();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        if let Err(e) = runtime.block_on(run(args)) {
            eprintln!("psb-test-provider: {e}");
            std::process::exit(1);
        }
    }

    async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
        let app = args.app;
        let address = std::env::var("DBUS_SESSION_BUS_ADDRESS")?;
        let item = OwnedObjectPath::try_from(format!("/item/{app}/1"))?;
        let session =
            OwnedObjectPath::try_from("/org/freedesktop/secrets/session/1")?;

        let service = Service {
            app: app.clone(),
            item: item.clone(),
            session: session.clone(),
        };
        let connection = Builder::address(address.as_str())
            .name("org.freedesktop.secrets")
            .serve_at("/org/freedesktop/secrets", service)
            .serve_at(
                "/org/freedesktop/secrets/session/1",
                Session,
            )
            .serve_at(
                item.as_str(),
                Item {
                    app: app.clone(),
                },
            )
            .serve_at(
                "/test",
                TestIface {
                    app: app.clone(),
                },
            )
            .build()
            .await?;

        // Emit a heartbeat signal. The broker must only deliver it to callers
        // that were resolved to this app.
        let signal_connection = connection.clone();
        let signal_app = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let Ok(msg) = Message::signal(
                    "/test",
                    "org.example.Test",
                    "Ping",
                )
                .build(&(signal_app.as_str(),))
                else {
                    break;
                };
                if signal_connection.send(&msg).await.is_err() {
                    break;
                }
            }
        });

        futures_util::future::pending::<()>().await;
        Ok(())
    }
}

#[cfg(feature = "test-support")]
fn main() {
    imp::main();
}

#[cfg(not(feature = "test-support"))]
fn main() {
    eprintln!("psb-test-provider requires --features test-support");
    std::process::exit(2);
}
