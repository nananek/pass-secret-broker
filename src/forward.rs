use std::num::NonZeroU32;

use zbus::{
    message::{Flags, Message, Type},
    names::OwnedUniqueName,
    OwnedFd,
};

use crate::{Error, Result};

/// Rebuild a method call for the provider bus without deserializing the body.
/// The original bytes and signature are copied verbatim; only the header
/// fields that a proxy must own (destination, serial, flags) change.
pub fn build_forward_call(
    msg: &Message,
    serial: NonZeroU32,
) -> Result<Message> {
    let header = msg.header();
    let path = header
        .path()
        .ok_or_else(|| Error::Internal("method call without a path".into()))?
        .to_owned();
    let member = header
        .member()
        .ok_or_else(|| {
            Error::Internal("method call without a member".into())
        })?
        .to_owned();

    let mut builder = Message::method_call(path, member)
        .destination("org.freedesktop.secrets")
        .serial(serial)
        .endian(header.primary().endian_sig().into());

    if let Some(interface) = header.interface() {
        builder = builder.interface(interface.to_owned());
    }

    // NO_AUTO_START is meaningless on the private bus (it has no service
    // directory) and must not leak the caller's flag byte semantics. Keep the
    // rest, including NO_REPLY_EXPECTED and unknown bits.
    let mut flags = header.primary().flags();
    flags.remove(Flags::NO_AUTO_START);
    builder = builder.with_flags(flags);

    let body = msg.body();
    let fds = clone_fds(&body)?;
    // SAFETY: the body bytes and signature come from the same validated
    // message and are copied together with their file descriptors.
    unsafe {
        builder.build_raw_body(
            body.data().bytes(),
            body.signature().clone(),
            fds,
        )
    }
    .map_err(Error::from)
}

/// Rebuild the provider's method return or error as a reply to the original
/// caller. Error names are preserved.
pub fn build_reply(original: &Message, reply: &Message) -> Result<Message> {
    let header = original.header();
    let builder = match reply.message_type() {
        Type::MethodReturn => Message::method_return(&header),
        Type::Error => {
            let name = reply
                .header()
                .error_name()
                .ok_or_else(|| {
                    Error::Internal("error reply without an error name".into())
                })?
                .to_owned();
            Message::error(&header, name)
        }
        other => {
            return Err(Error::Internal(format!(
                "not a reply message: {other:?}"
            )))
        }
    };

    // The provider chose the endianness of its body; keep the header in
    // agreement instead of assuming the host byte order.
    let builder = builder.endian(reply.header().primary().endian_sig().into());

    let body = reply.body();
    let fds = clone_fds(&body)?;
    // SAFETY: see build_forward_call.
    unsafe {
        builder.build_raw_body(
            body.data().bytes(),
            body.signature().clone(),
            fds,
        )
    }
    .map_err(Error::from)
}

/// Rebuild a provider signal as a unicast signal to one known caller of the
/// same app. Signals are never broadcast, because a broadcast would expose
/// one app's prompt/state events to every connection on the session bus.
pub fn build_signal_for(
    msg: &Message,
    caller: &OwnedUniqueName,
) -> Result<Message> {
    let header = msg.header();
    let path = header
        .path()
        .ok_or_else(|| Error::Internal("signal without a path".into()))?
        .to_owned();
    let interface = header
        .interface()
        .ok_or_else(|| {
            Error::Internal("signal without an interface".into())
        })?
        .to_owned();
    let member = header
        .member()
        .ok_or_else(|| Error::Internal("signal without a member".into()))?
        .to_owned();

    let builder = Message::signal(path, interface, member)
        .destination(caller.as_str())
        .endian(header.primary().endian_sig().into());

    let body = msg.body();
    let fds = clone_fds(&body)?;
    // SAFETY: see build_forward_call.
    unsafe {
        builder.build_raw_body(
            body.data().bytes(),
            body.signature().clone(),
            fds,
        )
    }
    .map_err(Error::from)
}

fn clone_fds(body: &zbus::message::Body) -> Result<Vec<OwnedFd>> {
    #[cfg(unix)]
    {
        body.data()
            .fds()
            .iter()
            .map(|fd| {
                let owned = fd
                    .try_to_owned()
                    .map_err(|e| Error::Internal(format!("cannot clone fd: {e}")))?;
                Ok(OwnedFd::from(owned))
            })
            .collect()
    }
    #[cfg(not(unix))]
    {
        let _ = body;
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use zbus::{
        message::Message,
        names::UniqueName,

    };

    use super::*;

    fn caller() -> OwnedUniqueName {
        UniqueName::try_from(":1.42").unwrap().into()
    }

    #[test]
    fn preserves_complex_body_and_signature() {
        let body = (
            std::collections::HashMap::from([("app", zbus::Variant::from("joplin"))]),
            vec![zbus::OwnedObjectPath::try_from(
                "/org/freedesktop/secrets/item/1",
            )
            .unwrap()],
            vec![1u8, 2, 3],
        );
        let original = Message::method_call(
            "/org/freedesktop/secrets",
            "SearchItems",
        )
        .interface("org.freedesktop.Secret.Service")
        .sender(caller().as_str())
        .build(&body)
        .unwrap();

        let forwarded =
            build_forward_call(&original, NonZeroU32::new(7).unwrap()).unwrap();
        assert_eq!(forwarded.header().primary().serial_num().get(), 7);
        assert_eq!(
            forwarded.header().destination().unwrap().to_string(),
            "org.freedesktop.secrets"
        );
        assert_eq!(
            forwarded.body().signature(),
            original.body().signature()
        );

        let body = forwarded.body();
        let decoded: (std::collections::HashMap<String, zbus::Variant<'_>>, Vec<zbus::OwnedObjectPath>, Vec<u8>) =
            body.deserialize().unwrap();
        assert_eq!(decoded.0["app"], zbus::Variant::from("joplin"));
        assert_eq!(decoded.2, vec![1, 2, 3]);
    }

    #[test]
    fn preserves_no_reply_expected() {
        let original = Message::method_call("/x", "Ping")
            .with_flags(Flags::NO_REPLY_EXPECTED)
            .build(&())
            .unwrap();
        let forwarded =
            build_forward_call(&original, NonZeroU32::new(1).unwrap()).unwrap();
        assert!(forwarded
            .header()
            .primary()
            .flags()
            .contains(Flags::NO_REPLY_EXPECTED));
    }

    #[test]
    fn reply_goes_to_original_sender_and_serial() {
        let original = Message::method_call("/x", "Ping")
            .sender(caller().as_str())
            .build(&())
            .unwrap();
        let provider_reply = Message::method_return(&original.header())
            .build(&("pong", 5u32))
            .unwrap();

        let reply = build_reply(&original, &provider_reply).unwrap();
        assert_eq!(
            reply.header().reply_serial().unwrap(),
            original.header().primary().serial_num()
        );
        assert_eq!(
            reply.header().destination().unwrap().to_string(),
            ":1.42"
        );
        let body: (String, u32) = reply.body().deserialize().unwrap();
        assert_eq!(body, ("pong".to_string(), 5));
    }

    #[test]
    fn error_reply_preserves_error_name() {
        let original = Message::method_call("/x", "Ping")
            .sender(caller().as_str())
            .build(&())
            .unwrap();
        let provider_error = Message::error(
            &original.header(),
            "org.freedesktop.DBus.Error.UnknownObject",
        )
        .build(&("missing",))
        .unwrap();

        let reply = build_reply(&original, &provider_error).unwrap();
        assert_eq!(
            reply.header().error_name().unwrap().to_string(),
            "org.freedesktop.DBus.Error.UnknownObject"
        );
    }

    #[test]
    fn preserves_big_endian_body() {
        use zbus::message::EndianSig;
        use zbus::wire::Endian;

        let original = Message::method_call("/test", "Echo")
            .interface("org.example.Test")
            .endian(Endian::Big)
            .build(&("hello", 7u32))
            .unwrap();
        let forwarded =
            build_forward_call(&original, NonZeroU32::new(9).unwrap()).unwrap();
        assert_eq!(
            forwarded.header().primary().endian_sig(),
            EndianSig::Big
        );
        let body: (String, u32) = forwarded.body().deserialize().unwrap();
        assert_eq!(body, ("hello".to_string(), 7));

        let provider_reply = Message::method_return(&original.header())
            .endian(Endian::Big)
            .build(&("pong",))
            .unwrap();
        let reply = build_reply(&original, &provider_reply).unwrap();
        assert_eq!(reply.header().primary().endian_sig(), EndianSig::Big);
        let body: String = reply.body().deserialize().unwrap();
        assert_eq!(body, "pong");
    }

    #[test]
    fn signal_is_unicast_and_keeps_body() {
        let original = Message::signal(
            "/org/freedesktop/secrets",
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
        )
        .sender(":1.9")
        .build(&zbus::Structure::from(("a", "b")))
        .unwrap();

        let signal = build_signal_for(&original, &caller()).unwrap();
        assert_eq!(
            signal.header().destination().unwrap().to_string(),
            ":1.42"
        );
        assert_eq!(
            signal.body().signature(),
            original.body().signature()
        );
    }
}
