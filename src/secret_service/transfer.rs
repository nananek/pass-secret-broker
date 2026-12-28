use std::sync::LazyLock;

use aes::{
    cipher::{block_padding::Pkcs7, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit},
    Aes128,
};
use hkdf::Hkdf;
use num_bigint::BigUint;
use num_traits::One;
use rand::{rngs::SysRng, TryRng};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zbus::{OwnedObjectPath, Type};
use zeroize::Zeroizing;

use crate::{Error, Result};

const DH_PRIME_BE: [u8; 128] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6,
    0x49, 0x28, 0x66, 0x51, 0xEC, 0xE6, 0x53, 0x81, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

static DH_PRIME: LazyLock<BigUint> = LazyLock::new(|| BigUint::from_bytes_be(&DH_PRIME_BE));

#[derive(Type, Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Secret {
    pub session: OwnedObjectPath,
    pub parameters: Vec<u8>,
    pub value: Vec<u8>,
    pub content_type: String,
}

#[derive(Debug, Clone)]
pub enum Transfer {
    Plain,
    Dh(Dh),
}

#[derive(Debug, Clone)]
pub struct Dh {
    key: [u8; 16],
}

impl Transfer {
    pub fn dh(client_pub: &[u8]) -> Result<(Self, Vec<u8>)> {
        if client_pub.len() != DH_PRIME_BE.len() {
            return Err(Error::InvalidInput(
                "DH public key must be 128 bytes".into(),
            ));
        }
        let client = BigUint::from_bytes_be(client_pub);
        let one = BigUint::one();
        let p_minus_one = &*DH_PRIME - &one;
        if client <= one || client >= p_minus_one {
            return Err(Error::InvalidInput("invalid DH public key".into()));
        }

        let mut private = [0u8; 128];
        loop {
            fill_os_random(&mut private)?;
            if private.iter().any(|b| *b != 0) {
                break;
            }
        }
        let private = BigUint::from_bytes_be(&private);
        let pubkey = BigUint::from(2u8).modpow(&private, &DH_PRIME);
        let shared = client.modpow(&private, &DH_PRIME);
        let shared = pad_be(&shared)?;

        let hk = Hkdf::<Sha256>::new(None, &shared);
        let mut okm = [0u8; 16];
        hk.expand(&[], &mut okm)
            .map_err(|_| Error::Internal("HKDF expand failed".into()))?;

        Ok((Self::Dh(Dh { key: okm }), pad_be(&pubkey)?))
    }

    pub fn plain() -> Self {
        Self::Plain
    }

    pub fn decrypt(&self, secret: &Secret) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Plain => Ok(Zeroizing::new(secret.value.clone())),
            Self::Dh(dh) => {
                if secret.parameters.len() != 16 {
                    return Err(Error::InvalidInput("DH IV must be 16 bytes".into()));
                }
                let plain = Aes128CbcDec::new_from_slices(&dh.key, &secret.parameters)
                    .map_err(|_| Error::InvalidInput("DH IV must be 16 bytes".into()))?
                    .decrypt_padded_vec::<Pkcs7>(&secret.value)
                    .map_err(|_| Error::InvalidInput("invalid encrypted secret".into()))?;
                Ok(Zeroizing::new(plain))
            }
        }
    }

    pub fn encrypt(&self, value: &[u8], session: &OwnedObjectPath) -> Result<Secret> {
        match self {
            Self::Plain => Ok(Secret {
                session: session.clone(),
                parameters: Vec::new(),
                value: value.to_vec(),
                content_type: "text/plain".into(),
            }),
            Self::Dh(dh) => {
                let mut iv = [0u8; 16];
                fill_os_random(&mut iv)?;
                let ciphertext = Aes128CbcEnc::new_from_slices(&dh.key, &iv)
                    .map_err(|_| Error::Internal("invalid DH key or IV length".into()))?
                    .encrypt_padded_vec::<Pkcs7>(value);
                Ok(Secret {
                    session: session.clone(),
                    parameters: iv.to_vec(),
                    value: ciphertext,
                    content_type: "text/plain".into(),
                })
            }
        }
    }
}

fn fill_os_random(dst: &mut [u8]) -> Result<()> {
    SysRng
        .try_fill_bytes(dst)
        .map_err(|e| Error::Internal(format!("OS random source failed: {e}")))
}

fn pad_be(value: &BigUint) -> Result<Vec<u8>> {
    let bytes = value.to_bytes_be();
    if bytes.len() > DH_PRIME_BE.len() {
        return Err(Error::Internal("DH value is too wide".into()));
    }
    let mut out = vec![0u8; DH_PRIME_BE.len()];
    out[DH_PRIME_BE.len() - bytes.len()..].copy_from_slice(&bytes);
    Ok(out)
}

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_short_and_degenerate_dh_keys() {
        assert!(Transfer::dh(&[0u8; 127]).is_err());
        let mut zero = [0u8; 128];
        assert!(Transfer::dh(&zero).is_err());
        zero[127] = 1;
        assert!(Transfer::dh(&zero).is_err());
    }

    #[test]
    fn dh_round_trip() {
        let mut client_private = [0u8; 128];
        fill_os_random(&mut client_private).unwrap();
        let client_private = BigUint::from_bytes_be(&client_private);
        let client_pub = pad_be(&BigUint::from(2u8).modpow(&client_private, &DH_PRIME)).unwrap();
        let (server, server_pub) = Transfer::dh(&client_pub).unwrap();
        let client_shared = BigUint::from_bytes_be(&server_pub).modpow(&client_private, &DH_PRIME);
        let client_shared = pad_be(&client_shared).unwrap();
        let hk = Hkdf::<Sha256>::new(None, &client_shared);
        let mut key = [0u8; 16];
        hk.expand(&[], &mut key).unwrap();

        let session = OwnedObjectPath::try_from("/org/freedesktop/secrets/session/test").unwrap();
        let secret = server.encrypt(b"hello", &session).unwrap();
        assert_eq!(&secret.parameters.len(), &16);
        let plain = Transfer::Dh(Dh { key }).decrypt(&secret).unwrap();
        assert_eq!(&*plain, b"hello");
    }

    #[test]
    fn dh_rejects_bad_iv() {
        let mut client_private = [0u8; 128];
        fill_os_random(&mut client_private).unwrap();
        let client_private = BigUint::from_bytes_be(&client_private);
        let client_pub = pad_be(&BigUint::from(2u8).modpow(&client_private, &DH_PRIME)).unwrap();
        let (server, _) = Transfer::dh(&client_pub).unwrap();
        let session = OwnedObjectPath::try_from("/org/freedesktop/secrets/session/test").unwrap();
        let mut secret = server.encrypt(b"hello", &session).unwrap();
        secret.parameters.truncate(1);
        assert!(server.decrypt(&secret).is_err());
    }
}
