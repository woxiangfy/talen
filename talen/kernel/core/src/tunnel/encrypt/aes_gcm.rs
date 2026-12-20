use aes_gcm::{AeadInPlace, Aes128Gcm, Aes256Gcm, Key, KeyInit};
use std::sync::Arc;
use zerocopy::{FromBytes, IntoBytes};

use crate::packet::{StandardAeadTail, ZCPacket};

use super::{Encryptor, Error, NonceGenerator, resolve_nonce};

#[derive(Clone)]
pub struct AesGcmCipher {
    pub(crate) cipher: AesGcmEnum,
    nonces: Arc<NonceGenerator>,
}

#[derive(Clone)]
pub enum AesGcmEnum {
    AES128GCM(Box<Aes128Gcm>),
    AES256GCM(Box<Aes256Gcm>),
}

impl AesGcmCipher {
    pub fn new_128(key: [u8; 16]) -> Self {
        let key: &Key<Aes128Gcm> = &key.into();
        Self {
            cipher: AesGcmEnum::AES128GCM(Box::new(Aes128Gcm::new(key))),
            nonces: Arc::new(NonceGenerator::new()),
        }
    }
    pub fn new_256(key: [u8; 32]) -> Self {
        let key: &Key<Aes256Gcm> = &key.into();
        Self {
            cipher: AesGcmEnum::AES256GCM(Box::new(Aes256Gcm::new(key))),
            nonces: Arc::new(NonceGenerator::new()),
        }
    }
}

impl Encryptor for AesGcmCipher {
    fn decrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error> {
        let pm_header = zc_packet.peer_manager_header().unwrap();
        if !pm_header.is_encrypted() {
            return Ok(());
        }

        let payload_len = zc_packet.payload().len();
        if payload_len < StandardAeadTail::SIZE {
            return Err(Error::PacketTooShort(zc_packet.payload().len()));
        }

        let text_len = payload_len - StandardAeadTail::SIZE;

        let aes_tail = StandardAeadTail::ref_from_suffix(zc_packet.payload())
            .unwrap()
            .1
            .clone();

        let nonce = aes_tail.nonce.into();
        let tag = aes_tail.tag.into();

        let rs = match &self.cipher {
            AesGcmEnum::AES128GCM(aes_gcm) => aes_gcm.decrypt_in_place_detached(
                &nonce,
                &[],
                &mut zc_packet.mut_payload()[..text_len],
                &tag,
            ),
            AesGcmEnum::AES256GCM(aes_gcm) => aes_gcm.decrypt_in_place_detached(
                &nonce,
                &[],
                &mut zc_packet.mut_payload()[..text_len],
                &tag,
            ),
        };

        if rs.is_err() {
            // Callers already report decrypt failures through rate-limited
            // tracing/metrics; writing to stdout here bypassed log filtering
            // and could be flooded by crafted packets.
            return Err(Error::DecryptionFailed);
        }

        let pm_header = zc_packet.mut_peer_manager_header().unwrap();
        pm_header.set_encrypted(false);
        let old_len = zc_packet.buf_len();
        zc_packet
            .mut_inner()
            .truncate(old_len - StandardAeadTail::SIZE);
        Ok(())
    }

    fn encrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error> {
        self.encrypt_with_nonce(zc_packet, None)
    }

    fn encrypt_with_nonce(
        &self,
        zc_packet: &mut ZCPacket,
        nonce: Option<&[u8]>,
    ) -> Result<(), Error> {
        let pm_header = zc_packet.peer_manager_header().unwrap();
        if pm_header.is_encrypted() {
            tracing::warn!(?zc_packet, "packet is already encrypted");
            return Ok(());
        }

        let nonce_bytes = resolve_nonce(&self.nonces, nonce)?;

        let (tag, nonce) = match &self.cipher {
            AesGcmEnum::AES128GCM(aes_gcm) => {
                let nonce = nonce_bytes.into();
                (
                    aes_gcm.encrypt_in_place_detached(&nonce, &[], zc_packet.mut_payload()),
                    nonce,
                )
            }
            AesGcmEnum::AES256GCM(aes_gcm) => {
                let nonce = nonce_bytes.into();
                (
                    aes_gcm.encrypt_in_place_detached(&nonce, &[], zc_packet.mut_payload()),
                    nonce,
                )
            }
        };

        let tail = StandardAeadTail {
            tag: tag.map_err(|_| Error::EncryptionFailed)?.into(),
            nonce: nonce.into(),
        };

        let pm_header = zc_packet.mut_peer_manager_header().unwrap();
        pm_header.set_encrypted(true);
        zc_packet.mut_inner().extend_from_slice(tail.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        packet::{StandardAeadTail, ZCPacket},
        tunnel::encrypt::{Encryptor, aes_gcm::AesGcmCipher},
    };
    use zerocopy::FromBytes;

    #[test]
    fn test_aes_gcm_cipher() {
        let key = [0u8; 16];
        let cipher = AesGcmCipher::new_128(key);
        let text = b"1234567";
        let mut packet = ZCPacket::new_with_payload(text);
        packet.fill_peer_manager_hdr(0, 0, 0);
        cipher.encrypt(&mut packet).unwrap();
        assert_eq!(packet.payload().len(), text.len() + StandardAeadTail::SIZE);
        assert!(packet.peer_manager_header().unwrap().is_encrypted());

        cipher.decrypt(&mut packet).unwrap();
        assert_eq!(packet.payload(), text);
        assert!(!packet.peer_manager_header().unwrap().is_encrypted());
    }

    #[test]
    fn encrypt_uses_stable_boot_prefix_and_incrementing_counter() {
        let key = [5u8; 16];
        let cipher = AesGcmCipher::new_128(key);

        let mut first = ZCPacket::new_with_payload(b"first");
        first.fill_peer_manager_hdr(0, 0, 0);
        cipher.encrypt(&mut first).unwrap();

        let mut second = ZCPacket::new_with_payload(b"second");
        second.fill_peer_manager_hdr(0, 0, 0);
        cipher.encrypt(&mut second).unwrap();

        let first_tail = StandardAeadTail::ref_from_suffix(first.payload())
            .unwrap()
            .1;
        let second_tail = StandardAeadTail::ref_from_suffix(second.payload())
            .unwrap()
            .1;
        assert_eq!(&first_tail.nonce[..8], &second_tail.nonce[..8]);
        let first_counter = u32::from_be_bytes(first_tail.nonce[8..].try_into().unwrap());
        let second_counter = u32::from_be_bytes(second_tail.nonce[8..].try_into().unwrap());
        assert_eq!(second_counter, first_counter + 1);

        cipher.decrypt(&mut first).unwrap();
        assert_eq!(first.payload(), b"first");
    }

    #[test]
    fn test_aes_gcm_cipher_with_nonce() {
        let key = [7u8; 16];
        let cipher = AesGcmCipher::new_128(key);
        let text = b"Hello";
        let nonce = [3u8; 12];

        let mut packet1 = ZCPacket::new_with_payload(text);
        packet1.fill_peer_manager_hdr(0, 0, 0);
        cipher
            .encrypt_with_nonce(&mut packet1, Some(&nonce))
            .unwrap();

        let mut packet2 = ZCPacket::new_with_payload(text);
        packet2.fill_peer_manager_hdr(0, 0, 0);
        cipher
            .encrypt_with_nonce(&mut packet2, Some(&nonce))
            .unwrap();

        assert_eq!(packet1.payload(), packet2.payload());

        let tail = StandardAeadTail::ref_from_suffix(packet1.payload())
            .unwrap()
            .1;
        assert_eq!(tail.nonce, nonce);

        cipher.decrypt(&mut packet1).unwrap();
        assert_eq!(packet1.payload(), text);
    }
}
