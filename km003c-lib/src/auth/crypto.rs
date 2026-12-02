//! AES-128-ECB with the protocol keys.

use super::*;

/// AES-128-ECB encrypt 32 bytes
pub(crate) fn aes_ecb_encrypt(plaintext: &[u8; 32], key: &[u8; 16]) -> [u8; 32] {
    let cipher = Aes128::new(key.into());
    let mut output = *plaintext;

    for block in output.as_chunks_mut::<AES_BLOCK_SIZE>().0 {
        encrypt_aes_block(&cipher, block);
    }

    output
}

/// AES-128-ECB decrypt 32 bytes
pub(crate) fn aes_ecb_decrypt(ciphertext: &[u8; 32], key: &[u8; 16]) -> [u8; 32] {
    let cipher = Aes128::new(key.into());
    let mut output = *ciphertext;

    for block in output.as_chunks_mut::<AES_BLOCK_SIZE>().0 {
        decrypt_aes_block(&cipher, block);
    }

    output
}

pub(crate) fn encrypt_aes_block(cipher: &Aes128, bytes: &mut [u8]) {
    let block: &mut [u8; AES_BLOCK_SIZE] = bytes.try_into().expect("AES chunk has the block size");
    cipher.encrypt_block(block.into());
}

pub(crate) fn decrypt_aes_block(cipher: &Aes128, bytes: &mut [u8]) {
    let block: &mut [u8; AES_BLOCK_SIZE] = bytes.try_into().expect("AES chunk has the block size");
    cipher.decrypt_block(block.into());
}

/// AES-128-ECB decrypt a single 16-byte block
///
/// Useful for protocol research and manual decryption of individual blocks.
pub fn aes_ecb_decrypt_block(ciphertext: &[u8; 16], key: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(key.into());
    let mut output = *ciphertext;
    decrypt_aes_block(&cipher, &mut output);
    output
}

/// AES-128-ECB decrypt multiple 16-byte blocks
///
/// # Arguments
/// * `ciphertext` - Encrypted data (must be multiple of 16 bytes)
/// * `key` - 16-byte AES key
///
/// # Returns
/// Decrypted data, or error if ciphertext length is not a multiple of 16
pub fn aes_ecb_decrypt_blocks(ciphertext: &[u8], key: &[u8; 16]) -> Result<Vec<u8>, crate::error::KMError> {
    if !ciphertext.len().is_multiple_of(AES_BLOCK_SIZE) {
        return Err(crate::error::KMError::NotAMultiple {
            what: "AES ciphertext",
            unit: AES_BLOCK_SIZE,
            actual: ciphertext.len(),
        });
    }

    let cipher = Aes128::new(key.into());
    let mut output = ciphertext.to_vec();

    for block in output.as_chunks_mut::<AES_BLOCK_SIZE>().0 {
        decrypt_aes_block(&cipher, block);
    }

    Ok(output)
}
