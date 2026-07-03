//! Windows DPAPI wrapper
//!
//! Provides safe Rust interface for decrypting DPAPI-secured data using CryptUnprotectData.

use anyhow::Result;
use windows::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};

/// Decrypts data using Windows DPAPI (Data Protection API)
///
/// Specifically utilized to decrypt the master key stored in Discord's Local State file.
pub fn decrypt_dpapi(encrypted_data: &[u8]) -> Result<Vec<u8>> {
    unsafe {
        // Map input slice to a CRYPT_INTEGER_BLOB
        let input_blob = CRYPT_INTEGER_BLOB {
            cbData: encrypted_data.len() as u32,
            pbData: encrypted_data.as_ptr() as *mut u8,
        };

        // Initialize output BLOB
        let mut output_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };

        // Invoke DPAPI CryptUnprotectData
        let result = CryptUnprotectData(
            &input_blob,      // pDataIn
            None,             // ppszDataDescr
            None,             // pOptionalEntropy
            None,             // pvReserved
            None,             // pPromptStruct
            0,                // dwFlags
            &mut output_blob, // pDataOut
        );

        if result.is_err() {
            anyhow::bail!("CryptUnprotectData failed: {:?}", result);
        }

        // Validate returned data
        if output_blob.pbData.is_null() || output_blob.cbData == 0 {
            anyhow::bail!("DPAPI returned empty data");
        }

        // Copy raw decrypted buffer into Vec
        let decrypted =
            std::slice::from_raw_parts(output_blob.pbData, output_blob.cbData as usize).to_vec();

        // Release the memory allocated by the OS API
        windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(
            output_blob.pbData as *mut _,
        ));

        Ok(decrypted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dpapi_invalid_data() {
        // Verify that passing invalid ciphertext returns an error as expected
        let result = decrypt_dpapi(b"invalid data");
        assert!(result.is_err());
    }
}
