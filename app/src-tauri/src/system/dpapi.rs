use base64::{engine::general_purpose, Engine as _};

pub const DPAPI_PREFIX: &str = "dpapi:v1:";

pub fn is_encrypted(value: &str) -> bool {
    value.starts_with(DPAPI_PREFIX)
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::{ffi::c_void, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
    };
    use zeroize::{Zeroize, Zeroizing};

    pub fn encrypt_string(plain: &str) -> Result<String, String> {
        if plain.is_empty() {
            return Ok(String::new());
        }
        let mut input = Zeroizing::new(plain.as_bytes().to_vec());
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(input.len())
                .map_err(|_| "Слишком большой секрет для шифрования DPAPI.".to_string())?,
            pbData: input.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };

        // SAFETY: `in_blob` points to valid `input` bytes; `out_blob.pbData` is freed with `LocalFree`.
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pbData.is_null() {
            return Err(format!(
                "Ошибка шифрования DPAPI: {}",
                std::io::Error::last_os_error()
            ));
        }

        let encoded = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let b64 = general_purpose::STANDARD.encode(slice);
            LocalFree(out_blob.pbData.cast::<c_void>());
            b64
        };
        Ok(format!("{DPAPI_PREFIX}{encoded}"))
    }

    pub fn decrypt_string(value: &str) -> Result<String, String> {
        let Some(b64) = value.strip_prefix(DPAPI_PREFIX) else {
            return Ok(value.to_string());
        };
        let mut raw = general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|_| "Повреждённый base64 в зашифрованном поле DPAPI.".to_string())?;
        if raw.is_empty() {
            return Err("Пустой блок данных DPAPI.".to_string());
        }

        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(raw.len())
                .map_err(|_| "Слишком большой блок DPAPI.".to_string())?,
            pbData: raw.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };

        // SAFETY: `in_blob` points to valid decoded bytes; `out_blob.pbData` is freed with `LocalFree`.
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pbData.is_null() {
            return Err(
                "Не удалось расшифровать секреты DPAPI (файл создан под другой учётной записью или на другом ПК)."
                    .to_string(),
            );
        }

        let bytes = unsafe {
            let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
            let owned = slice.to_vec();
            slice.zeroize();
            LocalFree(out_blob.pbData.cast::<c_void>());
            owned
        };
        String::from_utf8(bytes)
            .map_err(|_| "Расшифрованные данные DPAPI не являются корректным UTF-8.".to_string())
    }
}

#[cfg(not(windows))]
mod win {
    use super::*;

    pub fn encrypt_string(plain: &str) -> Result<String, String> {
        Ok(plain.to_string())
    }

    pub fn decrypt_string(value: &str) -> Result<String, String> {
        if is_encrypted(value) {
            return Err("Расшифровка DPAPI поддерживается только в Windows.".to_string());
        }
        Ok(value.to_string())
    }
}

pub use win::{decrypt_string, encrypt_string};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_dpapi_and_rejects_corrupt_payload() {
        let secret = "https://panel.example.com/sub/top-secret-token-123";
        let enc = encrypt_string(secret).unwrap();
        #[cfg(windows)]
        {
            assert!(is_encrypted(&enc));
            assert!(!enc.contains("top-secret-token"));
        }
        assert_eq!(decrypt_string(&enc).unwrap(), secret);
        // Plaintext values pass through transparently for backward compatibility.
        assert_eq!(decrypt_string("plain-value").unwrap(), "plain-value");
        assert!(decrypt_string("dpapi:v1:not-valid-dpapi-blob!!!").is_err());
    }
}
