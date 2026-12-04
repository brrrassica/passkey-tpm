#![no_main]

use libfuzzer_sys::fuzz_target;
use passkey_tpm_wire::credid::{CredBlobs, IdBody};

fuzz_target!(|data: &[u8]| {
    // Never panics; anything accepted re-encodes to exactly the same bytes (canonical form).
    if let Ok(blobs) = CredBlobs::decode(data) {
        assert_eq!(blobs.encode().as_deref(), Ok(data));
    }
    if let Ok(body) = IdBody::decode(data) {
        assert_eq!(body.encode().as_deref(), Ok(data));
    }
});
