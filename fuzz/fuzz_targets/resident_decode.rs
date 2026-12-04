#![no_main]

use libfuzzer_sys::fuzz_target;
use passkey_tpm_wire::resident;

fuzz_target!(|data: &[u8]| {
    if let Ok(entries) = resident::decode(data) {
        let bytes = resident::encode(&entries);
        if data.get(4) == Some(&resident::VERSION) {
            // The current encoding is canonical: re-encoding gives the input back.
            assert_eq!(bytes.as_deref(), Ok(data));
        }
        // Older versions are upgraded on encode; either way the entries survive.
        let bytes = bytes.expect("decoded entries re-encode");
        assert_eq!(resident::decode(&bytes), Ok(entries));
    }
});
