//! Where a credential's TPM key blobs live, and how a handle ID finds them (passkey-tpm#18).
//!
//! A discoverable credential gets a short handle ID and keeps its blobs in the user's resident
//! store; a non-discoverable one carries its blobs in the ID. The two decisions that keep this
//! safe are proven here:
//!
//! - [`id_form`]: a handle ID is issued exactly for discoverable credentials, the only ones
//!   that have a resident entry to hold the blobs. A handle for a non-discoverable credential
//!   would point at nothing, a blobs ID for a discoverable one would be long again.
//! - [`find_credential`]: a handle resolves only to an entry whose credential ID equals the
//!   presented ID byte for byte, and to the first such entry. The resident store rejects
//!   duplicate IDs, so that entry is the only one. A prefix, a truncated ID or another
//!   entry's ID never resolves.
//!
//! The tag check that comes before (HMAC over `rpIdHash ‖ body` with the user's key) and the
//! TPM policy on the blobs are unchanged; this lookup only runs on IDs that passed the tag.

use vstd::prelude::*;

verus! {

/// Length of a handle-form credential ID: version byte, 16-byte handle, 16-byte tag.
pub const HANDLE_ID_LEN: usize = 33;

/// The longest ID that survives a relying party storing 256 base64url characters (Bitwarden):
/// 192 bytes encode to exactly 256 characters.
pub const RP_SAFE_ID_LEN: usize = 192;

/// The form of a new credential's ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdForm {
    /// A random handle; the blobs go into the resident entry.
    Handle,
    /// The blobs themselves (stateless).
    Blobs,
}

/// The ID form for a new credential: a handle exactly when it is discoverable.
pub fn id_form(discoverable: bool) -> (f: IdForm)
    ensures
        discoverable <==> f == IdForm::Handle,
        !discoverable <==> f == IdForm::Blobs,
{
    if discoverable {
        IdForm::Handle
    } else {
        IdForm::Blobs
    }
}

/// Handle IDs fit in what relying parties with short ID columns store.
pub proof fn handle_ids_fit_short_rp_columns()
    ensures
        HANDLE_ID_LEN <= RP_SAFE_ID_LEN,
        // base64url without padding: ceil(33 / 3) * 4 = 44 characters.
        (HANDLE_ID_LEN + 2) / 3 * 4 <= 64,
{
}

/// Byte-for-byte equality of two slices of any length.
#[allow(clippy::indexing_slicing)] // Verus proves bounds
fn bytes_eq(a: &[u8], b: &[u8]) -> (r: bool)
    ensures
        r == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            0 <= i <= a.len(),
            a.len() == b.len(),
            forall|j: int| 0 <= j < i ==> #[trigger] a@[j] == b@[j],
        decreases a.len() - i,
    {
        if a[i] != b[i] {
            assert(a@[i as int] != b@[i as int]);
            return false;
        }
        i += 1;
    }
    assert(a@ =~= b@);
    true
}

/// Index of the first entry in `ids` equal to `id`, if any.
#[allow(clippy::indexing_slicing)] // Verus proves bounds
pub fn find_credential(ids: &[&[u8]], id: &[u8]) -> (r: Option<usize>)
    ensures
        match r {
            Some(i) => i < ids@.len() && ids@[i as int]@ == id@ && forall|j: int|
                0 <= j < i ==> (#[trigger] ids@[j])@ != id@,
            None => forall|j: int| 0 <= j < ids@.len() ==> (#[trigger] ids@[j])@ != id@,
        },
{
    let mut i: usize = 0;
    while i < ids.len()
        invariant
            0 <= i <= ids@.len(),
            forall|j: int| 0 <= j < i ==> (#[trigger] ids@[j])@ != id@,
        decreases ids.len() - i,
    {
        if bytes_eq(ids[i], id) {
            return Some(i);
        }
        i += 1;
    }
    None
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;
    use passkey_tpm_wire::credid::{HANDLE_BODY_LEN, TAG_LEN};

    #[test]
    fn handle_id_len_matches_the_wire_format() {
        assert_eq!(HANDLE_ID_LEN, HANDLE_BODY_LEN + TAG_LEN);
    }

    #[test]
    fn id_form_and_lookup() {
        assert_eq!(id_form(true), IdForm::Handle);
        assert_eq!(id_form(false), IdForm::Blobs);
        let ids: [&[u8]; 3] = [b"abc", b"abcd", b"abcd"];
        assert_eq!(find_credential(&ids, b"abcd"), Some(1));
        assert_eq!(find_credential(&ids, b"abc"), Some(0));
        assert_eq!(find_credential(&ids, b"ab"), None, "prefix");
        assert_eq!(find_credential(&ids, b"abcde"), None, "extension");
        assert_eq!(find_credential(&[], b"abc"), None);
    }
}
