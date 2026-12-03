mod support;

use passkey_tpm_tpm::gates::{self, GateIndexes};
use passkey_tpm_tpm::nvgate::{self, Lockout};
use passkey_tpm_tpm::srk;
use support::swtpm::Swtpm;
use tss_esapi::handles::{NvIndexTpmHandle, TpmHandle};

fn indexes(base: u32) -> GateIndexes {
    GateIndexes {
        pin: nvgate::NV_BASE + base,
        uv: nvgate::NV_BASE + base + 1,
        up: nvgate::NV_BASE + base + 2,
    }
}

fn no_da(ctx: &mut tss_esapi::Context, index: u32) -> bool {
    let nv = ctx
        .tr_from_tpm_public(TpmHandle::NvIndex(
            NvIndexTpmHandle::new(index).expect("idx"),
        ))
        .expect("tr");
    ctx.nv_read_public(nv.into())
        .expect("nv_read_public")
        .0
        .attributes()
        .no_da()
}

#[test]
fn users_get_distinct_gates_with_correct_da_flags() {
    let tpm = Swtpm::start();
    let mut ctx = tpm.context();
    let srk = srk::ensure(&mut ctx).expect("SRK");
    let a = gates::provision(&mut ctx, &srk, indexes(10)).expect("provision A");
    let b = gates::provision(&mut ctx, &srk, indexes(20)).expect("provision B");
    let na = gates::names(&mut ctx, &a).expect("names A");
    let nb = gates::names(&mut ctx, &b).expect("names B");
    assert_ne!(na.uv, nb.uv);
    assert_ne!(na.up, nb.up);
    assert_ne!(na.uv, na.up);
    assert_ne!(a.uv.auth, b.uv.auth);
    assert_eq!(a.srk_name, srk.name);
    assert!(a.pin_bootstrap.is_some(), "no PIN set yet");
    assert!(!no_da(&mut ctx, a.pin_nv_index), "PIN gate is DA-protected");
    assert!(no_da(&mut ctx, a.uv.nv_index), "UV gate is noDA");
    assert!(no_da(&mut ctx, a.up.nv_index), "UP gate is noDA");
    nvgate::check(&mut ctx, &srk, a.uv.nv_index, &a.uv.auth.0).expect("UV secret works");
    assert!(
        nvgate::check(&mut ctx, &srk, a.uv.nv_index, &b.uv.auth.0).is_err(),
        "B's secret fails on A's gate"
    );
    let _ = Lockout::Exempt;
}

#[test]
fn gate_store_survives_a_round_trip_through_disk_format_and_removal_works() {
    let tpm = Swtpm::start();
    let mut ctx = tpm.context();
    let srk = srk::ensure(&mut ctx).expect("SRK");
    let store = gates::provision(&mut ctx, &srk, indexes(30)).expect("provision");
    let reloaded = passkey_tpm_wire::gatestore::GateStore::decode(&store.encode().expect("encode"))
        .expect("decode");
    assert_eq!(
        gates::names(&mut ctx, &store).expect("names"),
        gates::names(&mut ctx, &reloaded).expect("again")
    );
    gates::remove(&mut ctx, &store).expect("remove");
    assert!(gates::names(&mut ctx, &store).is_err(), "gates gone");
}

fn defined(ctx: &mut tss_esapi::Context, index: u32) -> bool {
    ctx.tr_from_tpm_public(TpmHandle::NvIndex(
        NvIndexTpmHandle::new(index).expect("idx"),
    ))
    .is_ok()
}

/// HARD-09: a provisioning that fails part-way removes the gates it defined, and only those.
#[test]
fn failed_provisioning_undefines_what_it_created() {
    let tpm = Swtpm::start();
    let mut ctx = tpm.context();
    let srk = srk::ensure(&mut ctx).expect("SRK");
    let idx = indexes(40);
    // Someone else's index where the third gate goes: the third define fails.
    nvgate::define(&mut ctx, &srk, idx.up, Lockout::Exempt, &[7; 32]).expect("foreign index");
    assert!(gates::provision(&mut ctx, &srk, idx).is_err());
    assert!(!defined(&mut ctx, idx.pin), "PIN gate undefined");
    assert!(!defined(&mut ctx, idx.uv), "UV gate undefined");
    assert!(
        defined(&mut ctx, idx.up),
        "the index we didn't create stays"
    );
}

/// Issue #8: removal is idempotent. A partially-removed set must not strand
/// gates forever: `remove` skips undefined indexes and a retry finishes.
#[test]
fn remove_is_idempotent_and_completes_a_partial_reset() {
    let tpm = Swtpm::start();
    let mut ctx = tpm.context();
    let srk = srk::ensure(&mut ctx).expect("SRK");
    let store = gates::provision(&mut ctx, &srk, indexes(50)).expect("provision");
    let pin = store.pin_nv_index;
    let uv = store.uv.nv_index;
    let up = store.up.nv_index;
    assert!(defined(&mut ctx, pin) && defined(&mut ctx, uv) && defined(&mut ctx, up));

    // Simulate a partial previous reset: the first gate is already undefined.
    nvgate::undefine(&mut ctx, pin).expect("manual undefine");
    assert!(!defined(&mut ctx, pin));

    // The retry must remove the rest instead of erroring on the missing one.
    gates::remove(&mut ctx, &store).expect("remove completes a partial reset");
    assert!(!defined(&mut ctx, pin) && !defined(&mut ctx, uv) && !defined(&mut ctx, up));

    // Removing an already-removed set is a no-op, not an error.
    gates::remove(&mut ctx, &store).expect("remove on empty set");
}
