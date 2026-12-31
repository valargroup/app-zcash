use alloc::vec::Vec;
use arrayvec::ArrayVec;
use ledger_device_sdk::io::{Comm, Command, CommandResponse};
use ledger_zcash_crypto::bonsai::BONSAI_PUBLIC_KEY_SIZE;

use crate::AppSW;
use crate::app_ui::key_switch::{
    ui_confirm_check, ui_confirm_prepare, ui_review_key_switch, ui_show_checking,
};
use crate::key_switch::{
    Keys, MAX_REQUEST_SIZE, PREPARE_RESPONSE_SIZE, Request, Review, VouchedKeySwitch, build,
    is_proof_app_installed,
};
use crate::tx::TxContext;

/// What the key switch keeps between commands.
#[derive(Default)]
pub struct KeySwitchState {
    /// The request so far. Any other command drops it, since it holds most of the heap.
    pub request: Vec<u8>,
    /// Whether the user agreed to prepare a key switch with the wallet, or to check one for it, in
    /// this run of the app.
    is_allowed: bool,
    /// The account's Bonsai public key, once worked out.
    public_key: Option<[u8; BONSAI_PUBLIC_KEY_SIZE]>,
    /// What the user approved, for the main loop to hand to the app that proves it.
    pub approved: Option<VouchedKeySwitch>,
}

/// Takes the next piece of a wallet's request, and with the last one answers it.
///
/// A pairing is answered here. For a key switch the reply has its SigHash and says that the user
/// approved it. The proof then comes from the second app, over the same link.
pub fn handler_key_switch<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
    first: bool,
    last: bool,
) -> Result<CommandResponse<'a>, AppSW> {
    // The proof needs more RAM than a Nano X has, so there is no second app for it. That app only
    // has mainnet's keys. And under swap the Exchange app approved a payment, not this.
    if cfg!(any(ledger_device = "nanox", feature = "variant_testnet")) || ctx.swap_params.is_some()
    {
        return Err(AppSW::InsNotSupported);
    }
    let state = &mut ctx.key_switch;
    let result = receive(state, command.get_data(), first, last);
    if !matches!(result, Ok(false)) {
        // Taken out here, so that its memory is free again however this ends.
        let request = core::mem::take(&mut state.request);
        result?;
        let comm = command.into_comm();
        let data = answer(comm, state, request)?;
        let mut response = comm.begin_response();
        response.append(&data)?;
        return Ok(response);
    }
    Ok(command.into_response())
}

/// Adds `data` to the request. Returns whether that was all of it.
fn receive(
    state: &mut KeySwitchState,
    data: &[u8],
    first: bool,
    last: bool,
) -> Result<bool, AppSW> {
    if first {
        state.request = Vec::new();
        state
            .request
            .try_reserve_exact(MAX_REQUEST_SIZE)
            .map_err(|_| AppSW::NotEnoughMemorySpace)?;
    } else if state.request.is_empty() {
        return Err(AppSW::BadState);
    }
    if data.is_empty() || state.request.len() + data.len() > MAX_REQUEST_SIZE {
        return Err(AppSW::IncorrectData);
    }
    state.request.extend_from_slice(data);
    Ok(last)
}

/// Answers a whole request, and returns the reply's data.
///
/// Nothing is derived before the user agrees: whether a key switch can be built already tells the
/// wallet if the notes in it are the account's.
#[inline(never)]
fn answer(
    comm: &mut Comm,
    state: &mut KeySwitchState,
    request: Vec<u8>,
) -> Result<ArrayVec<u8, PREPARE_RESPONSE_SIZE>, AppSW> {
    let parsed = Request::parse(&request)?;
    // Before the user is asked anything, since there would be no proof.
    if matches!(parsed, Request::KeySwitch(_)) && !is_proof_app_installed() {
        return Err(AppSW::ProofAppNotInstalled);
    }
    state.is_allowed = match parsed {
        Request::Prepare => ui_confirm_prepare(comm),
        Request::KeySwitch(_) => state.is_allowed || ui_confirm_check(comm),
    };
    if !state.is_allowed {
        return Err(AppSW::Deny);
    }

    ui_show_checking();
    // A device closes an app that handles no events for too long. No command comes out of this
    // one: until the reply, the SDK turns every other command away.
    let mut stay_responsive = || {
        let _ = comm.next_event();
    };
    let keys = Keys::derive(&mut state.public_key, &mut stay_responsive)?;
    let mut data = ArrayVec::new();
    let Request::KeySwitch(notes) = parsed else {
        data.extend(keys.prepare_response());
        return Ok(data);
    };
    let mut review = Review::EMPTY;
    build(&keys, notes, &mut review, &mut stay_responsive)?;
    // The review needs the request's memory.
    drop(keys);
    drop(request);
    if !ui_review_key_switch(comm, &review)? {
        return Err(AppSW::Deny);
    }
    data.extend(review.approving.sighash);
    state.approved = Some(review.approving.vouch()?);
    Ok(data)
}
