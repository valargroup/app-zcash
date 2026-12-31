use alloc::vec::Vec;
use arrayvec::ArrayVec;
use ledger_device_sdk::io::{Comm, Command, CommandResponse, Event};
use ledger_device_sdk::nbgl::{NbglReviewStatus, StatusType};
use ledger_zcash_crypto::bonsai::BONSAI_SIGNATURE_SIZE;

use crate::app_ui::key_switch::{
    ui_confirm_check, ui_confirm_prepare, ui_review_key_switch, ui_review_payment,
    ui_show_checking, ui_show_signing,
};
use crate::key_switch::{
    Keys, Kind, MAX_REQUEST_SIZE, PAYMENT_MESSAGE_SIZE, PREPARE_RESPONSE_SIZE, Request, Review,
    VouchedKeySwitch, build, is_proof_app_installed, sign_payment,
};
use crate::tx::TxContext;
use crate::{AppSW, Instruction};

/// Bytes of a signature in one reply.
const SIGNATURE_PART_SIZE: usize = 255;
/// How long the app waits for a wallet to ask for the next part, in tickers of 100 ms.
const SIGNATURE_PATIENCE: u32 = 30 * 10;

/// What the user approved, for the main loop to act on once the wallet has the reply.
pub enum Approved {
    /// A key switch, for the second app to prove.
    KeySwitch(VouchedKeySwitch),
    /// What the signature of a payment signs, for [`serve_signature`].
    Payment([u8; PAYMENT_MESSAGE_SIZE]),
}

/// What the key switch keeps between commands.
#[derive(Default)]
pub struct KeySwitchState {
    pub vote: Vec<u8>,
    /// The request so far. Any other command drops it, since it holds most of the heap.
    pub request: Vec<u8>,
    /// Whether the user agreed to prepare a key switch with the wallet, or to check a transaction for
    /// it, in this run of the app.
    is_allowed: bool,
    pub approved: Option<Approved>,
}

/// Whether this build of the app, as it was opened, has key switches and the addresses they lead to.
pub fn has_key_switch(ctx: &TxContext) -> bool {
    // The proof needs more RAM than a Nano X has, so there is no second app for it. That app only
    // has mainnet's keys. And under swap the Exchange app approved a payment, not this.
    !cfg!(any(ledger_device = "nanox", feature = "variant_testnet")) && ctx.swap_params.is_none()
}

/// Takes the next piece of a wallet's request, and with the last one answers it.
///
/// A pairing is answered here. For a transaction the reply has its SigHash and says that the user
/// approved it. The proof of a key switch then comes from the second app, over the same link, and
/// [`serve_signature`] gives out the signature of a payment.
pub fn handler_key_switch<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
    first: bool,
    last: bool,
) -> Result<CommandResponse<'a>, AppSW> {
    if !has_key_switch(ctx) {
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
/// Nothing is derived before the user agrees: whether a transaction can be built already tells the
/// wallet if the notes in it are the account's.
#[inline(never)]
fn answer(
    comm: &mut Comm,
    state: &mut KeySwitchState,
    request: Vec<u8>,
) -> Result<ArrayVec<u8, PREPARE_RESPONSE_SIZE>, AppSW> {
    let parsed = Request::parse(&request)?;
    // Before the user is asked anything, since there would be no proof.
    let kind = match parsed {
        Request::Prepare => None,
        Request::Approve { kind, .. } => Some(kind),
    };
    if kind == Some(Kind::KeySwitch) && !is_proof_app_installed() {
        return Err(AppSW::ProofAppNotInstalled);
    }
    state.is_allowed = match kind {
        None => ui_confirm_prepare(comm),
        Some(kind) => state.is_allowed || ui_confirm_check(comm, kind),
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
    let keys = Keys::derive(&mut stay_responsive)?;
    let mut data = ArrayVec::new();
    let Request::Approve { kind, notes } = parsed else {
        data.extend(keys.prepare_response());
        return Ok(data);
    };
    let mut review = Review::EMPTY;
    build(&keys, kind, notes, &mut review, &mut stay_responsive)?;
    // The review needs the request's memory.
    drop(keys);
    drop(request);
    data.extend(review.approving.sighash);
    state.approved = Some(match kind {
        Kind::KeySwitch => {
            if !ui_review_key_switch(comm, &mut review)? {
                return Err(AppSW::Deny);
            }
            Approved::KeySwitch(review.approving.vouch()?)
        }
        Kind::Payment => {
            if !ui_review_payment(comm, &mut review)? {
                return Err(AppSW::Deny);
            }
            ui_show_signing();
            Approved::Payment(review.payment_message())
        }
    });
    Ok(data)
}

/// Signs `message`, of a payment that the user approved, and gives the wallet the signature in the
/// parts it asks for. It is signed and checked before the first part goes out, and is gone
/// when this returns. Any other command ends it, and so does a wallet that stops asking.
///
/// The signature takes more memory than the heap has. So this keeps it on the stack, and has to be
/// called where little of that is in use.
#[inline(never)]
pub fn serve_signature(comm: &mut Comm, message: &[u8; PAYMENT_MESSAGE_SIZE]) {
    let mut signature = [0; BONSAI_SIGNATURE_SIZE];
    // How much of it the wallet has, once there is one.
    let mut sent = None;
    let mut waited = 0;
    while waited < SIGNATURE_PATIENCE {
        let command = match comm.next_event() {
            Event::Command(command) => command,
            Event::Ticker => {
                waited += 1;
                continue;
            }
            _ => continue,
        };
        let is_next = matches!(command.decode(), Ok(Instruction::KeySwitchSignature));
        let comm = command.into_comm();
        let signed = if !is_next {
            Err(AppSW::BadState)
        } else if sent.is_some() {
            Ok(())
        } else {
            sign_payment(message, &mut signature, &mut || {
                let _ = comm.next_event();
            })
        };
        if let Err(status) = signed {
            let _ = comm.send(&[], status);
            return;
        }
        let start = sent.unwrap_or(0);
        let end = signature.len().min(start + SIGNATURE_PART_SIZE);
        if comm.send(&signature[start..end], AppSW::Ok).is_err() {
            return;
        }
        sent = Some(end);
        waited = 0;
        if end == signature.len() {
            NbglReviewStatus::new()
                .status_type(StatusType::Transaction)
                .show(comm, true);
            return;
        }
    }
}

pub fn delegate_vote<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
    first: bool,
    last: bool,
) -> Result<CommandResponse<'a>, AppSW> {
    use crate::key_switch::vote;
    if ctx.swap_params.is_some() {
        return Err(AppSW::InsNotSupported);
    }
    let mut data = core::mem::take(&mut ctx.key_switch.vote);
    if first {
        ctx.reset(Default::default());
        data.clear();
        data.try_reserve_exact(vote::SIZE)
            .map_err(|_| AppSW::NotEnoughMemorySpace)?;
    } else if data.is_empty() {
        return Err(AppSW::IncorrectData);
    }
    let part = command.get_data();
    if part.is_empty() || data.len() + part.len() > vote::SIZE {
        return Err(AppSW::IncorrectData);
    }
    data.extend_from_slice(part);
    if !last {
        ctx.key_switch.vote = data;
        return Ok(command.into_response());
    }
    if data.len() != vote::SIZE || &data[..4] != b"ZVT1" {
        return Err(AppSW::IncorrectData);
    }
    let comm = command.into_comm();
    if !crate::app_ui::key_switch::review_vote(comm, &data)? {
        return Err(AppSW::Deny);
    }
    ui_show_checking();
    let sig = vote::sign(&data, &mut || {
        let _ = comm.next_event();
    })?;
    let mut response = comm.begin_response();
    response.append(&sig)?;
    Ok(response)
}
