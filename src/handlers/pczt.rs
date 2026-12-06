use ledger_device_sdk::io::{Command, CommandResponse};
use ledger_device_sdk::log::{debug, error, info};

use crate::AppSW;
use crate::handlers::sign_tx::{append_signature, orchard_spend_auth_signature_with_sk};
use crate::parser::{LegacyParserMode, ParserError, ParserSourceError, PcztParserCtx};
use crate::tx::{TxContext, check_change_returns_to_signing_account};

fn are_pczt_transparent_signatures_done(ctx: &TxContext) -> bool {
    ctx.tx_signing_state.total_input_count == 0
        || ctx.tx_signing_state.already_signed_input_count >= ctx.tx_signing_state.total_input_count
}

fn are_pczt_signatures_done(ctx: &TxContext) -> bool {
    let ironwood_done = ctx.pczt_parser.are_ironwood_signatures_done();
    #[cfg(feature = "variant_testnet")]
    let pq_done = ctx.pczt_parser.are_pq_signatures_done();
    #[cfg(not(feature = "variant_testnet"))]
    let pq_done = true;
    are_pczt_transparent_signatures_done(ctx)
        && ctx.pczt_parser.are_orchard_signatures_done()
        && ironwood_done
        && pq_done
}

fn reset_pczt_parser_after_error(ctx: &mut TxContext) {
    ctx.pczt_parser.reset();
    debug!("PCZT parser state reset after error");
}

fn reset_pczt_parser_with_sw(ctx: &mut TxContext, sw: AppSW) -> AppSW {
    reset_pczt_parser_after_error(ctx);
    sw
}

fn map_pczt_parser_error(ctx: &mut TxContext, error: ParserError) -> AppSW {
    let sw = match error.source {
        ParserSourceError::Hash(_) => AppSW::TechnicalProblem,
        ParserSourceError::AppSW(sw) => sw,
        ParserSourceError::UserDenied => {
            ctx.set_finished();
            AppSW::Deny
        }
        ParserSourceError::SwapError {
            common_code,
            app_code,
            message,
        } => {
            error!(
                "Swap error with common code {}, app code {}, message {:?}",
                common_code, app_code, message
            );
            AppSW::IncorrectData
        }
        _ => AppSW::IncorrectData,
    };

    reset_pczt_parser_after_error(ctx);
    sw
}

fn finish_pczt_if_requested(ctx: &mut TxContext, requested: bool) -> Result<(), AppSW> {
    if !requested {
        return Ok(());
    }

    if let Err(e) = ctx.pczt_parser.finish_pczt() {
        error!("Error finishing PCZT: {:#?}", e);
        return Err(map_pczt_parser_error(ctx, e));
    }

    info!("PCZT is finished and ready to sign");

    Ok(())
}

pub fn handler_pczt_header<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
) -> Result<CommandResponse<'a>, AppSW> {
    info!("Reset TX context for PCZT header parsing");
    ctx.reset_for_new_transaction(LegacyParserMode::Signature)?;

    // Copied: UI callbacks may reuse the SDK buffer during review.
    let data = arrayvec::ArrayVec::<u8, 255>::try_from(command.get_data())
        .map_err(|_| reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength))?;
    let comm = command.into_comm();

    if let Err(e) = ctx.pczt_parser.parse_header(
        &mut PcztParserCtx {
            comm,
            tx_state: &mut ctx.tx_signing_state,
            tx_info: &mut ctx.tx_info,
            hashers: &mut ctx.hashers,
            swap_params: ctx.swap_params,
        },
        &data,
    ) {
        error!("Error parsing PCZT header data: {:#?}", e);
        return Err(map_pczt_parser_error(ctx, e));
    }

    Ok(comm.begin_response())
}

pub fn handler_pczt_transparent_input<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
    first: bool,
    last: bool,
) -> Result<CommandResponse<'a>, AppSW> {
    if first {
        debug!("Start PCZT transparent input parsing");
    }

    // Copied: UI callbacks may reuse the SDK buffer during review.
    let data = arrayvec::ArrayVec::<u8, 255>::try_from(command.get_data())
        .map_err(|_| reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength))?;
    let comm = command.into_comm();

    if let Err(e) = ctx.pczt_parser.parse_transparent_inputs(
        &mut PcztParserCtx {
            comm,
            tx_state: &mut ctx.tx_signing_state,
            tx_info: &mut ctx.tx_info,
            hashers: &mut ctx.hashers,
            swap_params: ctx.swap_params,
        },
        &data,
    ) {
        error!("Error parsing PCZT transparent input data: {:#?}", e);
        return Err(map_pczt_parser_error(ctx, e));
    }

    if last && !ctx.pczt_parser.is_transparent_inputs_finished() {
        error!("PCZT transparent input data ended before all inputs were parsed");
        return Err(reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength));
    }

    Ok(comm.begin_response())
}

pub fn handler_pczt_transparent_output<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
    first: bool,
    last: bool,
) -> Result<CommandResponse<'a>, AppSW> {
    if first {
        debug!("Start PCZT transparent output parsing");
    }

    // Copied: UI callbacks may reuse the SDK buffer during review.
    let data = arrayvec::ArrayVec::<u8, 255>::try_from(command.get_data())
        .map_err(|_| reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength))?;
    let comm = command.into_comm();

    if let Err(e) = ctx.pczt_parser.parse_transparent_outputs(
        &mut PcztParserCtx {
            comm,
            tx_state: &mut ctx.tx_signing_state,
            tx_info: &mut ctx.tx_info,
            hashers: &mut ctx.hashers,
            swap_params: ctx.swap_params,
        },
        &data,
    ) {
        error!("Error parsing PCZT transparent output data: {:#?}", e);
        return Err(map_pczt_parser_error(ctx, e));
    }

    if last && !ctx.pczt_parser.is_transparent_outputs_finished() {
        error!("PCZT transparent output data ended before all outputs were parsed");
        return Err(reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength));
    }

    Ok(comm.begin_response())
}

pub fn handler_pczt_orchard_action<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
    first: bool,
    last: bool,
    finished: bool,
) -> Result<CommandResponse<'a>, AppSW> {
    if first {
        debug!("Start PCZT orchard action parsing");
    }

    // Copied: UI callbacks may reuse the SDK buffer during review.
    let data = arrayvec::ArrayVec::<u8, 255>::try_from(command.get_data())
        .map_err(|_| reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength))?;
    let comm = command.into_comm();

    if let Err(e) = ctx.pczt_parser.parse_orchard_actions(
        &mut PcztParserCtx {
            comm,
            tx_state: &mut ctx.tx_signing_state,
            tx_info: &mut ctx.tx_info,
            hashers: &mut ctx.hashers,
            swap_params: ctx.swap_params,
        },
        &data,
    ) {
        error!("Error parsing PCZT orchard action data: {:#?}", e);
        return Err(map_pczt_parser_error(ctx, e));
    }

    if last && !ctx.pczt_parser.is_orchard_actions_finished() {
        error!("PCZT orchard action data ended before all actions were parsed");
        return Err(reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength));
    }

    finish_pczt_if_requested(ctx, finished)?;

    Ok(comm.begin_response())
}

pub fn handler_pczt_ironwood_action<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
    first: bool,
    last: bool,
    finished: bool,
) -> Result<CommandResponse<'a>, AppSW> {
    if first {
        debug!("Start PCZT ironwood action parsing");
    }

    // Copied: UI callbacks may reuse the SDK buffer during review.
    let data = arrayvec::ArrayVec::<u8, 255>::try_from(command.get_data())
        .map_err(|_| reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength))?;
    let comm = command.into_comm();

    if let Err(e) = ctx.pczt_parser.parse_ironwood_actions(
        &mut PcztParserCtx {
            comm,
            tx_state: &mut ctx.tx_signing_state,
            tx_info: &mut ctx.tx_info,
            hashers: &mut ctx.hashers,
            swap_params: ctx.swap_params,
        },
        &data,
    ) {
        error!("Error parsing PCZT ironwood action data: {:#?}", e);
        return Err(map_pczt_parser_error(ctx, e));
    }

    if last && !ctx.pczt_parser.is_ironwood_actions_finished() {
        error!("PCZT ironwood action data ended before all actions were parsed");
        return Err(reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength));
    }

    finish_pczt_if_requested(ctx, finished)?;

    Ok(comm.begin_response())
}

/// Parses the PQ outputs of a v7 transaction, the stage after its transparent outputs, which
/// ends with the review.
pub fn handler_pczt_pq_output<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
    first: bool,
    last: bool,
    finished: bool,
) -> Result<CommandResponse<'a>, AppSW> {
    if first {
        debug!("Start PCZT PQ output parsing");
    }

    // Copied: UI callbacks may reuse the SDK buffer during review.
    let data = arrayvec::ArrayVec::<u8, 255>::try_from(command.get_data())
        .map_err(|_| reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength))?;
    let comm = command.into_comm();

    if let Err(e) = ctx.pczt_parser.parse_pq_outputs(
        &mut PcztParserCtx {
            comm,
            tx_state: &mut ctx.tx_signing_state,
            tx_info: &mut ctx.tx_info,
            hashers: &mut ctx.hashers,
            swap_params: ctx.swap_params,
        },
        &data,
    ) {
        error!("Error parsing PCZT PQ output data: {:#?}", e);
        return Err(map_pczt_parser_error(ctx, e));
    }

    if last && !ctx.pczt_parser.is_pq_outputs_finished() {
        error!("PCZT PQ output data ended before all outputs were parsed");
        return Err(reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength));
    }

    finish_pczt_if_requested(ctx, finished)?;

    Ok(comm.begin_response())
}

/// Parses the PQ inputs of a v7 transaction, the stage between its transparent outputs and its PQ
/// outputs. Testnet builds only.
#[cfg(feature = "variant_testnet")]
// See `handler_pczt_sign_pq`.
#[inline(never)]
pub fn handler_pczt_pq_input<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
    first: bool,
    last: bool,
) -> Result<CommandResponse<'a>, AppSW> {
    if first {
        debug!("Start PCZT PQ input parsing");
    }
    let data = arrayvec::ArrayVec::<u8, 255>::try_from(command.get_data())
        .map_err(|_| reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength))?;
    let comm = command.into_comm();

    if let Err(e) = ctx.pczt_parser.parse_pq_inputs(
        &mut PcztParserCtx {
            comm,
            tx_state: &mut ctx.tx_signing_state,
            tx_info: &mut ctx.tx_info,
            hashers: &mut ctx.hashers,
            swap_params: ctx.swap_params,
        },
        &data,
    ) {
        error!("Error parsing PCZT PQ input data: {:#?}", e);
        return Err(map_pczt_parser_error(ctx, e));
    }

    if last && !ctx.pczt_parser.is_pq_inputs_finished() {
        error!("PCZT PQ input data ended before all inputs were parsed");
        return Err(reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength));
    }

    Ok(comm.begin_response())
}

/// Starts the Bonsai signature of PQ input `input_index` of the approved PCZT, and replies with the
/// top-tree leaf whose path the host sends next, as a big-endian u16. The signature itself follows
/// over `INS_PCZT_SIGN_PQ_PATH` and `INS_PCZT_SIGN_PQ_NEXT`.
#[cfg(feature = "variant_testnet")]
// Not inlined: `handle_apdu`'s frame is on the stack for every command, Orchard signing included.
#[inline(never)]
pub fn handler_pczt_sign_pq<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
    input_index: usize,
) -> Result<CommandResponse<'a>, AppSW> {
    use crate::consts::ZCASH_NETWORK;
    use crate::tx::check_change_returns_to_pq_account;
    use zcash_protocol::consensus::NetworkType;

    if !command.get_data().is_empty() {
        return Err(reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength));
    }
    let request = ctx
        .pczt_parser
        .pq_signing_request(&ctx.tx_info, input_index)
        .map_err(|sw| reset_pczt_parser_with_sw(ctx, sw))?;
    check_change_returns_to_pq_account(&ctx.tx_info, request.account)
        .map_err(|sw| reset_pczt_parser_with_sw(ctx, sw))?;

    // The PQ signing context binds the signature to the network, the output format and scheme.
    let context: &[u8] = match ZCASH_NETWORK {
        NetworkType::Main => b"ZCASH/PQ/OUT/main\x00\x01",
        NetworkType::Test => b"ZCASH/PQ/OUT/test\x00\x01",
        NetworkType::Regtest => b"ZCASH/PQ/OUT/regtest\x00\x01",
    };
    let mut message = [0u8; 1 + 22 + 32];
    // Each context is at most 22 bytes.
    message[0] = context.len() as u8;
    message[1..1 + context.len()].copy_from_slice(context);
    message[1 + context.len()..1 + context.len() + 32].copy_from_slice(&request.digest);
    let message = &message[..1 + context.len() + 32];

    let leaf = ctx
        .bonsai
        .begin_signing(request.account, request.index, &request.public_key, message)
        .map_err(|sw| reset_pczt_parser_with_sw(ctx, sw))?;
    ctx.note_signature_released();
    ctx.pczt_parser.note_pq_signed(input_index);
    if are_pczt_signatures_done(ctx) {
        info!("All PCZT signatures have been started");
        ctx.set_finished();
        ctx.pczt_parser.reset();
    }

    let mut response = command.into_response();
    response.append(&leaf.to_be_bytes())?;
    Ok(response)
}

pub fn handler_pczt_sign_transparent<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
    input_index: usize,
) -> Result<CommandResponse<'a>, AppSW> {
    let data = command.get_data();

    if !data.is_empty() {
        error!("Unexpected data for PCZT transparent signing");
        return Err(reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength));
    }

    if !ctx.pczt_parser.is_finished() {
        error!("PCZT is not finished and ready for transparent signing");
        return Err(reset_pczt_parser_with_sw(
            ctx,
            AppSW::ConditionsOfUseNotSatisfied,
        ));
    }

    // Reject a second signature for the same input
    if let Err(e) = ctx.pczt_parser.mark_transparent_input_signed(input_index) {
        error!(
            "PCZT transparent input {} cannot be signed: {:#?}",
            input_index, e
        );
        return Err(map_pczt_parser_error(ctx, e));
    }

    let sighash_type = match ctx
        .pczt_parser
        .use_transparent_signature_digest(&mut ctx.tx_info, input_index)
    {
        Ok(sighash_type) => sighash_type,
        Err(e) => {
            error!(
                "Error selecting PCZT transparent signature digest: {:#?}",
                e
            );
            return Err(map_pczt_parser_error(ctx, e));
        }
    };

    let path = match ctx.pczt_parser.transparent_input_signing_path(input_index) {
        Ok(path) => path,
        Err(e) => {
            error!("Error reading PCZT transparent signing path: {:#?}", e);
            return Err(map_pczt_parser_error(ctx, e));
        }
    };

    if let Err(sw) = check_change_returns_to_signing_account(&ctx.tx_info, path) {
        return Err(reset_pczt_parser_with_sw(ctx, sw));
    }

    let mut response = command.into_response();
    if let Err(sw) = append_signature(
        &mut response,
        &ctx.tx_info.signature_digest,
        path,
        sighash_type,
        true,
    ) {
        return Err(reset_pczt_parser_with_sw(ctx, sw));
    }
    ctx.note_signature_released();

    ctx.tx_signing_state.already_signed_input_count = ctx
        .tx_signing_state
        .already_signed_input_count
        .saturating_add(1);

    let expected_signatures = core::cmp::max(ctx.tx_signing_state.total_input_count, 1);
    info!(
        "Signed PCZT transparent input {}/{}",
        ctx.tx_signing_state.already_signed_input_count, expected_signatures
    );

    if are_pczt_signatures_done(ctx) {
        info!("All PCZT signatures have been produced");
        ctx.set_finished();
        ctx.pczt_parser.reset();
    }

    Ok(response)
}

pub fn handler_pczt_sign_orchard<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
    action_index: usize,
) -> Result<CommandResponse<'a>, AppSW> {
    let data = command.get_data();

    if !data.is_empty() {
        error!("Unexpected data for PCZT orchard signing");
        return Err(reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength));
    }

    if !ctx.pczt_parser.is_finished() {
        error!("PCZT is not finished and ready for Orchard signing");
        return Err(reset_pczt_parser_with_sw(
            ctx,
            AppSW::ConditionsOfUseNotSatisfied,
        ));
    }

    if let Err(e) = ctx
        .pczt_parser
        .ensure_signature_digest_for_orchard(&mut ctx.tx_info, action_index)
    {
        error!(
            "Error preparing PCZT signature digest for Orchard signing: {:#?}",
            e
        );
        return Err(map_pczt_parser_error(ctx, e));
    }

    let (path, alpha) = match ctx.pczt_parser.orchard_action_signing_data(action_index) {
        Ok((path, alpha)) => (*path, alpha),
        Err(e) => {
            error!("Error reading PCZT orchard signing data: {:#?}", e);
            return Err(map_pczt_parser_error(ctx, e));
        }
    };

    if let Err(sw) = check_change_returns_to_signing_account(&ctx.tx_info, &path) {
        return Err(reset_pczt_parser_with_sw(ctx, sw));
    }

    // Reuse the session-cached account spending key rather than re-deriving it
    // per action (repeated zip32_orchard_derive exhausts the SE and fails 6f00).
    let sk = match ctx.pczt_parser.orchard_spending_key(&path) {
        Ok(sk) => sk,
        Err(sw) => return Err(reset_pczt_parser_with_sw(ctx, sw)),
    };

    let auth_sig =
        match orchard_spend_auth_signature_with_sk(sk, &ctx.tx_info.signature_digest, alpha) {
            Ok(auth_sig) => auth_sig,
            Err(sw) => return Err(reset_pczt_parser_with_sw(ctx, sw)),
        };
    // Marked before the signature reaches the response buffer. A reply carries everything already
    // appended alongside its status word, so appending first would ship the spend authorization
    // with an error should this fail. The transparent handler orders it the same way.
    let signed_orchard_count = match ctx.pczt_parser.mark_orchard_action_signed(action_index) {
        Ok(signed_orchard_count) => signed_orchard_count,
        Err(e) => {
            error!("Error marking PCZT orchard action as signed: {:#?}", e);
            return Err(map_pczt_parser_error(ctx, e));
        }
    };

    let response = command.into_response().extend(&auth_sig)?;
    ctx.note_signature_released();

    let orchard_signature_count = ctx.pczt_parser.orchard_signature_count();

    info!(
        "Signed PCZT orchard action {} ({}/{})",
        action_index, signed_orchard_count, orchard_signature_count
    );

    if are_pczt_signatures_done(ctx) {
        info!("All PCZT signatures have been produced");
        ctx.set_finished();
        ctx.pczt_parser.reset();
    }

    Ok(response)
}

pub fn handler_pczt_sign_ironwood<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
    action_index: usize,
) -> Result<CommandResponse<'a>, AppSW> {
    let data = command.get_data();

    if !data.is_empty() {
        error!("Unexpected data for PCZT ironwood signing");
        return Err(reset_pczt_parser_with_sw(ctx, AppSW::WrongApduLength));
    }

    if !ctx.pczt_parser.is_finished() {
        error!("PCZT is not finished and ready for Ironwood signing");
        return Err(reset_pczt_parser_with_sw(
            ctx,
            AppSW::ConditionsOfUseNotSatisfied,
        ));
    }

    if let Err(e) = ctx
        .pczt_parser
        .ensure_signature_digest_for_ironwood(&mut ctx.tx_info, action_index)
    {
        error!(
            "Error preparing PCZT signature digest for Ironwood signing: {:#?}",
            e
        );
        return Err(map_pczt_parser_error(ctx, e));
    }

    let (path, alpha) = match ctx.pczt_parser.ironwood_action_signing_data(action_index) {
        Ok((path, alpha)) => (*path, alpha),
        Err(e) => {
            error!("Error reading PCZT ironwood signing data: {:#?}", e);
            return Err(map_pczt_parser_error(ctx, e));
        }
    };

    if let Err(sw) = check_change_returns_to_signing_account(&ctx.tx_info, &path) {
        return Err(reset_pczt_parser_with_sw(ctx, sw));
    }

    // Reuse the session-cached account spending key, as the Orchard signing
    // handler does (repeated zip32_orchard_derive exhausts the SE and fails 6f00).
    let sk = match ctx.pczt_parser.orchard_spending_key(&path) {
        Ok(sk) => sk,
        Err(sw) => return Err(reset_pczt_parser_with_sw(ctx, sw)),
    };

    let auth_sig =
        match orchard_spend_auth_signature_with_sk(sk, &ctx.tx_info.signature_digest, alpha) {
            Ok(auth_sig) => auth_sig,
            Err(sw) => return Err(reset_pczt_parser_with_sw(ctx, sw)),
        };
    // Marked before the signature reaches the response buffer, as on the Orchard and transparent
    // paths: a reply carries everything already appended alongside its status word.
    let signed_ironwood_count = match ctx.pczt_parser.mark_ironwood_action_signed(action_index) {
        Ok(signed_ironwood_count) => signed_ironwood_count,
        Err(e) => {
            error!("Error marking PCZT ironwood action as signed: {:#?}", e);
            return Err(map_pczt_parser_error(ctx, e));
        }
    };

    let response = command.into_response().extend(&auth_sig)?;
    ctx.note_signature_released();

    let ironwood_signature_count = ctx.pczt_parser.ironwood_signature_count();

    info!(
        "Signed PCZT ironwood action {} ({}/{})",
        action_index, signed_ironwood_count, ironwood_signature_count
    );

    if are_pczt_signatures_done(ctx) {
        info!("All PCZT signatures have been produced");
        ctx.set_finished();
        ctx.pczt_parser.reset();
    }

    Ok(response)
}
