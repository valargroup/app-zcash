//! Bonsai key setup and signature streaming commands. See `docs/BONSAI_APDU.md`.
use crate::AppSW;
use crate::bonsai::{LEAF_PAGE_BYTES, Provisioning, SignatureBuffer};
use ledger_device_sdk::io::{Command, CommandResponse};

/// `BONSAI_KEY_SETUP`: starts setting up key `index` of `account`, each a big-endian u32.
pub fn handler_bonsai_key_setup<'a>(
    command: Command<'a>,
    provisioning: &mut Provisioning,
) -> Result<CommandResponse<'a>, AppSW> {
    let data: &[u8; 8] = command
        .get_data()
        .try_into()
        .map_err(|_| AppSW::WrongApduLength)?;
    let account = u32::from_be_bytes(data[..4].try_into().unwrap());
    let index = u32::from_be_bytes(data[4..].try_into().unwrap());
    if account >= 1 << 31 || index >= 1 << 31 {
        return Err(AppSW::IncorrectData);
    }
    let comm = command.into_comm();
    if !crate::app_ui::address::ui_display_pq_key(comm, account, index)? {
        return Err(AppSW::Deny);
    }
    provisioning.begin(account, index)?;
    Ok(comm.begin_response())
}

/// `BONSAI_TOP_LEAVES`: the next twelve top-tree leaves, eight on the last page.
pub fn handler_bonsai_top_leaves<'a>(
    command: Command<'a>,
    provisioning: &mut Provisioning,
) -> Result<CommandResponse<'a>, AppSW> {
    if !command.get_data().is_empty() {
        return Err(AppSW::WrongApduLength);
    }
    let mut page = [0; LEAF_PAGE_BYTES];
    let len = provisioning.next_leaves(&mut page)?;
    let mut response = command.into_response();
    response.append(&page[..len])?;
    Ok(response)
}

/// `BONSAI_KEY`: the finished key's public key, upper siblings and tag.
pub fn handler_bonsai_key<'a>(
    command: Command<'a>,
    provisioning: &Provisioning,
) -> Result<CommandResponse<'a>, AppSW> {
    if !command.get_data().is_empty() {
        return Err(AppSW::WrongApduLength);
    }
    let reply = *provisioning.key()?;
    let mut response = command.into_response();
    response.append(&reply)?;
    Ok(response)
}

/// `PCZT_SIGN_PQ_PATH`: the next part of the top path for the signature `PCZT_SIGN_PQ` started,
/// with P1 `P1_PQ_PATH_MORE` while parts remain.
// See `handler_pczt_sign_pq`.
#[inline(never)]
pub fn handler_pczt_sign_pq_path<'a>(
    command: Command<'a>,
    provisioning: &mut Provisioning,
    more: bool,
) -> Result<CommandResponse<'a>, AppSW> {
    provisioning.top_path(command.get_data(), more)?;
    Ok(command.into_response())
}

/// `PCZT_SIGN_PQ_NEXT`: the next part of the signature, empty once it is all out.
// See `handler_pczt_sign_pq`.
#[inline(never)]
pub fn handler_pczt_sign_pq_next<'a>(
    command: Command<'a>,
    provisioning: &mut Provisioning,
    buffer: &mut SignatureBuffer,
) -> Result<CommandResponse<'a>, AppSW> {
    if !command.get_data().is_empty() {
        return Err(AppSW::WrongApduLength);
    }
    let chunk = provisioning.next_chunk(buffer)?;
    let mut response = command.into_response();
    response.append(chunk)?;
    Ok(response)
}
