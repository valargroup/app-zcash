/*****************************************************************************
 *   Ledger App Boilerplate Rust.
 *   (c) 2023 Ledger SAS.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *****************************************************************************/

#![no_std]
#![no_main]
// Builds the Bonsai hashes for speed in an app otherwise built for size.
#![feature(optimize_attribute)]
#![cfg_attr(test, feature(custom_test_frameworks))]
// Under `test` the harness replaces `sample_main`, so nothing reaches the app's own entry points
// — the swap library path in particular. Their dead-code warnings would bury the test output.
// The release build lints clean, which is what `check_clippy` gates.
#![cfg_attr(test, allow(dead_code, unused_imports))]
#![cfg_attr(test, test_runner(ledger_device_sdk::testing::sdk_test_runner))]
#![cfg_attr(test, reexport_test_harness_main = "test_main")]

mod app_ui;
mod bonsai;

mod handlers {
    pub mod bonsai;
    pub mod get_public_key;
    pub mod get_shielded_addr;
    pub mod get_trusted_input;
    pub mod get_version;
    pub mod get_vk;
    #[cfg(feature = "heap_probe")]
    pub mod heap_probe;
    pub mod key_switch;
    pub mod pczt;
    pub mod sign_tx;
}

mod consts;
#[cfg(feature = "heap_probe")]
mod heap_probe;
mod key_switch;
mod parser;
mod rng;
mod settings;
mod swap;
mod tx;
mod utils;
mod zip32;

use core::mem::{self, MaybeUninit};

use app_ui::menu::ui_menu_main;
use consts::{
    INS_BONSAI_KEY, INS_BONSAI_KEY_SETUP, INS_BONSAI_TOP_LEAVES, INS_PCZT_PQ_INPUT,
    INS_PCZT_SIGN_PQ, INS_PCZT_SIGN_PQ_NEXT, INS_PCZT_SIGN_PQ_PATH, MAX_PCZT_PQ_INPUTS_NUMBER,
    P1_PQ_PATH_MORE,
};
use handlers::bonsai::{
    handler_bonsai_key, handler_bonsai_key_setup, handler_bonsai_top_leaves,
    handler_pczt_sign_pq_path,
};
use handlers::pczt::{handler_pczt_pq_input, handler_pczt_sign_pq, handler_pczt_sign_pq_next};
use handlers::{
    get_public_key::handler_get_public_key,
    get_shielded_addr::handler_get_shielded_addr,
    get_version::handler_get_version,
    get_vk::handler_get_vk,
    key_switch::{Approved, handler_key_switch, serve_signature},
};
use ledger_device_sdk::log::{debug, error};
use ledger_device_sdk::nbgl::StatusType;
use ledger_device_sdk::{io::StatusWords, libcall::swap::CreateTxParams};
use ledger_device_sdk::{
    io::{ApduHeader, Comm, CommError, Command, CommandResponse, Reply},
    nbgl::init_comm,
};
use tx::TxContext;
use zeroize::Zeroizing;

#[cfg(feature = "heap_probe")]
use crate::consts::INS_HEAP_PROBE;
use crate::consts::{
    INS_GET_SHIELD_ADDR, INS_KEY_SWITCH, MAX_PCZT_ORCHARD_ACTIONS_NUMBER,
    MAX_PCZT_TRANSPARENT_INPUTS_NUMBER, P1_FINALIZE_FULL_CHANGEINFO, P1_FINALIZE_FULL_LAST,
    P1_FINALIZE_FULL_MORE, P1_FIRST, P1_GET_PUBLIC_KEY_DISPLAY, P1_GET_PUBLIC_KEY_NO_DISPLAY,
    P1_GET_VK_CONTINUE, P1_GET_VK_FIRST, P1_HASH_INPUT_START_FIRST, P1_HASH_INPUT_START_NEXT,
    P1_KEY_SWITCH_SIGNATURE, P1_LAST, P1_NEXT, P2_FINALIZE_FULL_DEFAULT,
    P2_HASH_INPUT_START_CONTINUE, P2_HASH_INPUT_START_SAPLING, P2_PCZT_CONTINUE, P2_PCZT_FINISHED,
    P2ShieldedAddrMode, P2VkMode,
};
use crate::consts::{
    INS_PCZT_IRONWOOD_ACTION, INS_PCZT_PQ_OUTPUT, INS_PCZT_SIGN_IRONWOOD,
    MAX_PCZT_IRONWOOD_ACTIONS_NUMBER,
};
#[cfg(feature = "heap_probe")]
use crate::handlers::heap_probe::handler_heap_probe;
use crate::handlers::pczt::{
    handler_pczt_ironwood_action, handler_pczt_pq_output, handler_pczt_sign_ironwood,
};
use crate::swap::panic_handler::get_swap_panic_handler;
use crate::{
    consts::{
        INS_GET_FIRMWARE_VERSION, INS_GET_TRUSTED_INPUT, INS_GET_VK, INS_GET_WALLET_PUBLIC_KEY,
        INS_HASH_INPUT_FINALIZE_FULL, INS_HASH_INPUT_START, INS_HASH_SIGN, INS_PCZT_HEADER,
        INS_PCZT_ORCHARD_ACTION, INS_PCZT_SIGN_ORCHARD, INS_PCZT_SIGN_TRANSPARENT,
        INS_PCZT_TRANSPARENT_INPUT, INS_PCZT_TRANSPARENT_OUTPUT, ZCASH_CLA,
    },
    handlers::{
        get_trusted_input::handler_get_trusted_input,
        pczt::{
            handler_pczt_header, handler_pczt_orchard_action, handler_pczt_sign_orchard,
            handler_pczt_sign_transparent, handler_pczt_transparent_input,
            handler_pczt_transparent_output,
        },
        sign_tx::{handler_hash_input_finalize_full, handler_hash_input_start, handler_hash_sign},
    },
    settings::Settings,
};

// Required for using String, Vec, format!...
extern crate alloc;

#[cfg(not(test))]
ledger_device_sdk::set_panic!(panic_handler);
ledger_device_sdk::define_comm!(COMM);

// Reports a panicking test instead of exiting the app, so the run continues to the next case.
#[cfg(test)]
#[panic_handler]
fn test_panic_handler(info: &core::panic::PanicInfo) -> ! {
    ledger_device_sdk::testing::test_panic(info)
}

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AppSW {
    PinRemainingAttempts = 0x63C0,
    ExecutionError = 0x6400,
    WrongApduLength = 0x6700, // Normally we should use StatusWord::BadLen(0x6e03)
    CommandIncompatibleFileStructure = 0x6981,
    // Aliased on purpose: the legacy protocol this app must stay wire-compatible with reports
    // both conditions with the same word.
    SecurityStatusNotSatisfied = StatusWords::NothingReceived as u16,
    IncorrectData = 0x6A80,
    /// The app that proves a key switch is not installed.
    ProofAppNotInstalled = 0x6A82,
    NotEnoughMemorySpace = 0x6A84,
    ReferencedDataNotFound = 0x6A88,
    FileAlreadyExists = 0x6A89,
    SwapWithoutTrustedInputs = 0x6A8A,
    WrongP1P2 = 0x6B00,       // Normally we should use StatusWord::BadP1P2(0x6e02)
    InsNotSupported = 0x6D00, // Normally we should use StatusWord::BadIns(0x6e01)
    ClaNotSupported = StatusWords::BadCla as u16,
    MemoryProblem = 0x9240,
    NoEfSelected = 0x9400,
    InvalidOffset = 0x9402,
    FileNotFound = 0x9404,
    InconsistentFile = 0x9408,
    AlgorithmNotSupported = 0x9484,
    InvalidKcv = 0x9485,
    CodeNotInitialized = 0x9802,
    AccessConditionNotFulfilled = 0x9804,
    ContradictionSecretCodeStatus = 0x9808,
    ContradictionInvalidation = 0x9810,
    CodeBlocked = 0x9840,
    MaxValueReached = 0x9850,
    GpAuthFailed = 0x6300,
    Licensing = 0x6F42,
    Halted = 0x6FAA,
    Deny = StatusWords::UserCancelled as u16,
    // 0x6986, not the 0x6985 an ISO reading would suggest: the legacy protocol uses 0x6985 for a
    // user denial (see `Deny`), so this condition takes the adjacent word.
    ConditionsOfUseNotSatisfied = 0x6986,
    //TxWrongLength = 0x6F00,
    TechnicalProblem = 0x6F00,
    VersionParsingFail = 0x6F01,
    TxParsingFail = 0x6F02,
    RngFailure = 0x6F03,
    BadState = 0xB007,
    Ok = StatusWords::Ok as u16,
}

impl From<AppSW> for Reply {
    fn from(sw: AppSW) -> Reply {
        Reply(sw as u16)
    }
}

impl From<CommError> for AppSW {
    fn from(_: CommError) -> Self {
        Self::TechnicalProblem
    }
}

/// Possible input commands received through APDUs.
#[derive(Debug)]
pub enum Instruction {
    GetVersion,
    GetPubkey {
        display: bool,
    },
    GetShieldedAddr {
        display: bool,
        mode: P2ShieldedAddrMode,
    },
    GetVk {
        mode: P2VkMode,
        continue_response: bool,
    },
    GetTrustedInput {
        first: bool,
        next: bool,
    },
    HashInputStart {
        first: bool,
        continue_hashing: bool,
    },
    HashFinalizeFull {
        is_change: bool,
    },
    HashSign,
    PcztHeader,
    PcztTransparentInput {
        first: bool,
        last: bool,
    },
    PcztTransparentOutput {
        first: bool,
        last: bool,
    },
    PcztOrchardAction {
        first: bool,
        last: bool,
        finished: bool,
    },
    PcztSignTransparent {
        input_index: usize,
    },
    PcztSignOrchard {
        action_index: usize,
    },
    PcztIronwoodAction {
        first: bool,
        last: bool,
        finished: bool,
    },
    PcztSignIronwood {
        action_index: usize,
    },
    PcztPqOutput {
        first: bool,
        last: bool,
        finished: bool,
    },
    PcztInvalid {
        sw: AppSW,
    },
    KeySwitch {
        first: bool,
        last: bool,
    },
    KeySwitchSignature,
    BonsaiKeySetup,
    BonsaiTopLeaves,
    BonsaiKey,
    PcztPqInput {
        first: bool,
        last: bool,
    },
    PcztSignPq {
        input_index: usize,
    },
    PcztSignPqPath {
        more: bool,
    },
    PcztSignPqNext,
    #[cfg(feature = "heap_probe")]
    HeapProbe,
}

impl TryFrom<ApduHeader> for Instruction {
    type Error = AppSW;

    /// APDU parsing logic.
    ///
    /// Parses INS, P1 and P2 bytes to build an [`Instruction`]. P1 and P2 are translated to
    /// strongly typed variables depending on the APDU instruction code. Invalid INS, P1 or P2
    /// values result in errors with a status word, which are automatically sent to the host by the
    /// SDK.
    ///
    /// This design allows a clear separation of the APDU parsing logic and commands handling.
    ///
    /// Note that CLA is not checked here. Instead the method [`Comm::set_expected_cla`] is used in
    /// [`sample_main`] to have this verification automatically performed by the SDK.
    fn try_from(value: ApduHeader) -> Result<Self, Self::Error> {
        match (value.ins, value.p1, value.p2) {
            (INS_GET_FIRMWARE_VERSION, 0, 0) => Ok(Instruction::GetVersion),
            (
                INS_GET_WALLET_PUBLIC_KEY,
                P1_GET_PUBLIC_KEY_NO_DISPLAY | P1_GET_PUBLIC_KEY_DISPLAY,
                0,
            ) => Ok(Instruction::GetPubkey {
                display: value.p1 == P1_GET_PUBLIC_KEY_DISPLAY,
            }),
            (INS_GET_VK, P1_GET_VK_FIRST | P1_GET_VK_CONTINUE, p2) => Ok(Instruction::GetVk {
                mode: P2VkMode::try_from(p2)?,
                continue_response: value.p1 == P1_GET_VK_CONTINUE,
            }),
            (INS_GET_SHIELD_ADDR, P1_GET_PUBLIC_KEY_NO_DISPLAY | P1_GET_PUBLIC_KEY_DISPLAY, p2) => {
                Ok(Instruction::GetShieldedAddr {
                    mode: P2ShieldedAddrMode::try_from(p2)?,
                    display: (value.p1 & P1_GET_PUBLIC_KEY_DISPLAY) != 0,
                })
            }
            (INS_GET_TRUSTED_INPUT, p1, 0) if p1 == P1_FIRST || p1 == P1_NEXT => {
                Ok(Instruction::GetTrustedInput {
                    first: p1 == P1_FIRST,
                    next: p1 == P1_NEXT,
                })
            }
            (
                INS_HASH_INPUT_START,
                P1_HASH_INPUT_START_FIRST | P1_HASH_INPUT_START_NEXT,
                P2_HASH_INPUT_START_SAPLING | P2_HASH_INPUT_START_CONTINUE,
            ) => Ok(Instruction::HashInputStart {
                first: value.p1 == P1_HASH_INPUT_START_FIRST,
                continue_hashing: value.p1 == P1_HASH_INPUT_START_FIRST
                    && value.p2 == P2_HASH_INPUT_START_CONTINUE,
            }),
            (
                INS_HASH_INPUT_FINALIZE_FULL,
                P1_FINALIZE_FULL_MORE | P1_FINALIZE_FULL_LAST | P1_FINALIZE_FULL_CHANGEINFO,
                P2_FINALIZE_FULL_DEFAULT,
            ) => Ok(Instruction::HashFinalizeFull {
                is_change: value.p1 == P1_FINALIZE_FULL_CHANGEINFO,
            }),
            (INS_HASH_SIGN, 0, 0) => Ok(Instruction::HashSign),
            (INS_PCZT_HEADER, P1_FIRST, P2_PCZT_CONTINUE) => Ok(Instruction::PcztHeader),
            (INS_PCZT_TRANSPARENT_INPUT, p1, P2_PCZT_CONTINUE)
                if p1 == P1_FIRST || p1 == P1_NEXT || p1 == P1_LAST =>
            {
                Ok(Instruction::PcztTransparentInput {
                    first: value.p1 == P1_FIRST,
                    last: value.p1 == P1_LAST,
                })
            }
            (INS_PCZT_TRANSPARENT_OUTPUT, p1, P2_PCZT_CONTINUE)
                if p1 == P1_FIRST || p1 == P1_NEXT || p1 == P1_LAST =>
            {
                Ok(Instruction::PcztTransparentOutput {
                    first: value.p1 == P1_FIRST,
                    last: value.p1 == P1_LAST,
                })
            }
            (INS_PCZT_ORCHARD_ACTION, p1, P2_PCZT_CONTINUE | P2_PCZT_FINISHED)
                if p1 == P1_FIRST || p1 == P1_NEXT || p1 == P1_LAST =>
            {
                Ok(Instruction::PcztOrchardAction {
                    first: value.p1 == P1_FIRST,
                    last: value.p1 == P1_LAST,
                    finished: value.p2 == P2_PCZT_FINISHED,
                })
            }
            (INS_PCZT_SIGN_TRANSPARENT, 0, p2)
                if (p2 as usize) < MAX_PCZT_TRANSPARENT_INPUTS_NUMBER =>
            {
                Ok(Instruction::PcztSignTransparent {
                    input_index: p2 as usize,
                })
            }
            (INS_PCZT_SIGN_ORCHARD, 0, p2) if (p2 as usize) < MAX_PCZT_ORCHARD_ACTIONS_NUMBER => {
                Ok(Instruction::PcztSignOrchard {
                    action_index: p2 as usize,
                })
            }
            (INS_PCZT_PQ_OUTPUT, p1, P2_PCZT_CONTINUE | P2_PCZT_FINISHED)
                if p1 == P1_FIRST || p1 == P1_NEXT || p1 == P1_LAST =>
            {
                Ok(Instruction::PcztPqOutput {
                    first: value.p1 == P1_FIRST,
                    last: value.p1 == P1_LAST,
                    finished: value.p2 == P2_PCZT_FINISHED,
                })
            }
            (INS_PCZT_IRONWOOD_ACTION, p1, P2_PCZT_CONTINUE | P2_PCZT_FINISHED)
                if p1 == P1_FIRST || p1 == P1_NEXT || p1 == P1_LAST =>
            {
                Ok(Instruction::PcztIronwoodAction {
                    first: value.p1 == P1_FIRST,
                    last: value.p1 == P1_LAST,
                    finished: value.p2 == P2_PCZT_FINISHED,
                })
            }
            (INS_PCZT_SIGN_IRONWOOD, 0, p2) if (p2 as usize) < MAX_PCZT_IRONWOOD_ACTIONS_NUMBER => {
                Ok(Instruction::PcztSignIronwood {
                    action_index: p2 as usize,
                })
            }
            (
                INS_PCZT_HEADER
                | INS_PCZT_TRANSPARENT_INPUT
                | INS_PCZT_TRANSPARENT_OUTPUT
                | INS_PCZT_ORCHARD_ACTION
                | INS_PCZT_SIGN_TRANSPARENT
                | INS_PCZT_SIGN_ORCHARD,
                _,
                _,
            ) => Ok(Instruction::PcztInvalid {
                sw: AppSW::WrongP1P2,
            }),
            (INS_PCZT_IRONWOOD_ACTION | INS_PCZT_SIGN_IRONWOOD | INS_PCZT_PQ_OUTPUT, _, _) => {
                Ok(Instruction::PcztInvalid {
                    sw: AppSW::WrongP1P2,
                })
            }
            (INS_KEY_SWITCH, P1_FIRST | P1_NEXT, P2_PCZT_CONTINUE | P2_PCZT_FINISHED) => {
                Ok(Instruction::KeySwitch {
                    first: value.p1 == P1_FIRST,
                    last: value.p2 == P2_PCZT_FINISHED,
                })
            }
            (INS_KEY_SWITCH, P1_KEY_SWITCH_SIGNATURE, 0) => Ok(Instruction::KeySwitchSignature),
            (INS_BONSAI_KEY_SETUP, 0, 0) => Ok(Instruction::BonsaiKeySetup),
            (INS_BONSAI_TOP_LEAVES, 0, 0) => Ok(Instruction::BonsaiTopLeaves),
            (INS_BONSAI_KEY, 0, 0) => Ok(Instruction::BonsaiKey),
            (INS_BONSAI_KEY_SETUP | INS_BONSAI_TOP_LEAVES | INS_BONSAI_KEY, _, _) => {
                Err(AppSW::WrongP1P2)
            }
            // The PQ inputs always precede the PQ outputs, so they never finish the PCZT.
            (INS_PCZT_PQ_INPUT, p1, P2_PCZT_CONTINUE)
                if p1 == P1_FIRST || p1 == P1_NEXT || p1 == P1_LAST =>
            {
                Ok(Instruction::PcztPqInput {
                    first: p1 == P1_FIRST,
                    last: p1 == P1_LAST,
                })
            }
            (INS_PCZT_SIGN_PQ, 0, p2) if usize::from(p2) < MAX_PCZT_PQ_INPUTS_NUMBER => {
                Ok(Instruction::PcztSignPq {
                    input_index: usize::from(p2),
                })
            }
            (INS_PCZT_SIGN_PQ_PATH, p1 @ (0 | P1_PQ_PATH_MORE), 0) => {
                Ok(Instruction::PcztSignPqPath {
                    more: p1 == P1_PQ_PATH_MORE,
                })
            }
            (INS_PCZT_SIGN_PQ_NEXT, 0, 0) => Ok(Instruction::PcztSignPqNext),
            (INS_PCZT_PQ_INPUT | INS_PCZT_SIGN_PQ, _, _) => Ok(Instruction::PcztInvalid {
                sw: AppSW::WrongP1P2,
            }),
            (INS_PCZT_SIGN_PQ_PATH | INS_PCZT_SIGN_PQ_NEXT, _, _) => Err(AppSW::WrongP1P2),
            #[cfg(feature = "heap_probe")]
            (INS_HEAP_PROBE, 0, 0) => Ok(Instruction::HeapProbe),
            // A routed instruction lands here on an unmatched P1/P2; an unrouted one never had
            // P1/P2 semantics, so its reply does not depend on them.
            (
                INS_GET_WALLET_PUBLIC_KEY
                | INS_GET_TRUSTED_INPUT
                | INS_HASH_INPUT_START
                | INS_HASH_SIGN
                | INS_HASH_INPUT_FINALIZE_FULL
                | INS_GET_FIRMWARE_VERSION
                | INS_GET_VK
                | INS_GET_SHIELD_ADDR
                | INS_KEY_SWITCH,
                _,
                _,
            ) => Err(AppSW::WrongP1P2),
            (_, _, _) => Err(AppSW::InsNotSupported),
        }
    }
}

/// Fails a command whose reply was not delivered, so its state is reset like on any error.
fn delivered_status(sent: Result<(), CommError>, status: AppSW) -> AppSW {
    match sent {
        Ok(()) => status,
        Err(err) => {
            error!("APDU reply not delivered");
            err.into()
        }
    }
}

fn show_status_and_home_if_needed(
    comm: &mut Comm,
    ins: &Instruction,
    tx_ctx: &mut TxContext,
    status: &AppSW,
) {
    if tx_ctx.swap_params.is_some() {
        return;
    }

    let (show_status, status_type) = match (ins, status) {
        (Instruction::GetPubkey { display: true }, AppSW::Deny | AppSW::Ok) => {
            (true, StatusType::Address)
        }
        (
            Instruction::GetShieldedAddr {
                display: true,
                mode: P2ShieldedAddrMode::UAddress | P2ShieldedAddrMode::Bonsai,
            },
            AppSW::Deny | AppSW::Ok,
        ) => (true, StatusType::Address),
        (Instruction::BonsaiKeySetup, AppSW::Deny) => (true, StatusType::Address),
        (Instruction::GetVk { mode, .. }, AppSW::Deny | AppSW::Ok)
            if tx_ctx.is_vk_display_finished =>
        {
            tx_ctx.is_vk_display_finished = false;
            if *mode == P2VkMode::Account {
                let success = *status == AppSW::Ok;
                ledger_device_sdk::nbgl::NbglStatus::new()
                    .text(if success {
                        "Keys shared"
                    } else {
                        "Keys not shared"
                    })
                    .show(comm, success);
                ui_menu_main();
                return;
            }
            (true, StatusType::Address)
        }
        // The legacy review runs on HASH_SIGN, which is where the transaction header completes it,
        // so both its outcomes are reported there. HASH_INPUT_FINALIZE_FULL keeps its refusal arm
        // for the errors the output parser itself raises.
        (Instruction::HashFinalizeFull { .. }, AppSW::Deny)
        | (Instruction::HashSign, AppSW::Ok | AppSW::Deny)
            if tx_ctx.is_finished() =>
        {
            (true, StatusType::Transaction)
        }
        (Instruction::PcztOrchardAction { .. }, AppSW::Deny)
        | (
            Instruction::PcztSignTransparent { .. } | Instruction::PcztSignOrchard { .. },
            AppSW::Ok,
        ) if tx_ctx.is_finished() => (true, StatusType::Transaction),
        (
            Instruction::PcztIronwoodAction { .. } | Instruction::PcztPqOutput { .. },
            AppSW::Deny,
        )
        | (Instruction::PcztSignIronwood { .. }, AppSW::Ok)
            if tx_ctx.is_finished() =>
        {
            (true, StatusType::Transaction)
        }
        // A PQ signature that finishes the transaction ends with its last, empty part.
        (Instruction::PcztSignPqNext, AppSW::Ok)
            if tx_ctx.is_finished() && !tx_ctx.bonsai.is_signing() =>
        {
            (true, StatusType::Transaction)
        }
        (_, _) => (false, StatusType::Transaction),
    };

    if show_status {
        {
            use ledger_device_sdk::nbgl::NbglReviewStatus;

            let success = *status == AppSW::Ok;
            NbglReviewStatus::new()
                .status_type(status_type)
                .show(comm, success);
        }

        // call home.show_and_return() to show home and setting screen
        ui_menu_main();
    } else if matches!(
        ins,
        Instruction::PcztOrchardAction { .. }
            | Instruction::PcztIronwoodAction { .. }
            | Instruction::PcztPqOutput { .. }
            | Instruction::KeySwitch { last: true, .. }
    ) && (*status != AppSW::Ok || matches!(ins, Instruction::KeySwitch { .. }))
    {
        // A consent answered earlier in the session would otherwise stay on screen.
        ui_menu_main();
    }
}

fn init_trusted_input_key_storage() {
    if Settings.trusted_input_key().is_none() {
        let mut rng = Zeroizing::new([0u8; 32]);
        // Persisting a key drawn from a failed RNG would burn a predictable HMAC key into NVM for
        // the lifetime of the installation. Leaving the slot empty instead makes the trusted-input
        // handlers fail cleanly while the rest of the app stays usable.
        if rng::fill_bytes(&mut rng[..]).is_err() {
            error!("Could not draw a trusted input key: leaving the slot uninitialized");
            return;
        }

        Settings.set_trusted_input_key(&rng);
        debug!("Initialized trusted input key storage");
    }
}

// On-device unit-test entry point. The C runtime provided by the Ledger SDK calls
// `sample_main`, which here simply runs the generated test harness.
#[cfg(test)]
#[unsafe(no_mangle)]
extern "C" fn sample_main(_arg0: u32) {
    test_main();
}

// --8<-- [start:sample_main]
#[cfg(not(test))]
#[unsafe(no_mangle)]
extern "C" fn sample_main(arg0: u32) {
    if arg0 != 0 {
        // We have been started by the Exchange application through the os_lib_call API
        // We need to answer the command instead of starting the normal app main loop
        swap::swap_main(arg0);
    } else {
        // Normal app mode, start the main loop listening for APDU commands
        normal_main(None);
    }
}
// --8<-- [end:sample_main]

/// Main application entry point.
///
/// Handles both standard execution (user opens app) and library mode execution
/// (Exchange app calls this app for swap).
///
/// # Arguments
///
/// * `swap_params` - Optional swap parameters. If present, the app runs in "swap mode":
///   - UI is bypassed (no main menu, no transaction review)
///   - Transaction is validated against swap params
///   - Returns `true` if signed successfully, `false` otherwise
pub fn normal_main(swap_params: Option<&CreateTxParams>) -> bool {
    // Create the communication manager, and configure it to accept only APDU from the 0xe0 class.
    // If any APDU with a wrong class value is received, comm will respond automatically with
    // BadCla status word.
    let comm_ptr: *mut Comm = init_comm(&COMM);
    if swap_params.is_some() {
        // SAFETY: `comm_ptr` is the static Comm, which outlives the swap call.
        unsafe { swap::panic_handler::set_swap_comm(comm_ptr) };
    }
    // SAFETY: the swap panic handler reborrows this pointer only on a non-returning panic.
    let comm = unsafe { &mut *comm_ptr };
    comm.set_expected_cla(ZCASH_CLA);

    init_trusted_input_key_storage();

    if swap_params.is_some() {
        debug!("App started in SWAP mode");
    } else {
        debug!("App started");
    }

    static mut TX_CTX: MaybeUninit<TxContext<'static>> = MaybeUninit::uninit();
    // SAFETY: `TX_CTX` is used higher up in this function’s call stack and is initialized before any use.
    let tx_ctx = unsafe {
        let tx_ctx = (&raw mut TX_CTX).cast::<TxContext<'_>>();
        TxContext::init_in_place(tx_ctx, swap_params, Default::default());
        &mut *tx_ctx
    };

    debug!("TxContext size {} bytes", mem::size_of::<TxContext>());

    if swap_params.is_none() {
        ui_menu_main();
    }

    let mut progress = None;
    loop {
        let result = if tx_ctx.bonsai.is_signing() {
            serve_pq_signature(comm, tx_ctx, &mut progress)
        } else {
            process_command(comm, tx_ctx, &mut progress, None)
        };
        if let Some(success) = result {
            return success;
        }
        if let Some(approved) = tx_ctx.key_switch.approved.take() {
            // Called from here, where little of the stack is in use: the apps share it, and a
            // signature takes much of it.
            match approved {
                Approved::KeySwitch(vouched) => key_switch::prove(&vouched),
                Approved::Payment(message) => serve_signature(comm, &message),
            }
            ui_menu_main();
        }
    }
}

// Keep this frame off the stack during review, key setup and shielded signing.
#[inline(never)]
fn serve_pq_signature(
    comm: &mut Comm,
    ctx: &mut TxContext,
    progress: &mut Option<(u8, u8)>,
) -> Option<bool> {
    let mut buffer = bonsai::SignatureBuffer::new();
    while ctx.bonsai.is_signing() {
        let result = process_command(comm, ctx, progress, Some(&mut buffer));
        if result.is_some() {
            return result;
        }
    }
    None
}

#[inline(never)]
fn process_command(
    comm: &mut Comm,
    tx_ctx: &mut TxContext,
    progress: &mut Option<(u8, u8)>,
    buffer: Option<&mut bonsai::SignatureBuffer>,
) -> Option<bool> {
    use ledger_device_sdk::io::Event;
    // Count only idle time between replies. Review and computation run
    // outside this wait. The SDK delivers a ticker every 100 ms.
    const EXPORT_IDLE_TICKS: u16 = 30 * 10;
    let command = if tx_ctx.export_ticks_remaining == 0 {
        comm.next_command()
    } else {
        match comm.next_event() {
            Event::Command(command) => command,
            Event::Ticker => {
                tx_ctx.export_ticks_remaining -= 1;
                if tx_ctx.export_ticks_remaining == 0 {
                    tx_ctx.abort_export();
                }
                return None;
            }
            _ => return None,
        }
    };
    let ins = match command.decode::<Instruction>() {
        Ok(ins) => ins,
        Err(sw) => {
            if tx_ctx.export_ticks_remaining != 0 {
                tx_ctx.abort_export();
            } else if buffer.is_none() {
                tx_ctx.bonsai.reset();
            }
            if command.reply(&[], sw).is_err() {
                error!("APDU reply not delivered");
            }
            return None;
        }
    };

    if tx_ctx.export_ticks_remaining != 0 {
        let continuing = if tx_ctx.vk_response.is_some() {
            matches!(
                ins,
                Instruction::GetVk {
                    continue_response: true,
                    ..
                }
            )
        } else {
            matches!(ins, Instruction::BonsaiTopLeaves | Instruction::BonsaiKey)
        };
        if !continuing {
            tx_ctx.abort_export();
        }
    }
    debug!("Received APDU {:?}", ins);

    let status = match handle_apdu(command, &ins, tx_ctx, buffer) {
        Ok(response) => delivered_status(response.send(AppSW::Ok).map(|_| ()), AppSW::Ok),
        // Not `Comm::send`: it unwraps the transport result inside the SDK.
        Err(sw) => delivered_status(comm.begin_response().send(sw).map(|_| ()), sw),
    };
    if tx_ctx.key_switch.approved.is_some() {
        if status == AppSW::Ok {
            // `normal_main` acts on it, with this frame off the stack.
            return None;
        }
        tx_ctx.key_switch.approved = None;
    }
    show_status_and_home_if_needed(comm, &ins, tx_ctx, &status);

    let is_error = status != AppSW::Ok;
    if matches!(
        ins,
        Instruction::GetVk { .. }
            | Instruction::BonsaiKeySetup
            | Instruction::BonsaiTopLeaves
            | Instruction::BonsaiKey
    ) {
        if is_error {
            // A first reply can fail after the user approved, before a timer
            // was armed. Rejections already displayed their status and home.
            if status != AppSW::Deny {
                tx_ctx.abort_export();
            }
        } else if matches!(ins, Instruction::BonsaiKey) {
            tx_ctx.bonsai.reset();
            tx_ctx.export_ticks_remaining = 0;
            ui_menu_main();
        } else if tx_ctx.vk_response.is_some() || tx_ctx.bonsai.is_exporting_key() {
            tx_ctx.export_ticks_remaining = EXPORT_IDLE_TICKS;
        } else {
            tx_ctx.export_ticks_remaining = 0;
        }
    }
    let is_finished = tx_ctx.is_finished();

    if is_error
        && matches!(
            ins,
            Instruction::PcztSignPq { .. }
                | Instruction::PcztSignPqPath { .. }
                | Instruction::PcztSignPqNext
        )
    {
        tx_ctx.bonsai.reset();
    }

    if is_error
        && matches!(
            ins,
            Instruction::GetTrustedInput { .. }
                | Instruction::HashInputStart { .. }
                | Instruction::HashFinalizeFull { .. }
                | Instruction::HashSign
                | Instruction::PcztHeader
                | Instruction::PcztTransparentInput { .. }
                | Instruction::PcztTransparentOutput { .. }
                | Instruction::PcztOrchardAction { .. }
                | Instruction::PcztIronwoodAction { .. }
                | Instruction::PcztPqInput { .. }
                | Instruction::PcztPqOutput { .. }
                | Instruction::PcztSignTransparent { .. }
                | Instruction::PcztSignOrchard { .. }
                | Instruction::PcztSignIronwood { .. }
                | Instruction::PcztSignPq { .. }
                | Instruction::PcztSignPqPath { .. }
                | Instruction::PcztSignPqNext
                | Instruction::PcztInvalid { .. }
        )
    {
        tx_ctx.reset(Default::default());
    }

    // Replace the interactive review as soon as consent is given. Only redraw
    // at input boundaries, never for each chunk of a long signature.
    if tx_ctx.swap_params.is_none() {
        let next = tx_ctx.pczt_parser.pq_progress(tx_ctx.bonsai.is_signing());
        if next != *progress {
            if let Some((completed, total)) = next {
                app_ui::show_signing_progress(completed, total);
            } else if !is_finished || is_error {
                // A failed or replaced transaction has no success screen to restore home.
                ui_menu_main();
            }
            *progress = next;
        }
    }

    // In swap mode, exit after transaction is finished (signed or rejected) or on any error status,
    // to let the Exchange app handle the post-transaction flow (e.g. broadcasting or showing error to user)
    if tx_ctx.swap_params.is_some() && (is_finished || is_error) {
        return Some(status == AppSW::Ok);
    }
    None
}

fn handle_apdu<'a>(
    command: Command<'a>,
    ins: &Instruction,
    ctx: &mut TxContext,
    buffer: Option<&mut bonsai::SignatureBuffer>,
) -> Result<CommandResponse<'a>, AppSW> {
    // The full dispatcher reserves several KiB of stack even on small commands.
    // Keep it off the Nano X stack while the signature buffer is live.
    let Some(buffer) = buffer else {
        return handle_regular_apdu(command, ins, ctx);
    };
    match ins {
        Instruction::PcztHeader => {
            ctx.bonsai.reset();
            handler_pczt_header(command, ctx)
        }
        Instruction::PcztSignPqPath { more } => {
            handler_pczt_sign_pq_path(command, &mut ctx.bonsai, *more)
        }
        Instruction::PcztSignPqNext => handler_pczt_sign_pq_next(command, ctx, buffer),
        Instruction::GetVersion => handler_get_version(command),
        _ => {
            ctx.bonsai.reset();
            ctx.reset(Default::default());
            Err(AppSW::BadState)
        }
    }
}

#[inline(never)]
fn handle_regular_apdu<'a>(
    command: Command<'a>,
    ins: &Instruction,
    ctx: &mut TxContext,
) -> Result<CommandResponse<'a>, AppSW> {
    if !matches!(ins, Instruction::KeySwitch { .. }) {
        ctx.key_switch.request = Default::default();
    }
    match ins {
        Instruction::GetVersion => handler_get_version(command),
        Instruction::GetPubkey { display } => handler_get_public_key(command, *display),
        Instruction::GetVk {
            mode,
            continue_response,
        } => handler_get_vk(command, ctx, *mode, *continue_response),
        Instruction::GetShieldedAddr { mode, display } => {
            handler_get_shielded_addr(command, ctx, *mode, *display)
        }
        Instruction::GetTrustedInput { first, next } => {
            handler_get_trusted_input(command, ctx, *first, *next)
        }
        Instruction::HashInputStart {
            first,
            continue_hashing,
        } => handler_hash_input_start(command, ctx, *first, *continue_hashing),
        Instruction::HashFinalizeFull { is_change } => {
            handler_hash_input_finalize_full(command, ctx, *is_change)
        }
        Instruction::HashSign => handler_hash_sign(command, ctx),
        Instruction::PcztHeader => handler_pczt_header(command, ctx),
        Instruction::PcztTransparentInput { first, last } => {
            handler_pczt_transparent_input(command, ctx, *first, *last)
        }
        Instruction::PcztTransparentOutput { first, last } => {
            handler_pczt_transparent_output(command, ctx, *first, *last)
        }
        Instruction::PcztOrchardAction {
            first,
            last,
            finished,
        } => handler_pczt_orchard_action(command, ctx, *first, *last, *finished),
        Instruction::PcztSignTransparent { input_index } => {
            handler_pczt_sign_transparent(command, ctx, *input_index)
        }
        Instruction::PcztSignOrchard { action_index } => {
            handler_pczt_sign_orchard(command, ctx, *action_index)
        }
        Instruction::PcztIronwoodAction {
            first,
            last,
            finished,
        } => handler_pczt_ironwood_action(command, ctx, *first, *last, *finished),
        Instruction::PcztSignIronwood { action_index } => {
            handler_pczt_sign_ironwood(command, ctx, *action_index)
        }
        Instruction::PcztPqOutput {
            first,
            last,
            finished,
        } => handler_pczt_pq_output(command, ctx, *first, *last, *finished),
        Instruction::PcztInvalid { sw } => {
            ctx.pczt_parser.reset();
            Err(*sw)
        }
        Instruction::KeySwitch { first, last } => handler_key_switch(command, ctx, *first, *last),
        // There is no signature: `serve_signature` takes this command while there is one.
        Instruction::KeySwitchSignature => Err(AppSW::BadState),
        Instruction::BonsaiKeySetup => handler_bonsai_key_setup(command, &mut ctx.bonsai),
        Instruction::BonsaiTopLeaves => handler_bonsai_top_leaves(command, &mut ctx.bonsai),
        Instruction::BonsaiKey => handler_bonsai_key(command, &ctx.bonsai),
        Instruction::PcztPqInput { first, last } => {
            handler_pczt_pq_input(command, ctx, *first, *last)
        }
        Instruction::PcztSignPq { input_index } => handler_pczt_sign_pq(command, ctx, *input_index),
        Instruction::PcztSignPqPath { .. } | Instruction::PcztSignPqNext => Err(AppSW::BadState),
        #[cfg(feature = "heap_probe")]
        Instruction::HeapProbe => handler_heap_probe(command),
    }
}

/// In case of runtime problems, return an internal error and exit the app
///
/// `PanicInfo` reaches this scope through the `set_panic!` expansion, so both are gated the
/// same way: under `test` the harness installs its own handler instead.
#[cfg(not(test))]
pub fn panic_handler(info: &PanicInfo) -> ! {
    if let Some(swap_panic_handler) = get_swap_panic_handler() {
        // This handler is no-return
        swap_panic_handler(info);
    }

    error!("Panicking: {:?}\n", info);
    ledger_device_sdk::exiting_panic(info)
}

#[cfg(test)]
mod tests {
    use super::{AppSW, delivered_status};
    use ledger_device_sdk::io::CommError;
    use ledger_device_sdk::testing::TestType;

    #[test_case]
    const DELIVERED_REPLY_KEEPS_ITS_STATUS: TestType = TestType {
        modname: module_path!(),
        name: "delivered_reply_keeps_its_status",
        f: || {
            if delivered_status(Ok(()), AppSW::Ok) != AppSW::Ok
                || delivered_status(Ok(()), AppSW::Deny) != AppSW::Deny
            {
                return Err(());
            }
            Ok(())
        },
    };

    #[test_case]
    const UNDELIVERED_REPLY_FAILS_THE_COMMAND: TestType = TestType {
        modname: module_path!(),
        name: "undelivered_reply_fails_the_command",
        f: || {
            for err in [CommError::IoError, CommError::Overflow] {
                if delivered_status(Err(err), AppSW::Ok) == AppSW::Ok {
                    return Err(());
                }
            }
            Ok(())
        },
    };
}
