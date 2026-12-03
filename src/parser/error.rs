use alloc::string::String;
use corez::io::Error as IoError;

use ledger_device_sdk::hash::HashError;
use ledger_device_sdk::hmac::HMACError;
use ledger_device_sdk::libcall::SwapAppErrorCodeTrait;
use ledger_device_sdk::libcall::swap::SwapError;

use zcash_protocol::value::BalanceError;

use crate::AppSW;
use crate::swap::SwapAppErrorCode;

/// Why a parse failed, in words. Only the debug logs read it, so without the `debug` feature it
/// is empty and the reason strings stay out of flash.
#[cfg(feature = "debug")]
pub type Reason = &'static str;
#[cfg(not(feature = "debug"))]
#[derive(Debug)]
pub struct Reason;

#[inline(always)]
fn reason(text: &'static str) -> Reason {
    #[cfg(feature = "debug")]
    return text;
    #[cfg(not(feature = "debug"))]
    {
        let _ = text;
        Reason
    }
}

// NOTE: `#[allow(unused)]` is used due to false positive unused warnings, as it is only used for debug logs.
// Derived `Debug` impls don't count towards "using" code in Rust compiler.
#[allow(unused)]
#[derive(Debug)]
pub enum ParserSourceError {
    Io(IoError),
    Hash(HashError),
    Hmac(HMACError),
    Balance(BalanceError),
    Custom(Reason),
    AppSW(AppSW),
    SwapError {
        common_code: u8,
        app_code: u8,
        message: Option<String>,
    },
    UserDenied,
}

impl From<IoError> for ParserSourceError {
    fn from(e: IoError) -> Self {
        ParserSourceError::Io(e)
    }
}

impl From<HashError> for ParserSourceError {
    fn from(e: HashError) -> Self {
        ParserSourceError::Hash(e)
    }
}

impl From<HMACError> for ParserSourceError {
    fn from(e: HMACError) -> Self {
        ParserSourceError::Hmac(e)
    }
}

impl From<BalanceError> for ParserSourceError {
    fn from(e: BalanceError) -> Self {
        ParserSourceError::Balance(e)
    }
}

impl From<&'static str> for ParserSourceError {
    #[inline(always)]
    fn from(e: &'static str) -> Self {
        ParserSourceError::Custom(reason(e))
    }
}

impl From<AppSW> for ParserSourceError {
    fn from(e: AppSW) -> Self {
        ParserSourceError::AppSW(e)
    }
}

impl From<SwapError<SwapAppErrorCode>> for ParserSourceError {
    fn from(e: SwapError<SwapAppErrorCode>) -> Self {
        ParserSourceError::SwapError {
            common_code: e.common_code as u8,
            app_code: e.app_code.as_u8(),
            message: e.message,
        }
    }
}

#[derive(Debug)]
pub struct ParserError {
    pub source: ParserSourceError,
    // NOTE: `#[allow(unused)]` is used due to false positive unused warnings, as it is only used for debug logs.
    #[cfg(feature = "debug")]
    #[allow(unused)]
    pub file: &'static str,
    #[cfg(feature = "debug")]
    #[allow(unused)]
    pub line: u32,
}

impl ParserError {
    /// Inlined so that, without the `debug` feature, the caller's reason literal is dead code.
    #[inline(always)]
    #[track_caller]
    pub fn from_str(reason: &'static str) -> ParserError {
        Self::located(reason.into())
    }

    #[track_caller]
    pub fn from_sw(sw: AppSW) -> ParserError {
        Self::located(sw.into())
    }

    #[track_caller]
    pub fn user() -> ParserError {
        Self::located(ParserSourceError::UserDenied)
    }

    #[inline(always)]
    #[track_caller]
    fn located(source: ParserSourceError) -> ParserError {
        // `file!()`/`line!()` would expand here, in this file, and report the same line for every
        // caller. `Location::caller()` is what `#[track_caller]` actually provides.
        #[cfg(feature = "debug")]
        let caller = core::panic::Location::caller();
        ParserError {
            source,
            #[cfg(feature = "debug")]
            file: caller.file(),
            #[cfg(feature = "debug")]
            line: caller.line(),
        }
    }
}

macro_rules! _ok {
    ($expr:expr) => {{
        match $expr {
            Ok(v) => Ok(v),
            Err(e) => Err(ParserError {
                source: e.into(),
                #[cfg(feature = "debug")]
                file: file!(),
                #[cfg(feature = "debug")]
                line: line!(),
            }),
        }?
    }};
    ($expr:expr, $reason:literal) => {{
        match $expr {
            Ok(v) => Ok(v),
            Err(()) => Err(ParserError {
                source: $reason.into(),
                #[cfg(feature = "debug")]
                file: file!(),
                #[cfg(feature = "debug")]
                line: line!(),
            }),
        }?
    }};
}

pub(super) use _ok as ok;
