use arrayvec::ArrayString;

pub type Base58Address = ArrayString<TRANSPARENT_ADDRESS_B58_LEN>;

use crate::{
    AppSW,
    utils::{
        hashers::Hash160, output_script_is_op_return, output_script_is_p2sh,
        output_script_is_regular,
    },
    zip32::map_ledger_crypto_error,
};

pub const TRANSPARENT_ADDRESS_B58_LEN: usize = 35;

type P2pkhPayload = [u8; 22];

// T-address P2PKH prefix.
#[cfg(not(feature = "variant_testnet"))]
const TRANSPARENT_ADDRESS_PREFIX: [u8; 2] = [0x1C, 0xB8];
#[cfg(feature = "variant_testnet")]
const TRANSPARENT_ADDRESS_PREFIX: [u8; 2] = [0x1D, 0x25];

// T-address P2SH prefix.
#[cfg(not(feature = "variant_testnet"))]
const P2SH_ADDRESS_PREFIX: [u8; 2] = [0x1C, 0xBD];
#[cfg(feature = "variant_testnet")]
const P2SH_ADDRESS_PREFIX: [u8; 2] = [0x1C, 0xBA];

const P2PKH_PREFIX_LEN: usize = 2;
const P2PKH_HASH_LEN: usize = 20;
const P2PKH_PAYLOAD_LEN: usize = P2PKH_PREFIX_LEN + P2PKH_HASH_LEN;
const OUTPUT_SCRIPT_ADDRESS_OFFSET: usize = 3;
// A P2SH scriptPubKey (`a9 14 <hash160> 87`) carries its hash two bytes in, not three: it has
// no leading `OP_DUP OP_HASH160` pair, only `OP_HASH160 <push>`.
const P2SH_OUTPUT_SCRIPT_HASH_OFFSET: usize = 2;

/// Hash a standard output script pays, with the kind of script that carries it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OutputScriptHash {
    P2pkh([u8; P2PKH_HASH_LEN]),
    P2sh([u8; P2PKH_HASH_LEN]),
}

/// Extract the 20-byte hash from a P2PKH or P2SH output script; any other script is refused.
pub fn output_script_hash(script: &[u8]) -> Result<OutputScriptHash, AppSW> {
    let (offset, is_p2sh) = if output_script_is_p2sh(script) {
        (P2SH_OUTPUT_SCRIPT_HASH_OFFSET, true)
    } else if !output_script_is_op_return(script) && output_script_is_regular(script) {
        (OUTPUT_SCRIPT_ADDRESS_OFFSET, false)
    } else {
        return Err(AppSW::IncorrectData);
    };
    let hash: [u8; P2PKH_HASH_LEN] = script
        .get(offset..offset + P2PKH_HASH_LEN)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(AppSW::IncorrectData)?;
    Ok(if is_p2sh {
        OutputScriptHash::P2sh(hash)
    } else {
        OutputScriptHash::P2pkh(hash)
    })
}

pub trait ToBase58Address {
    fn from_p2pkh_payload(
        payload: &P2pkhPayload,
    ) -> Result<ArrayString<TRANSPARENT_ADDRESS_B58_LEN>, AppSW>;
    fn from_public_key_hash(
        hash160: &Hash160,
    ) -> Result<ArrayString<TRANSPARENT_ADDRESS_B58_LEN>, AppSW>;
    fn from_output_script(script: &[u8])
    -> Result<ArrayString<TRANSPARENT_ADDRESS_B58_LEN>, AppSW>;
}

impl ToBase58Address for ArrayString<TRANSPARENT_ADDRESS_B58_LEN> {
    fn from_public_key_hash(hash160: &Hash160) -> Result<Self, AppSW> {
        let mut payload = [0u8; P2PKH_PAYLOAD_LEN];
        payload[..P2PKH_PREFIX_LEN].copy_from_slice(&TRANSPARENT_ADDRESS_PREFIX);
        payload[P2PKH_PREFIX_LEN..].copy_from_slice(hash160);

        Self::from_p2pkh_payload(&payload)
    }

    fn from_output_script(script: &[u8]) -> Result<Self, AppSW> {
        let payload = output_script_to_transparent_payload(script)?;
        Self::from_p2pkh_payload(&payload)
    }

    fn from_p2pkh_payload(payload: &P2pkhPayload) -> Result<Self, AppSW> {
        let mut prefix = [0u8; P2PKH_PREFIX_LEN];
        prefix.copy_from_slice(&payload[..P2PKH_PREFIX_LEN]);
        let mut hash = [0u8; P2PKH_HASH_LEN];
        hash.copy_from_slice(&payload[P2PKH_PREFIX_LEN..]);

        ledger_zcash_crypto::transparent_address::base58check_transparent_address(&prefix, &hash)
            .map_err(map_ledger_crypto_error)
    }
}

fn output_script_to_transparent_payload(script: &[u8]) -> Result<P2pkhPayload, AppSW> {
    let (prefix, hash) = match output_script_hash(script)? {
        OutputScriptHash::P2pkh(hash) => (TRANSPARENT_ADDRESS_PREFIX, hash),
        OutputScriptHash::P2sh(hash) => (P2SH_ADDRESS_PREFIX, hash),
    };
    let mut payload = [0u8; P2PKH_PAYLOAD_LEN];
    payload[..P2PKH_PREFIX_LEN].copy_from_slice(&prefix);
    payload[P2PKH_PREFIX_LEN..].copy_from_slice(&hash);

    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::{Base58Address, OutputScriptHash, ToBase58Address, output_script_hash};
    use ledger_device_sdk::testing::TestType;

    // Same 20-byte hash in both shapes; expected = Base58Check(network version bytes || hash).
    const P2SH_SCRIPT: [u8; 23] = [
        0xa9, 0x14, 0x21, 0x7e, 0x32, 0x98, 0xb6, 0xa9, 0x63, 0xa8, 0x72, 0x2b, 0x0e, 0x7c, 0x7d,
        0x8f, 0x3a, 0xff, 0x1d, 0x94, 0x72, 0xbd, 0x87,
    ];
    const P2PKH_SCRIPT: [u8; 25] = [
        0x76, 0xa9, 0x14, 0x21, 0x7e, 0x32, 0x98, 0xb6, 0xa9, 0x63, 0xa8, 0x72, 0x2b, 0x0e, 0x7c,
        0x7d, 0x8f, 0x3a, 0xff, 0x1d, 0x94, 0x72, 0xbd, 0x88, 0xac,
    ];

    #[cfg(not(feature = "variant_testnet"))]
    const EXPECTED_P2SH: &str = "t3MciQaJ4pe9zHywiRjRHCnK2nibbtzPuiP";
    #[cfg(feature = "variant_testnet")]
    const EXPECTED_P2SH: &str = "t29buTFQCh6mMqgXTMURKkQVfuCpmpnGnWL";
    #[cfg(not(feature = "variant_testnet"))]
    const EXPECTED_P2PKH: &str = "t1LvhV2odGjqcCpFHJdkgn9x6eCJtLRjmB4";
    #[cfg(feature = "variant_testnet")]
    const EXPECTED_P2PKH: &str = "tmCmSosJ2fQM7M4SiyN4RdpcrFBPhvddNyZ";

    #[test_case]
    const OUTPUT_SCRIPTS_ENCODE_UNDER_THE_BUILD_NETWORK: TestType = TestType {
        modname: module_path!(),
        name: "output_scripts_encode_under_the_build_network",
        f: || {
            let p2sh = Base58Address::from_output_script(&P2SH_SCRIPT).map_err(|_| ())?;
            let p2pkh = Base58Address::from_output_script(&P2PKH_SCRIPT).map_err(|_| ())?;
            if p2sh.as_str() != EXPECTED_P2SH || p2pkh.as_str() != EXPECTED_P2PKH {
                return Err(());
            }
            Ok(())
        },
    };

    #[test_case]
    const OUTPUT_SCRIPT_HASH_TELLS_P2PKH_FROM_P2SH: TestType = TestType {
        modname: module_path!(),
        name: "output_script_hash_tells_p2pkh_from_p2sh",
        f: || {
            let hash: [u8; 20] = P2SH_SCRIPT[2..22].try_into().map_err(|_| ())?;
            if P2PKH_SCRIPT[3..23] != hash {
                return Err(());
            }
            if !matches!(output_script_hash(&P2SH_SCRIPT), Ok(OutputScriptHash::P2sh(h)) if h == hash)
                || !matches!(output_script_hash(&P2PKH_SCRIPT), Ok(OutputScriptHash::P2pkh(h)) if h == hash)
            {
                return Err(());
            }
            Ok(())
        },
    };

    #[test_case]
    const OUTPUT_SCRIPT_HASH_REFUSES_NON_STANDARD_SCRIPTS: TestType = TestType {
        modname: module_path!(),
        name: "output_script_hash_refuses_non_standard_scripts",
        f: || {
            let op_return = [0x6a, 0x01, 0x00];
            let mut p2sh_without_equal = P2SH_SCRIPT;
            p2sh_without_equal[22] = 0x88;
            let mut p2pkh_without_checksig = P2PKH_SCRIPT;
            p2pkh_without_checksig[24] = 0x00;
            let scripts: [&[u8]; 6] = [
                &[],
                &op_return,
                &P2SH_SCRIPT[..22],
                &P2PKH_SCRIPT[..24],
                &p2sh_without_equal,
                &p2pkh_without_checksig,
            ];
            for script in scripts {
                if output_script_hash(script).is_ok()
                    || Base58Address::from_output_script(script).is_ok()
                {
                    return Err(());
                }
            }
            Ok(())
        },
    };
}
