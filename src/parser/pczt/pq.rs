//! Post-quantum outputs of a ZIP 248 v7 transaction.
//!
//! A PQ output is not a script: it is a value, a format byte, a scheme byte and a 32-byte
//! commitment to the script that spends it. A v7 PCZT here is legacy inputs and outputs, the PQ
//! inputs (see `pq_input`), then the PQ outputs. Shielded bundles are refused in v7.
//!
//! An output may name one of this device's Bonsai keys, with the tag the device returned when it
//! set the key up. If the tag is good and the output pays that key's script, the output is change:
//! it goes back to the device, so the review hides it like transparent change, and its account must
//! be the one every signature spends from (see `check_change_returns_to_pq_account`).

use super::*;
use crate::bonsai::{self, TAG_BYTES};
use crate::consts::MAX_PCZT_PQ_OUTPUTS_NUMBER;
use crate::parser::compute::{V7ValueBalance, compute_v7_txid};
use crate::parser::personalization::{
    ZCASH_PQ_COMMITMENT_PERSONALIZATION, ZCASH_PQ_EFFECTS_HASH_PERSONALIZATION,
};
use bech32::{Bech32m, Checksum, Hrp};
use ledger_device_sdk::hash::blake2::Blake2b_256;

/// The only PQ output format: the commitment is the BLAKE2b-256 hash of the committed script,
/// personalized with `ZcashIP273Script`.
pub(super) const PQ_FORMAT_0: u8 = 0;
/// Bonsai, the only scheme of format 0 this app shows.
pub(super) const PQ_SCHEME_BONSAI: u8 = 0x01;
const PQ_COMMITMENT_SIZE: usize = 32;
/// Value, format, scheme and commitment.
pub(super) const PQ_OUTPUT_SIZE: usize = 8 + 1 + 1 + PQ_COMMITMENT_SIZE;
pub(super) const PUBLIC_KEY_SIZE: usize = 2 * bonsai::N;
/// `OP_CHECKBONSAISIG`, which ends a single-key Bonsai script.
const OP_CHECKBONSAISIG: u8 = 0xba;
/// Follows an output that names no key.
const NO_KEY: u8 = 0;
/// Follows an output that names a key: then its account, index, public key and tag.
const KEY: u8 = 1;
/// Account, key index, public key and tag of the key a change output names.
const CHANGE_KEY_SIZE: usize = 4 + 4 + PUBLIC_KEY_SIZE + TAG_BYTES;
/// Provisional ZIP 316 typecode of a PQ receiver, whose data is the scheme byte and commitment.
const UA_TYPECODE_PQ: u8 = 0x04;
/// Length of a PQ receiver's data: the scheme byte and the commitment.
const UA_PQ_RECEIVER_SIZE: u8 = 33;
const UA_PADDING_SIZE: usize = 16;

impl PcztParser {
    /// Reads the PQ output count of a v7 transaction and adds it to the PQ effects digest, which
    /// the PQ input stage starts when there is one.
    #[inline(never)]
    pub(super) fn parse_pq_outputs_start(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        if !ctx.tx_info.is_v7 {
            return Err(ParserError::from_str("PQ outputs on a non-V7 transaction"));
        }

        let output_count: usize = ok!(CompactSize::read_t(&mut *reader));
        if output_count > MAX_PCZT_PQ_OUTPUTS_NUMBER {
            return Err(ParserError::from_str("Too many PCZT PQ outputs"));
        }
        // A swap pays the one transparent address Exchange asked for.
        if output_count != 0 && ctx.swap_params.is_some() {
            return Err(ParserError::from_str("PQ outputs in a swap"));
        }
        self.pq_output_count = output_count;
        self.pq_output_parsed_count = 0;
        self.outputs_reviewed = false;
        self.pczt_finished = false;

        // The PQ lists of the transparent effects: the inputs, then the outputs.
        let hasher = &mut ctx.hashers.pq_effects_hasher;
        if self.pq_input_count == 0 {
            ok!(hasher.init_with_perso(ZCASH_PQ_EFFECTS_HASH_PERSONALIZATION));
            ok!(CompactSize::write(hasher.as_writer(), 0));
        }
        ok!(CompactSize::write(hasher.as_writer(), output_count));

        if output_count == 0 {
            self.finalize_pq_outputs(ctx)
        } else {
            self.state = PcztParserState::WaitPqOutput;
            Ok(())
        }
    }

    /// Reads one 42-byte PQ output and the key it may name, hashes the output and adds it to the
    /// review as a `tu` address, hidden when it is change.
    #[inline(never)]
    pub(super) fn parse_pq_output(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        let mut output = [0u8; PQ_OUTPUT_SIZE];
        ok!(reader.read_exact(&mut output));
        let mut key_flag = [0u8; 1];
        ok!(reader.read_exact(&mut key_flag));
        let change_key = match key_flag[0] {
            NO_KEY => None,
            KEY => {
                let mut key = [0u8; CHANGE_KEY_SIZE];
                ok!(reader.read_exact(&mut key));
                Some(key)
            }
            _ => return Err(ParserError::from_str("Bad PQ output key flag")),
        };

        let mut value = [0u8; 8];
        value.copy_from_slice(&output[..8]);
        let value = ok!(Zatoshis::from_u64(u64::from_le_bytes(value))).into_u64();
        let (format, scheme) = (output[8], output[9]);
        if format != PQ_FORMAT_0 || scheme != PQ_SCHEME_BONSAI {
            return Err(ParserError::from_str(
                "Unsupported PQ output format or scheme",
            ));
        }
        let mut commitment = [0u8; PQ_COMMITMENT_SIZE];
        commitment.copy_from_slice(&output[10..]);
        let is_change = match change_key {
            Some(key) => {
                self.check_pq_change(ctx, &key, &commitment)?;
                true
            }
            None => false,
        };

        ok!(ctx.hashers.pq_effects_hasher.update(&output));

        ctx.tx_info
            .outputs
            .try_reserve(1)
            .map_err(|_| ParserError::from_sw(AppSW::NotEnoughMemorySpace))?;
        let address = pq_address(scheme, &commitment, ZCASH_NETWORK)?;
        debug!(
            "PCZT PQ output #{}: {} to {}",
            self.pq_output_parsed_count, value, &address
        );
        // PQ coins are transparent value, so they count as a public destination on the review.
        ctx.tx_info.outputs.push(TxOutput {
            amount: value,
            address,
            is_change,
            memo: None,
            pool: TxPool::Transparent,
            own_account: None,
            address_kind: OutputAddressKind::Transparent,
        });
        self.total_output_amount = self
            .total_output_amount
            .checked_add(value)
            .ok_or_else(|| ParserError::from_str("PCZT output total out of range"))?;

        self.pq_output_parsed_count = self.pq_output_parsed_count.saturating_add(1);
        if self.pq_output_parsed_count == self.pq_output_count {
            self.finalize_pq_outputs(ctx)?;
        }

        Ok(())
    }

    /// Accepts a change output: its key's tag must show this device set up that key, the output
    /// must pay the key's single-key script, and it must be the transaction's only change.
    /// Records the key's account for the signing check.
    fn check_pq_change(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        key: &[u8; CHANGE_KEY_SIZE],
        commitment: &[u8; PQ_COMMITMENT_SIZE],
    ) -> Result<(), ParserError> {
        let (account, rest) = key.split_at(4);
        let (index, rest) = rest.split_at(4);
        let (public_key, tag) = rest.split_at(PUBLIC_KEY_SIZE);
        let account = u32::from_be_bytes(account.try_into().unwrap());
        let public_key: &[u8; PUBLIC_KEY_SIZE] = public_key.try_into().unwrap();
        bonsai::check_tag(
            account,
            u32::from_be_bytes(index.try_into().unwrap()),
            public_key,
            tag.try_into().unwrap(),
        )
        .map_err(ParserError::from_sw)?;
        if single_key_commitment(public_key)? != *commitment {
            return Err(ParserError::from_str("PQ change does not pay its key"));
        }
        if ctx.tx_info.is_change_found {
            return Err(ParserError::from_str("Multiple change outputs detected"));
        }
        ctx.tx_info.is_change_found = true;
        // `check_tag` refused a hardened account, so the bit is free.
        super::record_change_account(ctx.tx_info, account | 0x8000_0000)
    }

    /// Reviews the transaction, then fixes its txid, which every v7 signature digest starts from.
    fn finalize_pq_outputs(&mut self, ctx: &mut PcztParserCtx<'_>) -> Result<(), ParserError> {
        self.state = PcztParserState::PqOutputsDone;
        let mut pq_effects_digest = [0u8; 32];
        ok!(ctx
            .hashers
            .pq_effects_hasher
            .finalize(&mut pq_effects_digest));

        self.review_outputs(ctx)?;

        // `review_outputs` refused a negative fee, and v7 has no shielded value here.
        let fee = ctx.tx_info.total_amount - self.total_output_amount;
        let transparent_delta =
            i64::try_from(fee).map_err(|_| ParserError::from_str("PCZT fee value out of range"))?;
        compute_v7_txid(
            ctx.tx_info,
            &pq_effects_digest,
            self.transparent_input_count > 0 || self.pq_input_count > 0,
            &V7ValueBalance {
                transparent_delta,
                fee,
            },
        )
    }
}

/// The commitment of a single-key Bonsai script: BLAKE2b-256, personalized with
/// `ZcashIP273Script`, of a push of `public_key`, then `OP_CHECKBONSAISIG`.
pub(super) fn single_key_commitment(
    public_key: &[u8; PUBLIC_KEY_SIZE],
) -> Result<[u8; PQ_COMMITMENT_SIZE], ParserError> {
    let mut commitment = [0u8; PQ_COMMITMENT_SIZE];
    let mut hasher = Blake2b_256::new();
    ok!(hasher.init_with_perso(ZCASH_PQ_COMMITMENT_PERSONALIZATION));
    ok!(hasher.update(&[PUBLIC_KEY_SIZE as u8])); // 40, one push opcode.
    ok!(hasher.update(public_key));
    ok!(hasher.update(&[OP_CHECKBONSAISIG]));
    ok!(hasher.finalize(&mut commitment));
    Ok(commitment)
}

/// Encodes a Revision 2 unified address holding one PQ receiver, the way the wallet shows it.
/// `zcash_address` reads typecode 0x04 as an unknown shielded item and would pick the `zu`
/// prefix, so the container is built here: the raw item, the HRP padding, F4Jumble, then
/// Bech32m with ZIP 316's length limit.
fn pq_address(
    scheme: u8,
    commitment: &[u8; PQ_COMMITMENT_SIZE],
    network: NetworkType,
) -> Result<String, ParserError> {
    let hrp = match network {
        NetworkType::Main => "tu",
        NetworkType::Test => "tutest",
        NetworkType::Regtest => "turegtest",
    };
    let mut raw = Vec::new();
    raw.try_reserve_exact(2 + usize::from(UA_PQ_RECEIVER_SIZE) + UA_PADDING_SIZE)
        .map_err(|_| ParserError::from_sw(AppSW::NotEnoughMemorySpace))?;
    // Typecode and length are below 253, so each compactSize is one byte.
    raw.extend_from_slice(&[UA_TYPECODE_PQ, UA_PQ_RECEIVER_SIZE, scheme]);
    raw.extend_from_slice(commitment);
    let mut padding = [0u8; UA_PADDING_SIZE];
    padding[..hrp.len()].copy_from_slice(hrp.as_bytes());
    raw.extend_from_slice(&padding);

    let jumbled = f4jumble::f4jumble(&raw)
        .map_err(|_| ParserError::from_str("PQ address outside the F4Jumble lengths"))?;
    bech32::encode::<Bech32mZip316>(Hrp::parse_unchecked(hrp), &jumbled)
        .map_err(|_| ParserError::from_str("PQ address encoding failed"))
}

/// Bech32m with the code length ZIP 316 allows, as `zcash_address` defines it.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Bech32mZip316 {}
impl Checksum for Bech32mZip316 {
    type MidstateRepr = <Bech32m as Checksum>::MidstateRepr;
    const CODE_LENGTH: usize = 4194368;
    const CHECKSUM_LENGTH: usize = Bech32m::CHECKSUM_LENGTH;
    const GENERATOR_SH: [u32; 5] = Bech32m::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = Bech32m::TARGET_RESIDUE;
}

#[cfg(test)]
mod tests {
    use super::{PQ_SCHEME_BONSAI, pq_address};
    use ledger_device_sdk::testing::TestType;
    use zcash_protocol::consensus::NetworkType;

    /// The `pq_only` case of Common's `pq_ua_lookup_vectors.json`, written by an encoder
    /// independent of this one.
    #[test_case]
    const PQ_ADDRESS_MATCHES_COMMON_VECTOR: TestType = TestType {
        modname: module_path!(),
        name: "pq_address_matches_common_vector",
        f: || {
            let mut commitment = [0u8; 32];
            for (byte, value) in commitment.iter_mut().zip(0x20u8..) {
                *byte = value;
            }
            let address = pq_address(PQ_SCHEME_BONSAI, &commitment, NetworkType::Main);
            let expected = "tu1yweadkt6xp0s309relwhm44njehv35xdy64edhdmt9kwezxzyl3ecd6xnr3tapsgwqfv8u3j4dserc6h8ctuvh58";
            if !matches!(address.as_deref(), Ok(address) if address == expected) {
                return Err(());
            }
            Ok(())
        },
    };
}
