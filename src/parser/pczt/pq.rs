//! Post-quantum outputs of a ZIP 248 v7 transaction.
//!
//! A PQ output is not a script: it is a value, a format byte, a scheme byte and a 32-byte
//! commitment to the script that spends it. This app pays to PQ outputs but does not spend them
//! yet, so a v7 PCZT here has no PQ input, and its transparent bundle is legacy inputs and outputs
//! plus the PQ outputs. Shielded bundles are refused in v7.

use super::*;
use crate::consts::MAX_PCZT_V7_OUTPUTS_NUMBER;
use crate::parser::compute::compute_v7_txid;
use crate::parser::personalization::ZCASH_PQ_EFFECTS_HASH_PERSONALIZATION;
use bech32::{Bech32m, Checksum, Hrp};

/// The only PQ output format: the commitment is the BLAKE2b-256 hash of the committed script,
/// personalized with `ZcashIP273Script`.
const PQ_FORMAT_0: u8 = 0;
/// Bonsai, the only scheme of format 0 this app shows.
const PQ_SCHEME_BONSAI: u8 = 0x01;
const PQ_COMMITMENT_SIZE: usize = 32;
/// Value, format, scheme and commitment.
const PQ_OUTPUT_SIZE: usize = 8 + 1 + 1 + PQ_COMMITMENT_SIZE;
/// Follows an output that names no key, the only kind this version accepts.
const NO_KEY: u8 = 0;
/// Provisional ZIP 316 typecode of a PQ receiver, whose data is the scheme byte and commitment.
const UA_TYPECODE_PQ: u8 = 0x04;
/// Length of a PQ receiver's data: the scheme byte and the commitment.
const UA_PQ_RECEIVER_SIZE: usize = 1 + PQ_COMMITMENT_SIZE;
const UA_PADDING_SIZE: usize = 16;

impl PcztParser {
    /// Reads the PQ output count of a v7 transaction and starts the PQ effects digest.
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
        // The transparent outputs are already on the review.
        if output_count > MAX_PCZT_V7_OUTPUTS_NUMBER.saturating_sub(ctx.tx_info.outputs.len()) {
            return Err(ParserError::from_str("Too many PCZT PQ outputs"));
        }
        // A swap pays the one transparent address Exchange asked for.
        if output_count != 0 && ctx.swap_params.is_some() {
            return Err(ParserError::from_str("PQ outputs in a swap"));
        }
        // Reserve the whole list before encoding addresses so growing the list cannot
        // fragment the contiguous space needed to draw the review.
        ctx.tx_info
            .outputs
            .try_reserve_exact(output_count)
            .map_err(|_| ParserError::from_sw(AppSW::NotEnoughMemorySpace))?;
        self.pq_output_count = output_count;
        self.pq_output_parsed_count = 0;
        self.outputs_reviewed = false;
        self.pczt_finished = false;

        // The PQ lists of the transparent effects: no PQ input, then the outputs.
        let hasher = &mut ctx.hashers.pq_effects_hasher;
        ok!(hasher.init_with_perso(ZCASH_PQ_EFFECTS_HASH_PERSONALIZATION));
        ok!(CompactSize::write(hasher.as_writer(), 0));
        ok!(CompactSize::write(hasher.as_writer(), output_count));

        if output_count == 0 {
            self.finalize_pq_outputs(ctx)
        } else {
            self.state = PcztParserState::WaitPqOutput;
            Ok(())
        }
    }

    /// Reads one 42-byte PQ output and its key flag, hashes the output and adds it to the review as a
    /// `tu` address.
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
        if key_flag[0] != NO_KEY {
            return Err(ParserError::from_str("Bad PQ output key flag"));
        }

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

        ok!(ctx.hashers.pq_effects_hasher.update(&output));

        let address = pq_address(scheme, &commitment, ZCASH_NETWORK)?;
        debug!(
            "PCZT PQ output #{}: {} to {}",
            self.pq_output_parsed_count, value, &address
        );
        // PQ coins are transparent value, so they count as a public destination on the review.
        ctx.tx_info.outputs.push(TxOutput {
            amount: value,
            address,
            is_change: false,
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
        compute_v7_txid(
            ctx.tx_info,
            &pq_effects_digest,
            self.transparent_input_count > 0,
            fee,
        )
    }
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
    const RECEIVER_END: usize = 2 + UA_PQ_RECEIVER_SIZE;
    let mut raw = [0u8; RECEIVER_END + UA_PADDING_SIZE];
    // Typecode and length are below 253, so each compactSize is one byte.
    raw[..3].copy_from_slice(&[UA_TYPECODE_PQ, UA_PQ_RECEIVER_SIZE as u8, scheme]);
    raw[3..RECEIVER_END].copy_from_slice(commitment);
    raw[RECEIVER_END..][..hrp.len()].copy_from_slice(hrp.as_bytes());

    f4jumble::f4jumble_mut(&mut raw)
        .map_err(|_| ParserError::from_str("PQ address outside the F4Jumble lengths"))?;
    let hrp = Hrp::parse_unchecked(hrp);
    let length = bech32::encoded_length::<Bech32mZip316>(hrp, &raw)
        .map_err(|_| ParserError::from_str("PQ address length out of range"))?;
    let mut address = String::new();
    address
        .try_reserve_exact(length)
        .map_err(|_| ParserError::from_sw(AppSW::NotEnoughMemorySpace))?;
    bech32::encode_to_fmt::<Bech32mZip316, _>(&mut address, hrp, &raw)
        .map_err(|_| ParserError::from_str("PQ address encoding failed"))?;
    Ok(address)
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
