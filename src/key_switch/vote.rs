use super::*;
use ff::PrimeField;
use pasta_curves::Fp;
pub const SIZE: usize = 1117;
/// Only a request with the reconstructed input may reach the approval screen.
pub struct CheckedVote<'a> {
    data: &'a [u8],
    digest: [u8; 32],
    alpha: [u8; 32],
}

impl CheckedVote<'_> {
    pub fn review_and_sign(
        self,
        comm: &mut ledger_device_sdk::io::Comm,
    ) -> Result<[u8; 64], AppSW> {
        if !crate::app_ui::key_switch::review_vote(comm, self.data)? {
            return Err(AppSW::Deny);
        }
        crate::handlers::sign_tx::orchard_spend_auth_signature_with_sk(
            &spending_key()?,
            &self.digest,
            self.alpha,
        )
    }
}

pub fn check<'a>(
    data: &'a [u8],
    stay_responsive: &mut dyn FnMut(),
) -> Result<CheckedVote<'a>, AppSW> {
    if data.len() != SIZE
        || &data[..4] != b"ZVT1"
        || data[4..8] != ZCASH_BIP44_COIN_TYPE.to_le_bytes()
        || data[8..40] == [0; 32]
        || data[296] != 2
    {
        return Err(AppSW::IncorrectData);
    }
    let alpha = data[8..40].try_into().map_err(|_| AppSW::IncorrectData)?;
    let scalar =
        ledger_zcash_crypto::pallas_scalar_from_repr(alpha).map_err(|_| AppSW::IncorrectData)?;
    let sk = spending_key()?;
    let ask = crate::zip32::derive_orchard_ask_from_sk(&sk)?;
    let rk = ask
        .randomized_verification_key_bytes(&scalar)
        .map_err(map_ledger_crypto_error)?;
    let a = &data[297..];
    if a[64..96] != <[u8; 32]>::from(rk) {
        return Err(AppSW::IncorrectData);
    }
    let rho = vote_rho(data)?;
    let keys = Keys::derive(stay_responsive)?;
    let scopes = keys.new_scopes()?;
    let (recip, _) = recipient(&scopes, &keys.new_address()?)?.ok_or(AppSW::IncorrectData)?;
    let nf = spend_nullifier_v3_for_recipient(
        &keys.viewing_key[1],
        &recip,
        1,
        &rho,
        data[40..72].try_into().map_err(|_| AppSW::IncorrectData)?,
    )
    .map_err(map_ledger_crypto_error)?;
    if a[32..64] != nf {
        return Err(AppSW::IncorrectData);
    }
    Ok(CheckedVote {
        data,
        digest: digest(a)?,
        alpha,
    })
}

// TX1 is exactly one Ironwood v3 action on NU6.3. No optional bundles,
// lock time, expiry or value balance. Never accept a host-supplied sighash.
fn digest(a: &[u8]) -> Result<[u8; 32], AppSW> {
    let compact = hash(b"ZTxIdIrnActCH_v6", &[&a[32..64], &a[96..212]])?;
    let memo = hash(b"ZTxIdIrnActMH_v6", &[&a[212..724]])?;
    let other = hash(b"ZTxIdIrnActNH_v6", &[&a[..32], &a[64..96], &a[724..]])?;
    let iron = hash(
        b"ZTxIdIronwd_H_v6",
        &[&compact, &memo, &other, &[7], &[0; 8]],
    )?;
    let header = hash(
        b"ZTxIdHeadersHash",
        &[
            &[6, 0, 0, 128, 0x98, 0xb6, 0x84, 0xd8, 0x5b, 0x16, 0xa5, 0x37],
            &[0; 8],
        ],
    )?;
    hash(
        b"ZcashTxHash_\x5b\x16\xa5\x37",
        &[
            &header,
            &hash(b"ZTxIdTranspaHash", &[])?,
            &hash(b"ZTxIdSaplingHash", &[])?,
            &hash(b"ZTxIdOrchardH_v6", &[])?,
            &iron,
        ],
    )
}

// Match the delegation circuit's rho_binding_hash. The note's rho must be
// derived here. A host-selected rho could identify an actual payment note.
fn vote_rho(data: &[u8]) -> Result<[u8; 32], AppSW> {
    use halo2_poseidon::{ConstantLength, Hash, P128Pow5T3};
    let mut fields = [Fp::from(0); 7];
    for (field, bytes) in fields.iter_mut().zip(data[72..296].as_chunks::<32>().0) {
        *field = Fp::from_repr(*bytes)
            .into_option()
            .ok_or(AppSW::IncorrectData)?;
    }
    Ok(Hash::<_, P128Pow5T3, ConstantLength<7>, 3, 2>::init()
        .hash(fields)
        .to_repr())
}
