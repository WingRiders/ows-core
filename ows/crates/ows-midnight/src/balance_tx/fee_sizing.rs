//! DUST fee sizing for the balancer: how much fee the wallet's inputs can cover and the
//! iterative sizing of the DUST fee section that balances a proven Standard transaction.

use super::*;
use midnight_ledger::dust::DustOutput;
use midnight_ledger::structure::STARS_PER_NIGHT;
use rand::rngs::StdRng;
use rand::{Rng as _, SeedableRng as _};
use transient_crypto::commitment::PureGeneratorPedersen;

/// Generationless DUST fee capacity from the selected UTXOs' *unregistered* NIGHT — how much fee the
/// ledger will let those inputs pay without a dust spend. Mirrors the ledger's
/// `generationless_fee_availability`: capped at `value * night_dust_ratio`, growing at
/// `value * generation_decay_rate` per second since the UTXO's block time.
fn dust_allowance_from_night_inputs(
    selected: &[UnshieldedUtxo],
    dust_ctime: Timestamp,
) -> Result<u128, std::io::Error> {
    let params = &INITIAL_DUST_PARAMETERS;
    let night_wire = crate::parse_token_type(Some("night"))?.to_wire_token_type();

    let mut sum = 0u128;
    for u in selected {
        if !u.token_type.eq_ignore_ascii_case(&night_wire) || u.registered_for_dust_generation {
            continue;
        }
        let vfull = u.value.saturating_mul(params.night_dust_ratio as u128);
        let rate = u.value.saturating_mul(params.generation_decay_rate as u128);
        let Some(ts) = u.ctime_unix_secs else {
            return Err(err(
                "indexer did not provide block timestamp for unshielded UTXOs; cannot size DUST allowance",
            ));
        };
        let dt = (dust_ctime - Timestamp::from_secs(ts)).as_seconds();
        let dt = if dt < 0 { 0 } else { dt as u128 };
        sum = sum.saturating_add(u128::min(vfull, dt.saturating_mul(rate)));
    }
    Ok(sum)
}

/// Pick the single unregistered NIGHT UTXO that generates the most DUST — the one to reserve for the
/// wallet's generationless fee registration. Skips already-registered NIGHT, non-NIGHT tokens, coins
/// below `STARS_PER_NIGHT` (too small to register), and coins without a block timestamp (their DUST
/// capacity can't be sized). Returns `None` when nothing qualifies — e.g. all NIGHT is already
/// registered — so the caller knows not to reserve one. Reserving exactly one, rather than rotating
/// every NIGHT coin, is what keeps the wallet from over-spending its NIGHT to pay a DUST fee.
pub(super) fn pick_best_unregistered_for_dust(
    night_utxos: &[UnshieldedUtxo],
    dust_ctime: Timestamp,
) -> Result<Option<UnshieldedUtxo>, std::io::Error> {
    let night_wire = crate::parse_token_type(Some("night"))?.to_wire_token_type();
    let mut best: Option<(u128, UnshieldedUtxo)> = None;
    for u in night_utxos {
        if !u.token_type.eq_ignore_ascii_case(&night_wire)
            || u.registered_for_dust_generation
            || u.value < STARS_PER_NIGHT
            || u.ctime_unix_secs.is_none()
        {
            continue;
        }
        // Generationless capacity scales linearly with value and elapsed time, so this ranks coins
        // by how much DUST they can pay right now.
        let allow = dust_allowance_from_night_inputs(std::slice::from_ref(u), dust_ctime)?;
        if best.as_ref().map(|(a, _)| allow > *a).unwrap_or(true) {
            best = Some((allow, u.clone()));
        }
    }
    Ok(best.map(|(_, u)| u))
}

/// Cap the generationless allowance to a safe headroom over the fee estimate, erroring if the
/// available allowance can't cover the fee.
fn cap_allow_fee_payment(dust_allow: u128, fee_dust: u128) -> Result<u128, std::io::Error> {
    let allow_fee_payment = u128::min(
        dust_allow,
        fee_dust
            .saturating_mul(GENERATIONLESS_FEE_HEADROOM_MULT)
            .max(fee_dust.saturating_add(GENERATIONLESS_FEE_HEADROOM_ABS)),
    );
    if allow_fee_payment < fee_dust {
        return Err(err(format!(
            "generationless DUST allowance {dust_allow} (capped to {allow_fee_payment}) is below the estimated fee {fee_dust}"
        )));
    }
    Ok(allow_fee_payment)
}

/// Headroom `cap_allow_fee_payment` reserves over the sized fee, so a modest fee re-size during
/// convergence stays covered without over-committing the wallet's NIGHT: the allowance is capped at
/// the larger of `MULT ×` the estimate or the estimate plus `ABS` stars. An intentional fixed policy
/// (exercised by the headroom unit test) — do not "simplify" it to the bare fee.
const GENERATIONLESS_FEE_HEADROOM_MULT: u128 = 4;
const GENERATIONLESS_FEE_HEADROOM_ABS: u128 = 50_000;

/// A proven-flow dust-action section carrying one generationless registration (no spends → no proof).
fn registration_dust_actions(
    dust_pk: DustPublicKey,
    night_vk: SignatureVerifyingKey,
    allow_fee_payment: u128,
    dust_ctime: Timestamp,
) -> DustActions<MnSig, ProofMarker, InMemoryDB> {
    DustActions {
        spends: vec![].into(),
        registrations: vec![DustRegistration {
            allow_fee_payment,
            dust_address: Some(Sp::new(dust_pk)),
            night_key: night_vk,
            signature: None,
        }]
        .into(),
        ctime: dust_ctime,
    }
}

/// Build a generationless fee registration sized to `fee_dust`, or `None` when the selected inputs'
/// unregistered NIGHT capacity cannot cover it. Capacity short of the fee is no registration at all,
/// so the caller falls back to a DUST spend: a young NIGHT coin must not block a wallet that holds
/// DUST.
fn try_registration_dust_actions(
    selected: &[UnshieldedUtxo],
    fee_dust: u128,
    dust_pk: DustPublicKey,
    night_vk: SignatureVerifyingKey,
    dust_ctime: Timestamp,
) -> Result<Option<DustActions<MnSig, ProofMarker, InMemoryDB>>, std::io::Error> {
    let dust_allow = dust_allowance_from_night_inputs(selected, dust_ctime)?;
    if dust_allow == 0 || dust_allow < fee_dust {
        return Ok(None);
    }
    let allow_fee_payment = cap_allow_fee_payment(dust_allow, fee_dust)?;
    Ok(Some(registration_dust_actions(
        dust_pk,
        night_vk,
        allow_fee_payment,
        dust_ctime,
    )))
}

/// Blocks of fee-price drift a sized DUST section must survive. Midnight re-prices fees every block
/// from how full the previous one was, so a fee sized against the current tip under-pays if the tx
/// lands a few blocks later into a busier chain. `Transaction::fees_with_margin` prices exactly that:
/// it scales the fee by `max_price_adjustment ^ margin`, the worst-case drift over `margin` blocks.
/// Five matches the reference wallet SDK's `feeBlocksMargin`.
const FEE_BLOCKS_MARGIN: usize = 5;

/// Absolute floor on that drift cushion, in specks.
///
/// The margin is *multiplicative* and `fees_with_margin` truncates to an integer, so on a quiet chain
/// — where the whole fee is a speck or two — it rounds away and the section is sized with **no**
/// headroom at all. Measured on preprod: a 1-speck fee yields a 1-speck margined fee, and such
/// transactions are then rejected by the node whenever the price ticks up between building and
/// landing (`Invalid Transaction`), intermittently and unreproducibly.
///
/// So the cushion is the larger of the two: the multiplicative margin governs on a busy chain, this
/// floor on a quiet one. A speck is 1e-15 DUST, so this is negligible against any real balance.
const FEE_MIN_ABSOLUTE_MARGIN: u128 = 100_000;

/// The fee a DUST section is sized against: the ledger's own margined fee, floored so the cushion
/// never truncates to nothing. See [`FEE_MIN_ABSOLUTE_MARGIN`].
fn with_drift_margin(margined_fee: u128, base_fee: u128) -> u128 {
    margined_fee.max(base_fee.saturating_add(FEE_MIN_ABSOLUTE_MARGIN))
}

/// Sync a spendable [`DustLocalState`] for the wallet's dust key, verifying the disk snapshot against
/// the indexer HTTP tip. The dust key stays in the crypto provider.
fn sync_spendable_dust_state(
    indexer_url: &str,
    crypto_provider: &MidnightCryptoProvider,
    scope: &SyncCacheScope,
) -> Result<DustLocalState<InMemoryDB>, std::io::Error> {
    let current_block_height = crate::tip_verify::fetch_current_block_height(indexer_url);
    crate::block_on(crate::wallet_sync::dust::sync_spendable_dust_state(
        indexer_url,
        crypto_provider,
        scope,
        current_block_height,
    ))
}

/// Re-read the chain tip once the dust state is synced, and pick the `ctime` a DUST spend from that
/// state must carry.
///
/// The sync replays every ledger event the wallet has not seen — a handful when its snapshot is warm,
/// tens of thousands on a cold cache — and the node re-prices fees *every block* while it runs. The tip
/// handed to the sizing call was read before that replay, so pricing against it spends the whole drift
/// margin before sizing even begins. The same staleness bounds a dust spend: its `ctime` has to land
/// inside the ledger's validity window (`OutOfDustValidityWindow`), which a long replay can walk out of.
/// So the fee and the intent TTL derive from the fresher tip — leaving only proving and submission
/// between pricing and inclusion, which is what [`FEE_BLOCKS_MARGIN`] is sized for.
///
/// The `ctime` is held to the synced state: see [`aligned_dust_ctime`].
fn reprice_after_sync(
    indexer_url: &str,
    priced_at: Option<Timestamp>,
    dust_state: &DustLocalState<InMemoryDB>,
) -> Result<(LedgerParameters, Timestamp), std::io::Error> {
    let tip = crate::block_on(crate::ledger_params::fetch_indexer_tip_with_dust_roots(
        indexer_url,
    ))?;
    // How far the chain ran while we synced is the whole reason this call exists, so say it: a warm
    // sync moves the tip by seconds, a cold one by hours, and the second case is unreadable from a
    // fee number alone.
    let drift = priced_at.map_or(0, |t| tip.timestamp_secs.saturating_sub(t.to_secs()));
    if drift > 0 {
        eprintln!("[ows-midnight] dust sync advanced the tip by {drift}s; re-pricing the DUST fee");
    }
    let ctime = aligned_dust_ctime(dust_state, tip.timestamp_secs, tip.dust_roots.as_ref());
    let grace = tip.ledger_parameters.dust.dust_grace_period;
    if Timestamp::from_secs(tip.timestamp_secs) - ctime > grace {
        return Err(err(format!(
            "the synced DUST state ends at {}s, more than the {}s the node accepts behind the tip \
             ({}s); sync again",
            ctime.to_secs(),
            grace.as_seconds(),
            tip.timestamp_secs
        )));
    }
    Ok((tip.ledger_parameters, ctime))
}

/// The `ctime` a DUST spend proved from `dust_state` must carry. The proof carries the state's two dust
/// Merkle roots, and the node checks it against the roots it recorded for the last block at or before
/// `ctime`. The state and the tip come from two reads of the indexer, so a block that changed the dust
/// trees between them leaves them disagreeing, and a `ctime` taken from the tip then makes the node
/// refuse the spend (ledger error 170, `InvalidDustSpendProof`) — intermittently, since only blocks that
/// change the dust trees matter, and a resend re-syncs and re-reads both. So the tip's time is used only
/// when the tip's roots are the state's (the chain has not changed the dust trees since the sync);
/// otherwise the state's own `sync_time`, the time of the last block it folded, whose roots it carries
/// by construction.
pub(super) fn aligned_dust_ctime(
    dust_state: &DustLocalState<InMemoryDB>,
    tip_secs: u64,
    tip_roots: Option<&crate::ledger_params::DustRoots>,
) -> Timestamp {
    let tip = Timestamp::from_secs(tip_secs);
    match (tip_roots, local_dust_roots(dust_state)) {
        (Some(tip_roots), Some(local)) if *tip_roots == local => tip.max(dust_state.sync_time),
        _ => dust_state.sync_time,
    }
}

/// The synced state's dust roots, serialized as the indexer reports them; `None` before the trees are
/// hashed.
fn local_dust_roots(
    dust_state: &DustLocalState<InMemoryDB>,
) -> Option<crate::ledger_params::DustRoots> {
    use midnight_serialize::Serializable as _;
    let hex_of = |root: Option<_>| {
        let root: transient_crypto::merkle_tree::MerkleTreeDigest = root?;
        let mut bytes = Vec::new();
        root.serialize(&mut bytes).ok()?;
        Some(hex::encode(bytes))
    };
    Some(crate::ledger_params::DustRoots {
        commitment: hex_of(dust_state.commitment_tree.root())?,
        generation: hex_of(dust_state.generating_tree.root())?,
    })
}

/// The transaction context a DUST fee section is sized against: the proven standard tx and its
/// single intent segment, the balanced unshielded offer and the UTXOs funding it, the wallet's
/// dust key / night key, the crypto provider + indexer + scope (to sync a spendable dust state and
/// prove dust spends), and the chain time plus ledger parameters that fix the fee.
pub(super) struct DustFeeContext<'a> {
    pub(super) stx: &'a StandardTransaction<MnSig, ProofMarker, PedersenRandomness, InMemoryDB>,
    pub(super) seg_id: u16,
    pub(super) intent_in: &'a Intent<MnSig, ProofMarker, PedersenRandomness, InMemoryDB>,
    pub(super) offer: &'a UnshieldedOffer<MnSig, InMemoryDB>,
    /// The chosen intent's own fallible balancing offer, if any — spliced into the sizing tx so the
    /// fee covers the whole (guaranteed + fallible) intent the rebuild produces.
    pub(super) fallible_offer: Option<&'a UnshieldedOffer<MnSig, InMemoryDB>>,
    pub(super) selected: &'a [UnshieldedUtxo],
    pub(super) dust_pk: DustPublicKey,
    pub(super) night_vk: SignatureVerifyingKey,
    pub(super) crypto_provider: &'a MidnightCryptoProvider,
    pub(super) dust_ctime: Timestamp,
    pub(super) ledger_params: &'a LedgerParameters,
    pub(super) indexer_url: &'a str,
    pub(super) scope: &'a SyncCacheScope,
}

/// The wallet's planned DUST fee section, in one of three shapes that mirror how it is realized
/// post-seam. Sized offline during planning (via `mock_prove`), so no real proving happens here.
pub(super) enum DustFeePlan {
    /// No DUST fee section (fee payment off, or the chain does not require DUST fees).
    None,
    /// A signature-based generationless registration — final and submittable, carrying no ZK proof and
    /// no bearer preimage, so it is built during planning and attached as-is.
    Registration(DustActions<MnSig, ProofMarker, InMemoryDB>),
    /// A proof-bearing DUST spend, deferred past the policy seam to the signer: the converged fee plus
    /// the synced dust state and ledger parameters the signer needs to build and prove the section.
    /// Boxed — the synced state dwarfs the other variants.
    Spend {
        plan: DustSpendPlan,
        dust_state: Box<DustLocalState<InMemoryDB>>,
        ledger_params: Box<LedgerParameters>,
    },
}

impl DustFeePlan {
    /// The DUST this fee section actually burns from the wallet's holdings — the movement a policy
    /// caps. A proof-bearing spend burns its sized `fee_dust` (the sum of its spends' public `v_fee`);
    /// a generationless registration spends **no** held dust (it commits fresh NIGHT to dust
    /// generation, so the wallet's dust balance is unchanged), and `None` burns nothing.
    pub(super) fn dust_outflow(&self) -> u128 {
        match self {
            DustFeePlan::None | DustFeePlan::Registration(_) => 0,
            DustFeePlan::Spend { plan, .. } => plan.fee_dust,
        }
    }

    /// How this fee section pays, and the most DUST it can take — for a registration that is its
    /// `allow_fee_payment`, which [`dust_outflow`](Self::dust_outflow) leaves out.
    pub(super) fn fee_context(&self) -> FeeContext {
        match self {
            DustFeePlan::None => FeeContext::none(),
            DustFeePlan::Registration(da) => FeeContext::registration(
                da.registrations
                    .iter_deref()
                    .fold(0u128, |sum, reg| sum.saturating_add(reg.allow_fee_payment)),
            ),
            DustFeePlan::Spend { plan, .. } => FeeContext::spend(plan.fee_dust),
        }
    }

    /// The generationless registrations this fee section signs: none unless it is a registration.
    pub(super) fn registrations(&self) -> Vec<&DustRegistration<MnSig, InMemoryDB>> {
        match self {
            DustFeePlan::Registration(da) => da.registrations.iter_deref().collect(),
            DustFeePlan::None | DustFeePlan::Spend { .. } => Vec::new(),
        }
    }
}

/// How the node's fee gate judges a transaction. The gate (`well_formed`) computes `fees(params,
/// true)` — which refuses a transaction whose validation and guaranteed work take longer to check than
/// its size buys it (`OutsideTimeToDismiss`: at least `min_time_to_dismiss`, more for larger
/// transactions), the mempool wall a small call plus a funding offer runs into — then rejects any
/// segment/token whose `balance` of that fee goes negative.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FeeGate {
    /// Admitted: the DUST section covers the fee.
    Covered,
    /// The DUST section pays less than the fee.
    Uncovered,
    /// Refused whatever DUST it carries: checking it takes `time_to_dismiss`, a transaction of `size`
    /// bytes may take at most `allowed`. Only more bytes per unit of work get it through — a
    /// proof-bearing DUST spend adds both, a registration adds work and almost no bytes.
    TooCostlyForItsSize {
        time_to_dismiss: midnight_base_crypto::cost_model::CostDuration,
        allowed: midnight_base_crypto::cost_model::CostDuration,
        size: u64,
    },
}

impl std::fmt::Display for FeeGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FeeGate::Covered => write!(f, "the DUST section covers the fee"),
            FeeGate::Uncovered => write!(f, "the DUST section pays less than the fee"),
            FeeGate::TooCostlyForItsSize {
                time_to_dismiss,
                allowed,
                size,
            } => write!(
                f,
                "the node would refuse it at the mempool (OutsideTimeToDismiss): it takes \
                 {time_to_dismiss:?} to check, a {size}-byte transaction may take at most {allowed:?}"
            ),
        }
    }
}

/// Judge `tx` as the node's fee gate does — see [`FeeGate`]. Unlike `tx_balance_imbalances` (which
/// uses `balance(None)` and so ignores the fee entirely), this charges the real fee, so a DUST section
/// that only satisfies structural balance but under-covers the fee is correctly rejected.
pub(super) fn fee_gate<T: FeeChecked>(
    tx: &T,
    params: &LedgerParameters,
) -> Result<FeeGate, std::io::Error> {
    use midnight_ledger::error::FeeCalculationError;
    let fee = match tx.gate_fees(params) {
        Ok(f) => f,
        Err(FeeCalculationError::OutsideTimeToDismiss {
            time_to_dismiss,
            allowed_time_to_dismiss,
            size,
        }) => {
            return Ok(FeeGate::TooCostlyForItsSize {
                time_to_dismiss,
                allowed: allowed_time_to_dismiss,
                size,
            })
        }
        Err(e) => return Err(err(format!("DUST fee check failed: {e:?}"))),
    };
    let covered = tx
        .gate_balance(fee)
        .map_err(|e| err(format!("transaction balance check failed: {e}")))?;
    Ok(if covered {
        FeeGate::Covered
    } else {
        FeeGate::Uncovered
    })
}

/// The two ledger calls the fee gate makes, for an unsealed or a sealed transaction alike.
pub(super) trait FeeChecked {
    fn gate_fees(
        &self,
        params: &LedgerParameters,
    ) -> Result<u128, midnight_ledger::error::FeeCalculationError>;
    /// Whether every segment and token still balances once `fee` is charged.
    fn gate_balance(&self, fee: u128) -> Result<bool, String>;
}

macro_rules! fee_checked {
    ($binding:ty) => {
        impl FeeChecked for Transaction<MnSig, ProofMarker, $binding, InMemoryDB> {
            fn gate_fees(
                &self,
                params: &LedgerParameters,
            ) -> Result<u128, midnight_ledger::error::FeeCalculationError> {
                self.fees(params, true)
            }
            fn gate_balance(&self, fee: u128) -> Result<bool, String> {
                Ok(self
                    .balance(Some(fee))
                    .map_err(|e| format!("{e:?}"))?
                    .into_iter()
                    .all(|(_, bal)| bal >= 0))
            }
        }
    };
}
fee_checked!(PedersenRandomness);
fee_checked!(PureGeneratorPedersen);

/// The fee a first registration is sized against: the margined fee of the transaction with a
/// zero-allowance one in place, which [`size_registration_fee`] then grows until it covers the fee. A
/// registration differs from that placeholder only in its allowance and its signature, so accepting it
/// on the bare fee costs it little of its margin.
fn initial_fee_target(
    ctx: &DustFeeContext,
    params: &LedgerParameters,
    dust_ctime: Timestamp,
    intent_ttl: Timestamp,
) -> Result<u128, std::io::Error> {
    let first = registration_dust_actions(ctx.dust_pk, ctx.night_vk.clone(), 0, dust_ctime);
    let tx_first = wrap_proven_standard(
        ctx.stx,
        ctx.seg_id,
        assemble_proven_intent(
            ctx.offer,
            ctx.fallible_offer,
            ctx.intent_in,
            Some(first),
            intent_ttl,
        ),
    );
    Ok(with_drift_margin(
        tx_first
            .fees_with_margin(params, FEE_BLOCKS_MARGIN)
            .map_err(|e| err(format!("DUST fee estimate failed: {e:?}")))?,
        tx_first
            .fees(params, false)
            .map_err(|e| err(format!("DUST fee estimate failed: {e:?}")))?,
    ))
}

/// A generationless fee registration sized for the wallet's own transaction, and the TTL its intent
/// takes with it. It carries no proof, so it is final once sized.
pub(super) struct RegistrationFee {
    pub(super) dust_actions: DustActions<MnSig, ProofMarker, InMemoryDB>,
    pub(super) intent_ttl: Timestamp,
}

/// How sizing a generationless registration for the wallet's own transaction came out.
pub(super) enum RegistrationSizing {
    /// The registration pays the fee.
    Pays(Box<RegistrationFee>),
    /// The NIGHT it would register has not generated enough DUST to cover the fee.
    NotEnoughDust,
    /// The node would refuse the transaction for its size whatever the registration allows (a
    /// [`FeeGate::TooCostlyForItsSize`]): a registration adds work and almost no bytes, so a larger
    /// one never clears it.
    Walled(FeeGate),
}

/// Size a signature-based **generationless registration** that pays the transaction's DUST fee from
/// the wallet's unregistered NIGHT among the selected inputs, **without** real proving or a dust sync.
/// The fee depends on the tx (dust-section bytes included), so estimate → build section → re-check,
/// converging within a few iterations. The registration needs no proof, so it is final once sized.
///
/// When it cannot pay — that NIGHT has not generated enough DUST to cover the fee, or the tx cannot
/// meet the time-to-dismiss bound this way — the caller pays with [`size_spend_fee`]: a young NIGHT
/// coin must not block a wallet that holds DUST.
pub(super) fn size_registration_fee(
    ctx: &DustFeeContext,
) -> Result<RegistrationSizing, std::io::Error> {
    const MAX_FEE_ITERS: usize = 8;
    let params = ctx.ledger_params;
    let intent_ttl = chain_aligned_intent_ttl(ctx.dust_ctime);
    let mut fee_target = initial_fee_target(ctx, params, ctx.dust_ctime, intent_ttl)?;

    for _ in 0..MAX_FEE_ITERS {
        let Some(reg) = try_registration_dust_actions(
            ctx.selected,
            fee_target,
            ctx.dust_pk,
            ctx.night_vk.clone(),
            ctx.dust_ctime,
        )?
        else {
            return Ok(RegistrationSizing::NotEnoughDust);
        };
        let tx_check = wrap_proven_standard(
            ctx.stx,
            ctx.seg_id,
            assemble_proven_intent(
                ctx.offer,
                ctx.fallible_offer,
                ctx.intent_in,
                Some(reg.clone()),
                intent_ttl,
            ),
        );
        match fee_gate(&tx_check, params)? {
            FeeGate::Covered => {
                return Ok(RegistrationSizing::Pays(Box::new(RegistrationFee {
                    dust_actions: reg,
                    intent_ttl,
                })))
            }
            refused @ FeeGate::TooCostlyForItsSize { .. } => {
                return Ok(RegistrationSizing::Walled(refused))
            }
            FeeGate::Uncovered => {}
        }
        fee_target = with_drift_margin(
            tx_check
                .fees_with_margin(params, FEE_BLOCKS_MARGIN)
                .map_err(|e| err(format!("DUST fee re-estimate failed: {e:?}")))?,
            tx_check
                .fees(params, false)
                .map_err(|e| err(format!("DUST fee re-estimate failed: {e:?}")))?,
        )
        .max(fee_target.saturating_add(1));
    }
    Ok(RegistrationSizing::NotEnoughDust)
}

/// Size a proof-bearing **DUST spend** of the wallet's generated dust that pays the transaction's fee,
/// **without** real proving: the spendable dust state is synced once and the spends are sized with
/// `mock_prove` (fixed-size proofs → the mock section's fee matches the real one exactly). The fee
/// depends on the tx (dust-section bytes included), so estimate → build section → re-check, converging
/// within a few iterations. The proof-bearing spend is realized post-seam by
/// [`MidnightCryptoProvider::authorize_dust`].
///
/// This is how a funded wallet, which registers all its NIGHT for dust generation, pays; and how any
/// wallet pays when [`size_registration_fee`] finds no unregistered NIGHT that can cover the fee.
pub(super) fn size_spend_fee(
    ctx: &DustFeeContext,
) -> Result<(DustFeePlan, Timestamp), std::io::Error> {
    let dust_state = sync_spendable_dust_state(ctx.indexer_url, ctx.crypto_provider, ctx.scope)?;
    // The sync just moved the chain on; re-price against where it actually is now — see
    // [`reprice_after_sync`]. The loop is self-correcting from here: a fee target the fresher params
    // outgrow simply fails the coverage check below and is raised on the next attempt.
    let (params, dust_ctime) =
        reprice_after_sync(ctx.indexer_url, Some(ctx.dust_ctime), &dust_state)?;
    let plan = size_spend_from(ctx, &dust_state, &params, dust_ctime)?;
    let intent_ttl = plan.intent_ttl;
    Ok((
        DustFeePlan::Spend {
            plan,
            dust_state: Box::new(dust_state),
            ledger_params: Box::new(params),
        },
        intent_ttl,
    ))
}

/// [`size_spend_fee`] once the DUST state is synced and the tip re-read: no network.
pub(super) fn size_spend_from(
    ctx: &DustFeeContext,
    dust_state: &DustLocalState<InMemoryDB>,
    params: &LedgerParameters,
    dust_ctime: Timestamp,
) -> Result<DustSpendPlan, std::io::Error> {
    let intent_ttl = chain_aligned_intent_ttl(dust_ctime);
    converge_dust_spend(
        ctx.crypto_provider,
        dust_state,
        params,
        &ctx.stx.network_id,
        "this transaction",
        |fee_dust, min_spends| DustSpendPlan {
            fee_dust,
            min_spends,
            dust_ctime,
            intent_ttl,
            seg_id: ctx.seg_id,
            binding_commitment: ctx.intent_in.binding_commitment,
        },
        |section| {
            let Transaction::Standard(stx) = wrap_proven_standard(
                ctx.stx,
                ctx.seg_id,
                assemble_proven_intent(
                    ctx.offer,
                    ctx.fallible_offer,
                    ctx.intent_in,
                    section,
                    intent_ttl,
                ),
            ) else {
                return Err(err("expected a Standard transaction"));
            };
            let signed = with_placeholder_signatures(&stx);
            Ok(Transaction::Standard(signed).seal(StdRng::from_entropy()))
        },
    )
}

/// How many rounds [`converge_dust_spend`] runs for a wallet of `notes` DUST notes: each one that does
/// not settle spends another note, a few more settle the last bytes, and the cap ends it for a wallet of
/// very many notes.
pub(super) fn spend_rounds(notes: usize) -> usize {
    (notes + 8).min(64)
}

/// Find the DUST spend that pays for the transaction it is part of. Each round builds a section, prices
/// the transaction with it in (`charged`, signed and sealed as the node will see it) and raises the
/// target: first to the bare fee, then to the **margined** one. Only a section that pays the margined fee
/// is done: the section itself makes the transaction dearer, so one that covers the fee can have nothing
/// left for the price to move.
///
/// The margin guards against the price rising, it is not part of the fee. When the margined fee is out
/// of reach, the first section that covered the fee pays with the whole value of the notes it spends, up
/// to the margined fee, with a warning. Climbing by the bare fee first finds one whenever the wallet can
/// pay at all.
fn converge_dust_spend(
    crypto_provider: &MidnightCryptoProvider,
    dust_state: &DustLocalState<InMemoryDB>,
    params: &LedgerParameters,
    network_id: &str,
    what: &str,
    plan_for: impl Fn(u128, usize) -> DustSpendPlan,
    charged: impl Fn(
        Option<DustActions<MnSig, ProofMarker, InMemoryDB>>,
    ) -> Result<MergedTx, std::io::Error>,
) -> Result<DustSpendPlan, std::io::Error> {
    // `enforce_time_to_dismiss: false`, so a transaction over the time-to-dismiss bound is priced here
    // instead of erroring out; the next section carries the extra spend that lifts it.
    let price = |tx: &MergedTx| -> Result<(u128, u128), std::io::Error> {
        let failed = |e| err(format!("DUST fee estimate for {what} failed: {e:?}"));
        let fee = tx.fees(params, false).map_err(failed)?;
        let margined = tx
            .fees_with_margin(params, FEE_BLOCKS_MARGIN)
            .map_err(failed)?;
        Ok((fee, with_drift_margin(margined, fee)))
    };
    let candidate = |plan: &DustSpendPlan| -> Result<_, std::io::Error> {
        let section = crypto_provider
            .mock_dust_spends(dust_state, plan, network_id)
            .map_err(|e| err(e.to_string()))?;
        let spends = section.spends.len();
        let tx = charged(Some(section))?;
        let (fee, margined) = price(&tx)?;
        Ok((spends, fee, margined, fee_gate(&tx, params)?))
    };

    // What others already pay towards the fee (a sponsor's DUST) is not the wallet's to pay. They may
    // cover all of it, and a section still has to spend something.
    let unpaid = charged(None)?;
    let others = dust_in(&unpaid)?;
    let owed = |fee: u128| fee.saturating_sub(others).max(1);

    let rounds = spend_rounds(dust_state.utxos().count());
    let mut fee_target = owed(price(&unpaid)?.0);
    let mut min_spends = 1;
    // The first section that covered the fee, its spends and its margined fee.
    let mut covered: Option<(DustSpendPlan, usize, u128)> = None;
    // The last gate's verdict when it refused a candidate for its size, not its fee — what to report when
    // none gets through, since "the fee is not covered" would send the caller after more DUST — and why
    // the climb ended.
    let mut wall: Option<FeeGate> = None;
    let mut stopped = err(format!(
        "no DUST section paid for {what} in {rounds} rounds"
    ));

    for _ in 0..rounds {
        let plan = plan_for(fee_target, min_spends);
        let (spends, fee, margined, gate) = match candidate(&plan) {
            Ok(priced) => priced,
            Err(e) => {
                stopped = e;
                break;
            }
        };
        wall = matches!(gate, FeeGate::TooCostlyForItsSize { .. }).then_some(gate);
        match gate {
            FeeGate::Covered if plan.fee_dust >= owed(margined) => return Ok(plan),
            FeeGate::Covered => {
                covered.get_or_insert((plan, spends, margined));
            }
            // A spend's proof adds more to what the mempool allows the transaction than checking it
            // costs, and a higher target does not grow the section when one note covers it.
            FeeGate::TooCostlyForItsSize { .. } => min_spends = spends + 1,
            FeeGate::Uncovered => {}
        }
        fee_target = owed(if covered.is_some() { margined } else { fee });
    }

    if let Some((plan, spends, margined)) = covered {
        // Those notes may hold more than the fee, and spending them whole costs nothing but a byte or two
        // of the payment's own encoding, so the section is priced again.
        let held = note_values(dust_state, plan.dust_ctime)
            .take(spends)
            .sum::<u128>();
        let whole = plan_for(held.min(owed(margined)), plan.min_spends);
        let plan = match candidate(&whole) {
            Ok((_, _, _, FeeGate::Covered)) => whole,
            _ => plan,
        };
        eprintln!(
            "[ows-midnight] the wallet's DUST covers the fee of {what} ({} specks paid) but not its \
             price margin; the node may refuse it if fees rise before it lands",
            plan.fee_dust
        );
        return Ok(plan);
    }
    Err(match wall {
        Some(refused) => err(format!(
            "cannot pay for {what}: {refused}; another DUST spend would lift it, but {stopped}"
        )),
        None => stopped,
    })
}

/// What each of the wallet's DUST notes is worth at `at`, in the order the signer spends them.
fn note_values(
    dust_state: &DustLocalState<InMemoryDB>,
    at: Timestamp,
) -> impl Iterator<Item = u128> + '_ {
    dust_state.utxos().filter_map(move |note| {
        let generation = dust_state.generation_info(&note)?;
        let value = DustOutput::from(note).updated_value(&generation, at, &dust_state.params);
        (value > 0).then_some(value)
    })
}

/// The DUST `tx` pays towards its fee.
fn dust_in(tx: &MergedTx) -> Result<u128, std::io::Error> {
    let balance = tx
        .balance(None)
        .map_err(|e| err(format!("transaction balance check failed: {e:?}")))?;
    Ok(balance
        .get(&(LedgerTokenType::Dust, 0))
        .map_or(0, |dust| (*dust).max(0) as u128))
}

/// `stx` with a placeholder wherever the wallet has still to sign. The balancing offers are unsigned
/// until after the policy seam, and the node charges every signature: its bytes, and for a NIGHT input
/// the check too. Signatures have a fixed size, but the serialized transaction stores equal values
/// once, so each placeholder is sampled: copies of one would be priced as a single signature.
pub(super) fn with_placeholder_signatures(
    stx: &StandardTransaction<MnSig, ProofMarker, PedersenRandomness, InMemoryDB>,
) -> StandardTransaction<MnSig, ProofMarker, PedersenRandomness, InMemoryDB> {
    let placeholder = || {
        MnSig::Schnorr(StdRng::from_entropy().r#gen::<midnight_base_crypto::schnorr::Signature>())
    };
    let sign_offer = |offer: &Sp<UnshieldedOffer<MnSig, InMemoryDB>>| {
        let mut offer = offer.deref().clone();
        offer.signatures = (0..offer.inputs.len()).map(|_| placeholder()).collect();
        Sp::new(offer)
    };
    let mut signed = stx.clone();
    for pair in stx.intents.iter() {
        let (seg, intent) = pair.deref();
        let mut intent = intent.deref().clone();
        intent.guaranteed_unshielded_offer =
            intent.guaranteed_unshielded_offer.as_ref().map(sign_offer);
        intent.fallible_unshielded_offer =
            intent.fallible_unshielded_offer.as_ref().map(sign_offer);
        if let Some(dust) = &intent.dust_actions {
            let mut dust = dust.deref().clone();
            dust.registrations = dust
                .registrations
                .iter_deref()
                .cloned()
                .map(|mut reg| {
                    reg.signature.get_or_insert_with(|| Sp::new(placeholder()));
                    reg
                })
                .collect();
            intent.dust_actions = Some(Sp::new(dust));
        }
        signed.intents = signed.intents.insert(*seg.deref(), intent);
    }
    signed
}

// ── Sealed-offer merge: DUST fee sizing against the *merged* transaction ──────────────────────────

/// A fully sealed transaction — the maker's form and the taker's after sealing, the binding stage
/// `Transaction::merge` operates on.
type MergedTx = Transaction<MnSig, ProofMarker, PureGeneratorPedersen, InMemoryDB>;

/// Seal a clone of the taker's proven half — with `dust_actions` spliced into its intent at `dust_seg`,
/// that intent's TTL set to `intent_ttl` — and merge it onto the sealed maker, producing the merged tx
/// whose fee the sizing loop measures. Sealing/merging with a mock-proven DUST section is fine here:
/// `merge` combines sections structurally (no proof verification) and `fees`/`balance` read the
/// fixed-size proof bytes, not their validity.
fn merged_with_taker_dust(
    maker: &MergedTx,
    taker_base: &StandardTransaction<MnSig, ProofMarker, PedersenRandomness, InMemoryDB>,
    dust_seg: u16,
    dust_actions: Option<DustActions<MnSig, ProofMarker, InMemoryDB>>,
    intent_ttl: Timestamp,
) -> Result<MergedTx, std::io::Error> {
    let mut base = taker_base.clone();
    let intent_sp = base
        .intents
        .get(&dust_seg)
        .ok_or_else(|| err("taker half is missing the complement intent segment"))?;
    let mut intent = intent_sp.deref().clone();
    intent.dust_actions = dust_actions.map(Sp::new);
    intent.ttl = intent_ttl;
    base.intents = base.intents.insert(dust_seg, intent);
    let taker_sealed = Transaction::Standard(base).seal(StdRng::from_entropy());
    maker
        .merge(&taker_sealed)
        .map_err(|e| err(format!("merge taker and maker for DUST sizing: {e:?}")))
}

/// The taker's sized DUST fee for a sealed-offer merge: the converged spend plan, the dust state it was
/// sized against, and — crucially — the ledger parameters it was *priced* against. Sizing re-reads the
/// tip after its dust sync (see [`reprice_after_sync`]), so those are fresher than whatever the caller
/// held; proving the real spend against the caller's staler set would price it differently from the
/// section that was just sized. Naming them here makes that pairing explicit rather than positional.
pub(crate) struct MergeDustFee {
    pub(crate) plan: DustSpendPlan,
    pub(crate) dust_state: Box<DustLocalState<InMemoryDB>>,
    pub(crate) ledger_params: LedgerParameters,
}

/// The taker's fee for a sealed-offer merge paid by a generationless registration: the registration
/// sized against the merged transaction, the TTL the taker's intent takes with it, and the binding
/// commitment of the intent it was sized for. It carries no proof, so it is final once sized; the signer
/// signs it with the rest of the taker's half.
pub(crate) struct MergeRegistrationFee {
    pub(crate) dust_actions: DustActions<MnSig, ProofMarker, InMemoryDB>,
    pub(crate) intent_ttl: Timestamp,
    pub(crate) binding_commitment: PedersenRandomness,
}

impl MergeRegistrationFee {
    /// The most DUST the fee can take: the registration's `allow_fee_payment`.
    pub(crate) fn allow_fee_payment(&self) -> u128 {
        self.dust_actions
            .registrations
            .iter_deref()
            .fold(0u128, |sum, reg| sum.saturating_add(reg.allow_fee_payment))
    }
}

/// Size a generationless fee registration for a sealed-offer MERGE, the merge's counterpart of
/// [`size_registration_fee`] for the wallet's own transactions. The ledger lets the registration pay
/// the fee from the DUST the unregistered NIGHT among its intent's guaranteed inputs has generated, so
/// the taker's half must spend that NIGHT itself: `selected` is the NIGHT `taker_base` spends, a coin
/// reserved for this included. It needs no DUST, no dust sync and no proof, so a wallet whose NIGHT
/// was never registered can pay. The registration is sized against the merged transaction, like the
/// spend in [`size_merge_dust_fee`].
///
/// Returns `None` when that NIGHT has not generated enough DUST to cover the fee, or when the merged
/// transaction cannot meet the time-to-dismiss bound this way, so the caller falls back to a DUST spend.
#[allow(clippy::too_many_arguments)]
pub(crate) fn size_merge_registration_fee(
    maker: &MergedTx,
    taker_base: &StandardTransaction<MnSig, ProofMarker, PedersenRandomness, InMemoryDB>,
    dust_seg: u16,
    selected: &[UnshieldedUtxo],
    dust_pk: DustPublicKey,
    night_vk: SignatureVerifyingKey,
    dust_ctime: Timestamp,
    ledger_params: &LedgerParameters,
) -> Result<Option<MergeRegistrationFee>, std::io::Error> {
    const MAX_FEE_ITERS: usize = 8;
    let binding_commitment = taker_base
        .intents
        .get(&dust_seg)
        .ok_or_else(|| err("taker half is missing the complement intent segment"))?
        .binding_commitment;
    let intent_ttl = chain_aligned_intent_ttl(dust_ctime);

    // First estimate: the merged fee with a zero-allowance registration in place.
    let first = registration_dust_actions(dust_pk, night_vk.clone(), 0, dust_ctime);
    let merged0 = merged_with_taker_dust(maker, taker_base, dust_seg, Some(first), intent_ttl)?;
    let mut fee_target = with_drift_margin(
        merged0
            .fees_with_margin(ledger_params, FEE_BLOCKS_MARGIN)
            .map_err(|e| err(format!("merged DUST fee estimate failed: {e:?}")))?,
        merged0
            .fees(ledger_params, false)
            .map_err(|e| err(format!("merged DUST fee estimate failed: {e:?}")))?,
    );

    for _ in 0..MAX_FEE_ITERS {
        let Some(reg) = try_registration_dust_actions(
            selected,
            fee_target,
            dust_pk,
            night_vk.clone(),
            dust_ctime,
        )?
        else {
            return Ok(None);
        };
        let merged =
            merged_with_taker_dust(maker, taker_base, dust_seg, Some(reg.clone()), intent_ttl)?;
        match fee_gate(&merged, ledger_params)? {
            FeeGate::Covered => {
                return Ok(Some(MergeRegistrationFee {
                    dust_actions: reg,
                    intent_ttl,
                    binding_commitment,
                }))
            }
            // A registration adds work and almost no bytes, so a larger one never clears the wall; the
            // taker pays with a DUST spend instead.
            FeeGate::TooCostlyForItsSize { .. } => return Ok(None),
            FeeGate::Uncovered => {}
        }
        fee_target = with_drift_margin(
            merged
                .fees_with_margin(ledger_params, FEE_BLOCKS_MARGIN)
                .map_err(|e| err(format!("merged DUST fee re-estimate failed: {e:?}")))?,
            merged
                .fees(ledger_params, false)
                .map_err(|e| err(format!("merged DUST fee re-estimate failed: {e:?}")))?,
        )
        .max(fee_target.saturating_add(1));
    }
    Ok(None)
}

/// Size the taker's DUST fee for a sealed-offer MERGE. Unlike [`size_spend_fee`] (which sizes against the
/// wallet's own balancing tx), the fee here must cover the **merged** transaction — the maker's sealed
/// bytes plus the taker's sealed half — because the fee covers the whole tx and the maker contributes
/// real bytes but never pays. So each iteration mock-proves a candidate DUST section into the taker's
/// complement intent (bound to `binding_commitment`), seals the taker half, merges it onto `maker`, and
/// checks the merged tx's fee; converging in a few rounds. Returns the converged spend plan and the
/// synced dust state — the real, submittable spend is proved post-seam by
/// [`MidnightCryptoProvider::authorize_dust`].
///
/// The proof-bearing spend of the taker's generated dust: the fallback when
/// [`size_merge_registration_fee`] finds no unregistered NIGHT that can cover the fee.
#[allow(clippy::too_many_arguments)]
pub(crate) fn size_merge_dust_fee(
    maker: &MergedTx,
    taker_base: &StandardTransaction<MnSig, ProofMarker, PedersenRandomness, InMemoryDB>,
    dust_seg: u16,
    binding_commitment: PedersenRandomness,
    crypto_provider: &MidnightCryptoProvider,
    indexer_url: &str,
    scope: &SyncCacheScope,
) -> Result<MergeDustFee, std::io::Error> {
    // Syncing the spendable dust state is expensive; the merge always needs it (spend path), so pull
    // it once up front — then re-price, since the sync moved the chain on (see `reprice_after_sync`).
    // Doing this before the first estimate keeps every number below on the same, fresher tip.
    let dust_state = sync_spendable_dust_state(indexer_url, crypto_provider, scope)?;
    // No fallback to the tip the caller read: that `ctime` would not match the synced state's roots.
    let (ledger_params, dust_ctime) = reprice_after_sync(indexer_url, None, &dust_state)?;
    let plan = size_merge_dust_from(
        maker,
        taker_base,
        dust_seg,
        binding_commitment,
        crypto_provider,
        &dust_state,
        &ledger_params,
        dust_ctime,
    )?;
    Ok(MergeDustFee {
        plan,
        dust_state: Box::new(dust_state),
        ledger_params,
    })
}

/// [`size_merge_dust_fee`] once the DUST state is synced and the tip re-read: no network.
#[allow(clippy::too_many_arguments)]
pub(crate) fn size_merge_dust_from(
    maker: &MergedTx,
    taker_base: &StandardTransaction<MnSig, ProofMarker, PedersenRandomness, InMemoryDB>,
    dust_seg: u16,
    binding_commitment: PedersenRandomness,
    crypto_provider: &MidnightCryptoProvider,
    dust_state: &DustLocalState<InMemoryDB>,
    ledger_params: &LedgerParameters,
    dust_ctime: Timestamp,
) -> Result<DustSpendPlan, std::io::Error> {
    let intent_ttl = chain_aligned_intent_ttl(dust_ctime);
    let taker_base = with_placeholder_signatures(taker_base);

    converge_dust_spend(
        crypto_provider,
        dust_state,
        ledger_params,
        &taker_base.network_id,
        "the merged transaction",
        |fee_dust, min_spends| DustSpendPlan {
            fee_dust,
            min_spends,
            dust_ctime,
            intent_ttl,
            seg_id: dust_seg,
            binding_commitment,
        },
        |section| merged_with_taker_dust(maker, &taker_base, dust_seg, section, intent_ttl),
    )
}

/// Splice a mock-proven shielded section into a copy of `base` for DUST fee sizing. The DUST fee
/// covers the whole tx, shielded proofs included, but the real shielded proving is deferred past the
/// seam — so size the fee against a `mock_prove`d stand-in of the shielded section (same fixed-size
/// proofs → same fee) and discard it. Each fragment is routed to the offer bound to its segment
/// (segment 0 → guaranteed, segment N>=1 → `fallible_coins[N]`), mirroring the real placement in
/// [`authorize_proven_tx`] so the sized fee matches the real tx's serialized byte length. Returns
/// `base` untouched when there is no shielded funding.
pub(crate) fn splice_mock_shielded_for_sizing(
    base: &StandardTransaction<MnSig, ProofMarker, PedersenRandomness, InMemoryDB>,
    crypto_provider: &MidnightCryptoProvider,
    shielded: &ShieldedFundingPlan,
) -> Result<StandardTransaction<MnSig, ProofMarker, PedersenRandomness, InMemoryDB>, std::io::Error>
{
    let mock = crypto_provider
        .mock_shielded_offers(&base.network_id, &shielded.plans, &shielded.tree)
        .map_err(|e| err(e.to_string()))?;
    if mock.proven.is_empty() {
        return Err(err("no shielded segments to mock-prove"));
    }
    let mut sized = base.clone();
    for (segment, proven) in &mock.proven {
        place_shielded_fragment(&mut sized, *segment, proven)?;
    }
    sized.binding_randomness = sized.binding_randomness + mock.binding_delta;
    Ok(sized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use midnight_base_crypto::hash::HashOutput;
    use midnight_base_crypto::signatures::SigningKey as MidnightSigningKey;
    use midnight_coin_structure::coin::Info as CoinInfo;
    use midnight_ledger::dust::DustSecretKey;
    use midnight_ledger::structure::ProofPreimageMarker;
    use midnight_storage::storage::HashMap as MnHashMap;
    use midnight_zswap::keys::SecretKeys;
    use midnight_zswap::Output as ZswapOutput;

    // Unshielded role-0 seed for the abandon-phrase wallet at index 0; matches the signer's
    // address vectors.
    const UNSHIELDED_SEED_HEX: &str =
        "822fa63c57f6317cd51d12d80f0e64c2bc2164088dec1c71ca34a87a890190aa";

    fn night_utxo(value: u128, registered: bool, ctime: Option<u64>) -> UnshieldedUtxo {
        UnshieldedUtxo {
            token_type: "00".repeat(32), // NIGHT wire id = 64 hex zeros
            value,
            intent_hash: "00".into(),
            output_index: 0,
            owner: "sender".into(),
            ctime_unix_secs: ctime,
            registered_for_dust_generation: registered,
        }
    }

    #[test]
    fn dust_allowance_counts_only_unregistered_night_with_a_timestamp() {
        let ctime = 1_000u64;
        let now = Timestamp::from_secs(ctime + 100);

        // Registered NIGHT and non-NIGHT are both excluded from generationless capacity.
        let mut non_night = night_utxo(1_000_000, false, Some(ctime));
        non_night.token_type = "ff".repeat(32);
        let zero = dust_allowance_from_night_inputs(
            &[night_utxo(1_000_000, true, Some(ctime)), non_night],
            now,
        )
        .unwrap();
        assert_eq!(zero, 0);

        // An unregistered NIGHT input with a block timestamp yields capacity.
        let some =
            dust_allowance_from_night_inputs(&[night_utxo(1_000_000, false, Some(ctime))], now)
                .unwrap();
        assert!(some > 0);

        // Without a block timestamp we can't size it — that's an error, not a silent zero.
        assert!(
            dust_allowance_from_night_inputs(&[night_utxo(1_000_000, false, None)], now).is_err()
        );
    }

    #[test]
    fn pick_best_reserves_the_highest_capacity_unregistered_night() {
        let now = Timestamp::from_secs(10_000);
        let ct = Some(1_000u64);
        // Same age, larger value → strictly higher generationless capacity (it scales with value).
        let small = night_utxo(STARS_PER_NIGHT, false, ct);
        let mut big = night_utxo(2 * STARS_PER_NIGHT, false, ct);
        big.intent_hash = "aa".into();
        let picked = pick_best_unregistered_for_dust(&[small, big.clone()], now)
            .unwrap()
            .unwrap();
        assert_eq!(picked.value, big.value);
    }

    #[test]
    fn pick_best_skips_registered_small_untimestamped_and_non_night() {
        let now = Timestamp::from_secs(10_000);
        let ct = Some(1_000u64);
        let registered = night_utxo(STARS_PER_NIGHT, true, ct);
        let too_small = night_utxo(STARS_PER_NIGHT - 1, false, ct);
        let no_ctime = night_utxo(STARS_PER_NIGHT, false, None);
        let mut non_night = night_utxo(STARS_PER_NIGHT, false, ct);
        non_night.token_type = "ff".repeat(32);
        assert!(pick_best_unregistered_for_dust(
            &[registered, too_small, no_ctime, non_night],
            now
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn cap_allow_fee_payment_adds_headroom_or_errors() {
        // fee=10_000 → headroom max(4×, +50_000) = 60_000, clamped by available allowance.
        assert_eq!(cap_allow_fee_payment(1_000_000, 10_000).unwrap(), 60_000);
        assert_eq!(cap_allow_fee_payment(55_000, 10_000).unwrap(), 55_000);
        // Allowance below the fee cannot cover it.
        assert!(cap_allow_fee_payment(5_000, 10_000).is_err());
    }

    /// The drift cushion must never truncate to nothing. On a quiet chain the ledger's multiplicative
    /// margin rounds a 1-speck fee back to 1 speck — zero headroom, and the node then rejects the tx
    /// whenever the price ticks up before it lands. The absolute floor is what covers that; on a busy
    /// chain, where the multiplicative margin is the larger of the two, it governs instead.
    #[test]
    fn the_drift_cushion_never_rounds_away() {
        // Quiet chain: ledger margin truncated back to the base fee → the floor supplies the headroom.
        assert_eq!(with_drift_margin(1, 1), 1 + FEE_MIN_ABSOLUTE_MARGIN);
        assert!(
            with_drift_margin(1, 1) > 1,
            "a sized fee must carry headroom"
        );

        // Busy chain: the multiplicative margin dwarfs the floor and governs.
        let base = 100_000_000;
        let margined = base * 5;
        assert_eq!(with_drift_margin(margined, base), margined);
    }

    /// A synced dust state at `sync_time`, and the indexer's report of a tip whose dust roots are the
    /// state's (`same`) or not.
    fn synced_at(sync_time: u64) -> DustLocalState<InMemoryDB> {
        let mut state = DustLocalState::new(INITIAL_DUST_PARAMETERS);
        state.sync_time = Timestamp::from_secs(sync_time);
        state
    }

    fn tip_roots(
        state: &DustLocalState<InMemoryDB>,
        same: bool,
    ) -> crate::ledger_params::DustRoots {
        let mut roots = local_dust_roots(state).expect("a blank tree is hashed");
        if !same {
            // A block after the sync added a dust commitment: the commitment tree's root moved.
            roots.commitment = format!("73{}", "ab".repeat(32));
        }
        roots
    }

    /// The node checks a DUST spend proof against the dust roots of the last block at or before its
    /// `ctime`, and the proof carries the synced state's roots. When no block has changed the dust trees
    /// since the sync, the tip's roots are the state's and the tip's time is safe to use.
    #[test]
    fn a_spend_takes_the_tips_time_when_the_tip_has_the_synced_roots() {
        let state = synced_at(1_000);
        let tip = tip_roots(&state, true);
        assert_eq!(
            aligned_dust_ctime(&state, 1_060, Some(&tip)),
            Timestamp::from_secs(1_060)
        );
    }

    /// A block that changed the dust trees landed between the sync and the tip read: a `ctime` at the
    /// tip would check the proof against roots it was not built from (ledger error 170). The state's
    /// own sync time names the block whose roots it carries.
    #[test]
    fn a_spend_takes_the_synced_states_time_when_the_tip_moved_the_dust_trees() {
        let state = synced_at(1_000);
        let tip = tip_roots(&state, false);
        assert_eq!(
            aligned_dust_ctime(&state, 1_060, Some(&tip)),
            Timestamp::from_secs(1_000)
        );
        // An indexer that does not report the roots cannot vouch for the tip either.
        assert_eq!(
            aligned_dust_ctime(&state, 1_060, None),
            Timestamp::from_secs(1_000)
        );
    }

    /// The tip read can also lag the sync (a stale replica): never step back behind the block the
    /// state was synced to.
    #[test]
    fn a_lagging_tip_never_moves_the_spend_behind_the_synced_state() {
        let state = synced_at(1_000);
        let tip = tip_roots(&state, true);
        assert_eq!(
            aligned_dust_ctime(&state, 994, Some(&tip)),
            Timestamp::from_secs(1_000)
        );
    }

    /// The live-run trigger for the proof-bearing fallback: a fully dust-registered wallet has no
    /// generationless capacity, so `try_registration_dust_actions` yields `None` and the caller must
    /// fall back to proving a DUST spend.
    /// Capacity that covers only part of the fee is no registration, so sizing moves on to a DUST
    /// spend instead of aborting with the registration's shortfall.
    #[test]
    fn capacity_short_of_the_fee_yields_no_registration() {
        let dust_pk = DustPublicKey::from(DustSecretKey::derive_secret_key(&[0x22u8; 32]));
        let night_vk = SignatureVerifyingKey::Schnorr(
            MidnightSigningKey::from_bytes(&hex::decode(UNSHIELDED_SEED_HEX).unwrap())
                .unwrap()
                .verifying_key(),
        );
        let now = Timestamp::from_secs(2_000);
        let young = [night_utxo(STARS_PER_NIGHT, false, Some(1_999))];
        assert!(dust_allowance_from_night_inputs(&young, now).unwrap() > 0);

        let none =
            try_registration_dust_actions(&young, 10u128.pow(15), dust_pk, night_vk, now).unwrap();
        assert!(none.is_none());
    }

    #[test]
    fn all_registered_night_yields_no_registration_forcing_the_spend_fallback() {
        let dust_pk = DustPublicKey::from(DustSecretKey::derive_secret_key(&[0x22u8; 32]));
        let night_vk = SignatureVerifyingKey::Schnorr(
            MidnightSigningKey::from_bytes(&hex::decode(UNSHIELDED_SEED_HEX).unwrap())
                .unwrap()
                .verifying_key(),
        );
        let now = Timestamp::from_secs(2_000);

        // All NIGHT registered for dust generation → zero generationless allowance → no registration.
        let none = try_registration_dust_actions(
            &[night_utxo(1_000_000, true, Some(1_000))],
            10_000,
            dust_pk,
            night_vk.clone(),
            now,
        )
        .unwrap();
        assert!(
            none.is_none(),
            "registered NIGHT must not fund a registration"
        );

        // An unregistered NIGHT input keeps the (non-proving) registration path available.
        let some = try_registration_dust_actions(
            &[night_utxo(1_000_000, false, Some(1_000))],
            10_000,
            dust_pk,
            night_vk,
            now,
        )
        .unwrap();
        assert!(
            some.is_some(),
            "unregistered NIGHT should fund a registration"
        );
    }

    /// Verifies the fee-sizing assumption the deferred-dust path relies on: `mock_prove` (offline, no
    /// real proving keys) yields a transaction whose ledger fee equals the real-proven transaction's
    /// fee — because ZK proofs are fixed-size, so the fee depends only on tx structure. Ignored by
    /// default because real proving uses the (cached) CDN proving keys; run with `--ignored`.
    #[test]
    #[ignore = "real-proves with the cached/CDN proving keys; run explicitly"]
    fn mock_prove_fee_matches_real_prove_fee() {
        use midnight_ledger::structure::INITIAL_PARAMETERS;
        use rand::rngs::{OsRng, StdRng};
        use rand::{Rng as _, SeedableRng as _};

        // A preimage tx with a few shielded outputs to a throwaway recipient (outputs need only a
        // public key, so no funded wallet is required).
        let mut rng = OsRng;
        let keys = SecretKeys::from_rng_seed(&mut rng);
        let cpk = keys.coin_public_key();
        let token = ShieldedTokenType(HashOutput([9u8; 32]));
        let outputs: Vec<_> = (0..3u128)
            .map(|i| {
                let coin = CoinInfo {
                    nonce: rng.r#gen(),
                    type_: token,
                    value: 1_000 + i,
                };
                ZswapOutput::new(&mut rng, &coin, Some(1), &cpk, Some(keys.enc_public_key()))
                    .expect("build output")
            })
            .collect();
        let offer = ZswapOffer::new(vec![], outputs, vec![]).expect("build offer");
        let binding_randomness = offer.binding_randomness();

        let intent: Intent<MnSig, ProofPreimageMarker, PedersenRandomness, InMemoryDB> = Intent {
            guaranteed_unshielded_offer: None,
            fallible_unshielded_offer: None,
            actions: vec![].into(),
            dust_actions: None,
            ttl: Timestamp::from_secs(0),
            binding_commitment: Default::default(),
        };
        let intents: MnHashMap<u16, _, InMemoryDB> = MnHashMap::new().insert(1, intent);
        let stx: StandardTransaction<MnSig, ProofPreimageMarker, PedersenRandomness, InMemoryDB> =
            StandardTransaction {
                network_id: "preview".to_string(),
                intents,
                guaranteed_coins: Some(Sp::new(offer)),
                fallible_coins: MnHashMap::new(),
                binding_randomness,
            };
        let tx: Transaction<MnSig, ProofPreimageMarker, PedersenRandomness, InMemoryDB> =
            Transaction::Standard(stx);

        // Mock prove — offline; fee-accurate by construction.
        let tx_mock = tx.mock_prove().expect("mock_prove");
        let fee_mock = tx_mock.fees(&INITIAL_PARAMETERS, false).expect("mock fees");

        // Real prove with the local prover, then seal to the same binding form as mock_prove.
        let scope = SyncCacheScope {
            chain_id: Some("midnight:preview".to_string()),
            ..Default::default()
        };
        let dir = crate::cache_io::proving_keys_dir(&scope).expect("proving-key dir");
        let prover = crate::Prover::new(dir);
        let cost_model = &INITIAL_PARAMETERS.cost_model.runtime_cost_model;
        let tx_real = crate::block_on(tx.prove(prover, cost_model)).expect("real prove");
        let tx_real = tx_real.seal(StdRng::from_entropy());
        let fee_real = tx_real.fees(&INITIAL_PARAMETERS, false).expect("real fees");

        let mut mb = Vec::new();
        tagged_serialize(&tx_mock, &mut mb).unwrap();
        let mut rb = Vec::new();
        tagged_serialize(&tx_real, &mut rb).unwrap();
        eprintln!(
            "mock: fee={fee_mock} size={} | real: fee={fee_real} size={}",
            mb.len(),
            rb.len()
        );
        assert_eq!(
            fee_mock, fee_real,
            "mock_prove fee must equal real-prove fee (fixed-size proofs)"
        );
    }
}
