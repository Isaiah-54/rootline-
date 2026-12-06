#![no_std]
//! ROOTLINE spend wallet: a Concordium smart contract that HOLDS agent funds and
//! enforces spending rules on chain.
//!
//! The contract cannot read the passport chain or the RegisterData revocation
//! record. Authority reaches it through a signed authorisation issued by the
//! off-chain ROOTLINE verifier (see `src/contract-wallet/approval.ts` for the
//! 248-byte canonical layout). The contract verifies the Ed25519 signature
//! against its stored trusted issuer public key, then enforces its OWN limits
//! independently: a valid signature never overrides the budget.
//!
//! Entry points:
//!   init                 owner, verifier key, network id, key rotation delay
//!   setBudget            owner: set an agent's total / per-tx max / daily limit
//!   reserve              agent: signed authorisation -> reservation id
//!   settle               agent: pay a live reservation to its recipient
//!   release              agent, owner, or anyone once expired: free a reservation
//!   revoke               owner: permanently block an agent (one way)
//!   pause / unpause      owner: emergency pause
//!   proposeVerifierKey   owner: start key rotation (delay applies)
//!   confirmVerifierKey   owner: finish key rotation after the delay
//! Views: getStatus (97 bytes), getBudget (57 bytes), getReservation (75 bytes).
//! All view returns are fixed-size little-endian layouts, no schema needed.

extern crate alloc;

use concordium_std::*;

const RESERVATION_TTL_SECONDS: u64 = 300; // 5 minutes
const DAY_SECONDS: u64 = 86_400;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// An agent, as registered on the Concordium Agent Registry (CIS-8004).
/// (registry contract index, registry subindex, token id).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serial, Deserial, SchemaType)]
pub struct AgentKey {
    pub registry_index: u64,
    pub registry_subindex: u64,
    pub token_id: u64,
}

/// A signed spending authorisation, exactly 248 bytes (big-endian fields).
/// Layout (see src/contract-wallet/approval.ts):
///   0..8    agent registry index        8..16   subindex
///   16..24  agent token id              24..56  agent account bytes
///   56..88  action hash (SHA-256)       88..96  amount microCCD
///   96..128 recipient account bytes     128..136 expiry unix seconds
///   136..168 nonce (32 bytes)           168..200 network id (genesis hash)
///   200..208 wallet contract index      208..216 wallet contract subindex
///   216..248 resource hash (SHA-256 of the resource/order id)
#[derive(Debug, Clone, Copy, Serial, Deserial, SchemaType)]
pub struct Authorisation {
    pub bytes: [u8; 248],
}

#[derive(Debug, Clone, Copy, Serial, Deserial, SchemaType)]
pub struct Budget {
    pub total: Amount,
    pub per_tx_max: Amount,
    pub daily_limit: Amount,
    pub spent: Amount,
    pub daily_spent: Amount,
    pub day_start: Timestamp,
    pub revoked: bool,
}

#[derive(Debug, Clone, Copy, Serial, Deserial, SchemaType)]
pub struct Reservation {
    pub agent: AgentKey,
    pub agent_account: AccountAddress,
    pub amount: Amount,
    pub recipient: AccountAddress,
    pub expiry: Timestamp,
    pub settled: bool,
    pub released: bool,
}

#[derive(Debug, Serial, DeserialWithState, Deletable)]
#[concordium(state_parameter = "S")]
pub struct State<S = StateApi> {
    pub owner: AccountAddress,
    pub verifier_key: [u8; 32],
    pub network_id: [u8; 32],
    pub key_rotation_delay_seconds: u64,
    pub pending_verifier_key: Option<([u8; 32], Timestamp)>,
    pub paused: bool,
    pub budgets: StateMap<AgentKey, Budget, S>,
    pub reservations: StateMap<u64, Reservation, S>,
    pub used_nonces: StateSet<[u8; 32], S>,
    pub next_reservation_id: u64,
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq, Reject, Serial, Deserial, SchemaType)]
pub enum ContractError {
    /// Caller is not the contract owner.
    NotOwner,
    /// Contract is paused.
    Paused,
    /// The caller is not the agent account named in the authorisation.
    UnauthorizedSender,
    /// The signed network id is not this chain's genesis hash.
    WrongNetwork,
    /// The signed wallet contract address is not this contract.
    WrongContract,
    /// The supplied action hash does not match the signed action hash.
    ActionMismatch,
    /// The verifier signature does not verify.
    BadSignature,
    /// The authorisation expiry is in the past.
    Expired,
    /// The nonce was already consumed.
    NonceReused,
    /// No budget has been set for this agent.
    NoBudget,
    /// The agent is revoked on chain.
    AgentRevoked,
    /// Amount exceeds the per-transaction maximum.
    ExceedsPerTxMax,
    /// Amount exceeds the remaining total budget.
    ExceedsBudget,
    /// Amount exceeds the remaining daily limit.
    ExceedsDailyLimit,
    /// The contract balance cannot cover the amount.
    InsufficientBalance,
    /// No reservation with this id.
    ReservationNotFound,
    /// The reservation was already settled.
    AlreadySettled,
    /// The reservation was already released.
    AlreadyReleased,
    /// The reservation expired.
    ReservationExpired,
    /// Only the agent or the owner may release a live reservation.
    CannotReleaseLive,
    /// The transfer to the recipient failed.
    TransferFailed,
    /// No key rotation is pending.
    NoPendingKey,
    /// The rotation delay has not elapsed yet.
    RotationDelayNotElapsed,
    /// The account bytes in the authorisation are not a valid address.
    InvalidAccount,
    /// A parameter could not be parsed.
    InvalidParameter,
    /// Logging an event failed.
    LogFailed,
}

pub type ContractResult<A> = Result<A, ContractError>;

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

#[derive(Debug, Serial, Deserial, SchemaType)]
pub struct InitParams {
    pub owner: AccountAddress,
    pub verifier_key: [u8; 32],
    pub network_id: [u8; 32],
    pub key_rotation_delay_seconds: u64,
}

#[derive(Debug, Serial, Deserial, SchemaType)]
pub struct SetBudgetParams {
    pub agent: AgentKey,
    pub total: Amount,
    pub per_tx_max: Amount,
    pub daily_limit: Amount,
}

#[derive(Debug, Serial, Deserial, SchemaType)]
pub struct ReserveParams {
    /// The 248-byte signed authorisation.
    pub authorisation: [u8; 248],
    /// The verifier's Ed25519 signature over the authorisation.
    pub signature: [u8; 64],
    /// The SHA-256 of the action string; must equal the signed action hash.
    pub action_hash: [u8; 32],
}

#[derive(Debug, Serial, Deserial, SchemaType)]
pub struct ReservationIdParams {
    pub reservation_id: u64,
}

#[derive(Debug, Serial, Deserial, SchemaType)]
pub struct AgentParams {
    pub agent: AgentKey,
}

#[derive(Debug, Serial, Deserial, SchemaType)]
pub struct ProposeKeyParams {
    pub new_key: [u8; 32],
}

// ---------------------------------------------------------------------------
// Helpers: reading the fixed 248-byte authorisation (big-endian fields)
// ---------------------------------------------------------------------------

fn read_u64_be(bytes: &[u8; 248], offset: usize) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_be_bytes(buf)
}

fn read_account(bytes: &[u8; 248], offset: usize) -> AccountAddress {
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&bytes[offset..offset + 32]);
    AccountAddress(raw)
}

fn day_start(now: Timestamp) -> Timestamp {
    let secs = now.timestamp_millis() / 1000;
    Timestamp::from_timestamp_millis((secs - secs % DAY_SECONDS) * 1000)
}

/// The amount of an agent's budget spent today, treating a day rollover as 0.
fn effective_daily_spent(budget: &Budget, now: Timestamp) -> Amount {
    if budget.day_start != day_start(now) {
        Amount::zero()
    } else {
        budget.daily_spent
    }
}

/// Sum of live reservation amounts for an agent: not settled, not released,
/// not expired. Expired reservations drop out of the sum on their own, so the
/// accounting can never drift.
fn live_reserved<S: HasStateApi>(
    state: &State<S>,
    agent: &AgentKey,
    now: Timestamp,
) -> Amount {
    let mut total = Amount::zero();
    for (_, reservation) in state.reservations.iter() {
        if reservation.agent == *agent
            && !reservation.settled
            && !reservation.released
            && now < reservation.expiry
        {
            total += reservation.amount;
        }
    }
    total
}

/// Roll a budget's daily counters into the current day, in place.
fn roll_day(budget: &mut Budget, now: Timestamp) {
    let start = day_start(now);
    if budget.day_start != start {
        budget.daily_spent = Amount::zero();
        budget.day_start = start;
    }
}

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------

#[init(contract = "spend-wallet", parameter = "InitParams", payable, enable_logger)]
fn init(
    ctx: &InitContext,
    state_builder: &mut StateBuilder,
    _amount: Amount,
    logger: &mut impl HasLogger,
) -> InitResult<State> {
    let params: InitParams = ctx
        .parameter_cursor()
        .get()
        .map_err(|_| ContractError::InvalidParameter)?;
    logger.log(&SpendWalletEvent::Initialized {
        owner: params.owner,
        verifier_key: params.verifier_key,
    }).map_err(|_| ContractError::LogFailed)?;
    let state = State {
        owner: params.owner,
        verifier_key: params.verifier_key,
        network_id: params.network_id,
        key_rotation_delay_seconds: params.key_rotation_delay_seconds,
        pending_verifier_key: None,
        paused: false,
        budgets: state_builder.new_map(),
        reservations: state_builder.new_map(),
        used_nonces: state_builder.new_set(),
        next_reservation_id: 0,
    };
    Ok(state)
}

// ---------------------------------------------------------------------------
// Events (logged for the on-chain record)
// ---------------------------------------------------------------------------

#[derive(Debug, Serial, Deserial, SchemaType)]
pub enum SpendWalletEvent {
    Initialized {
        owner: AccountAddress,
        verifier_key: [u8; 32],
    },
    BudgetSet {
        agent: AgentKey,
        total: Amount,
        per_tx_max: Amount,
        daily_limit: Amount,
    },
    Reserved {
        reservation_id: u64,
        agent: AgentKey,
        amount: Amount,
        recipient: AccountAddress,
        expiry: Timestamp,
    },
    Settled {
        reservation_id: u64,
        agent: AgentKey,
        amount: Amount,
        recipient: AccountAddress,
    },
    Released {
        reservation_id: u64,
        agent: AgentKey,
        amount: Amount,
    },
    AgentRevoked {
        agent: AgentKey,
    },
    Paused,
    Unpaused,
    VerifierKeyProposed {
        new_key: [u8; 32],
        proposed_at: Timestamp,
    },
    VerifierKeyConfirmed {
        new_key: [u8; 32],
    },
}

// ---------------------------------------------------------------------------
// Owner functions
// ---------------------------------------------------------------------------

fn ensure_owner<S: HasStateApi>(ctx: &ReceiveContext, state: &State<S>) -> ContractResult<()> {
    match ctx.sender() {
        Address::Account(account) if account == state.owner => Ok(()),
        _ => Err(ContractError::NotOwner),
    }
}

#[receive(
    contract = "spend-wallet",
    name = "setBudget",
    parameter = "SetBudgetParams",
    error = "ContractError",
    enable_logger,
    mutable
)]
fn set_budget(
    ctx: &ReceiveContext,
    host: &mut Host<State>,
    logger: &mut impl HasLogger,
) -> ContractResult<()> {
    let state = host.state_mut();
    ensure_owner(ctx, state)?;
    let params: SetBudgetParams = ctx
        .parameter_cursor()
        .get()
        .map_err(|_| ContractError::InvalidParameter)?;
    let now = ctx.metadata().slot_time();
    if state.budgets.get(&params.agent).is_none() {
        let _ = state.budgets.insert(
            params.agent,
            Budget {
                total: Amount::zero(),
                per_tx_max: Amount::zero(),
                daily_limit: Amount::zero(),
                spent: Amount::zero(),
                daily_spent: Amount::zero(),
                day_start: day_start(now),
                revoked: false,
            },
        );
    }
    let mut budget = state
        .budgets
        .get_mut(&params.agent)
        .ok_or(ContractError::NoBudget)?;
    // Only the limits change. Spent, daily spent and the revoked flag survive.
    budget.total = params.total;
    budget.per_tx_max = params.per_tx_max;
    budget.daily_limit = params.daily_limit;
    roll_day(&mut *budget, now);
    logger.log(&SpendWalletEvent::BudgetSet {
        agent: params.agent,
        total: params.total,
        per_tx_max: params.per_tx_max,
        daily_limit: params.daily_limit,
    }).map_err(|_| ContractError::LogFailed)?;
    Ok(())
}

#[receive(
    contract = "spend-wallet",
    name = "revoke",
    parameter = "AgentParams",
    error = "ContractError",
    enable_logger,
    mutable
)]
fn revoke_agent(
    ctx: &ReceiveContext,
    host: &mut Host<State>,
    logger: &mut impl HasLogger,
) -> ContractResult<()> {
    let state = host.state_mut();
    ensure_owner(ctx, state)?;
    let params: AgentParams = ctx
        .parameter_cursor()
        .get()
        .map_err(|_| ContractError::InvalidParameter)?;
    let now = ctx.metadata().slot_time();
    if state.budgets.get(&params.agent).is_none() {
        let _ = state.budgets.insert(
            params.agent,
            Budget {
                total: Amount::zero(),
                per_tx_max: Amount::zero(),
                daily_limit: Amount::zero(),
                spent: Amount::zero(),
                daily_spent: Amount::zero(),
                day_start: day_start(now),
                revoked: false,
            },
        );
    }
    let mut budget = state
        .budgets
        .get_mut(&params.agent)
        .ok_or(ContractError::NoBudget)?;
    budget.revoked = true; // one way: there is no unrevoke
    logger.log(&SpendWalletEvent::AgentRevoked { agent: params.agent }).map_err(|_| ContractError::LogFailed)?;
    Ok(())
}

#[receive(
    contract = "spend-wallet",
    name = "pause",
    error = "ContractError",
    enable_logger,
    mutable
)]
fn pause(
    ctx: &ReceiveContext,
    host: &mut Host<State>,
    logger: &mut impl HasLogger,
) -> ContractResult<()> {
    let state = host.state_mut();
    ensure_owner(ctx, state)?;
    state.paused = true;
    logger.log(&SpendWalletEvent::Paused).map_err(|_| ContractError::LogFailed)?;
    Ok(())
}

#[receive(
    contract = "spend-wallet",
    name = "unpause",
    error = "ContractError",
    enable_logger,
    mutable
)]
fn unpause(
    ctx: &ReceiveContext,
    host: &mut Host<State>,
    logger: &mut impl HasLogger,
) -> ContractResult<()> {
    let state = host.state_mut();
    ensure_owner(ctx, state)?;
    state.paused = false;
    logger.log(&SpendWalletEvent::Unpaused).map_err(|_| ContractError::LogFailed)?;
    Ok(())
}

#[receive(
    contract = "spend-wallet",
    name = "proposeVerifierKey",
    parameter = "ProposeKeyParams",
    error = "ContractError",
    enable_logger,
    mutable
)]
fn propose_verifier_key(
    ctx: &ReceiveContext,
    host: &mut Host<State>,
    logger: &mut impl HasLogger,
) -> ContractResult<()> {
    let state = host.state_mut();
    ensure_owner(ctx, state)?;
    let params: ProposeKeyParams = ctx
        .parameter_cursor()
        .get()
        .map_err(|_| ContractError::InvalidParameter)?;
    let now = ctx.metadata().slot_time();
    state.pending_verifier_key = Some((params.new_key, now));
    logger.log(&SpendWalletEvent::VerifierKeyProposed {
        new_key: params.new_key,
        proposed_at: now,
    }).map_err(|_| ContractError::LogFailed)?;
    Ok(())
}

#[receive(
    contract = "spend-wallet",
    name = "confirmVerifierKey",
    error = "ContractError",
    enable_logger,
    mutable
)]
fn confirm_verifier_key(
    ctx: &ReceiveContext,
    host: &mut Host<State>,
    logger: &mut impl HasLogger,
) -> ContractResult<()> {
    let state = host.state_mut();
    ensure_owner(ctx, state)?;
    let (new_key, proposed_at) = state
        .pending_verifier_key
        .ok_or(ContractError::NoPendingKey)?;
    let now = ctx.metadata().slot_time();
    let delay_millis = state.key_rotation_delay_seconds * 1000;
    if now.timestamp_millis() < proposed_at.timestamp_millis() + delay_millis {
        return Err(ContractError::RotationDelayNotElapsed);
    }
    state.verifier_key = new_key;
    state.pending_verifier_key = None;
    logger.log(&SpendWalletEvent::VerifierKeyConfirmed { new_key }).map_err(|_| ContractError::LogFailed)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Spending: reserve / settle / release
// ---------------------------------------------------------------------------

#[receive(
    contract = "spend-wallet",
    name = "reserve",
    parameter = "ReserveParams",
    return_value = "u64",
    error = "ContractError",
    enable_logger,
    mutable
)]
fn reserve(
    ctx: &ReceiveContext,
    host: &mut Host<State>,
    logger: &mut impl HasLogger,
) -> ContractResult<u64> {
    let params: ReserveParams = ctx
        .parameter_cursor()
        .get()
        .map_err(|_| ContractError::InvalidParameter)?;
    let auth = &params.authorisation;
    let now = ctx.metadata().slot_time();
    // The balance is read before the state borrow: the host cannot be
    // borrowed immutably while the state is borrowed mutably.
    let balance = host.self_balance();
    let state = host.state_mut();

    // 1. Not paused.
    if state.paused {
        return Err(ContractError::Paused);
    }

    // 2. The caller is the agent account named in the authorisation.
    let agent_account = read_account(auth, 24);
    match ctx.sender() {
        Address::Account(account) if account == agent_account => {}
        _ => return Err(ContractError::UnauthorizedSender),
    }

    // 3. The signed network id is this chain.
    let mut network_id = [0u8; 32];
    network_id.copy_from_slice(&auth[168..200]);
    if network_id != state.network_id {
        return Err(ContractError::WrongNetwork);
    }

    // 4. The signed wallet contract address is this contract.
    let wallet_index = read_u64_be(auth, 200);
    let wallet_subindex = read_u64_be(auth, 208);
    let self_address = ctx.self_address();
    if wallet_index != self_address.index || wallet_subindex != self_address.subindex {
        return Err(ContractError::WrongContract);
    }

    // 5. The supplied action hash matches the signed action hash.
    let mut signed_action_hash = [0u8; 32];
    signed_action_hash.copy_from_slice(&auth[56..88]);
    if params.action_hash != signed_action_hash {
        return Err(ContractError::ActionMismatch);
    }

    // 6. The verifier's signature verifies over the 248 bytes.
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&auth[136..168]);
    let public_key = PublicKeyEd25519(state.verifier_key);
    let signature = SignatureEd25519(params.signature);
    let signature_ok =
        ExternCryptoPrimitives.verify_ed25519_signature(public_key, signature, auth);
    if !signature_ok {
        return Err(ContractError::BadSignature);
    }

    // 7. Not expired (block time).
    let expiry_seconds = read_u64_be(auth, 128);
    let expiry = Timestamp::from_timestamp_millis(expiry_seconds * 1000);
    if now >= expiry {
        return Err(ContractError::Expired);
    }

    // 8. Nonce unused. Consume it here, before any later failure can leave a
    //    half-applied state: a failed reserve must not consume the nonce, so
    //    the check below only marks it after every other check passes.
    if state.used_nonces.contains(&nonce) {
        return Err(ContractError::NonceReused);
    }

    // 9. Budget exists, agent not revoked, limits hold.
    let agent = AgentKey {
        registry_index: read_u64_be(auth, 0),
        registry_subindex: read_u64_be(auth, 8),
        token_id: read_u64_be(auth, 16),
    };
    let amount = Amount::from_micro_ccd(read_u64_be(auth, 88));
    let budget = state
        .budgets
        .get(&agent)
        .ok_or(ContractError::NoBudget)?
        .clone();
    if budget.revoked {
        return Err(ContractError::AgentRevoked);
    }
    if amount > budget.per_tx_max {
        return Err(ContractError::ExceedsPerTxMax);
    }
    let reserved = live_reserved(state, &agent, now);
    if amount > budget.total - budget.spent - reserved {
        return Err(ContractError::ExceedsBudget);
    }
    let daily_remaining =
        budget.daily_limit - effective_daily_spent(&budget, now) - reserved;
    if amount > daily_remaining {
        return Err(ContractError::ExceedsDailyLimit);
    }

    // 10. The contract balance covers the amount on top of live reservations.
    if amount + reserved > balance {
        return Err(ContractError::InsufficientBalance);
    }

    // All checks passed: consume the nonce and create the reservation.
    state.used_nonces.insert(nonce);
    let recipient = read_account(auth, 96);
    let ttl_end = Timestamp::from_timestamp_millis(
        now.timestamp_millis() + RESERVATION_TTL_SECONDS * 1000,
    );
    let reservation_expiry = if expiry < ttl_end { expiry } else { ttl_end };
    let reservation_id = state.next_reservation_id;
    state.next_reservation_id += 1;
    let _ = state.reservations.insert(
        reservation_id,
        Reservation {
            agent,
            agent_account,
            amount,
            recipient,
            expiry: reservation_expiry,
            settled: false,
            released: false,
        },
    );
    logger.log(&SpendWalletEvent::Reserved {
        reservation_id,
        agent,
        amount,
        recipient,
        expiry: reservation_expiry,
    }).map_err(|_| ContractError::LogFailed)?;
    Ok(reservation_id)
}

#[receive(
    contract = "spend-wallet",
    name = "settle",
    parameter = "ReservationIdParams",
    error = "ContractError",
    enable_logger,
    mutable
)]
fn settle(
    ctx: &ReceiveContext,
    host: &mut Host<State>,
    logger: &mut impl HasLogger,
) -> ContractResult<()> {
    let params: ReservationIdParams = ctx
        .parameter_cursor()
        .get()
        .map_err(|_| ContractError::InvalidParameter)?;
    let now = ctx.metadata().slot_time();

    // Read and check the reservation first. The state borrow ends here so
    // the transfer below can borrow the host.
    let reservation = {
        let state = host.state_mut();
        if state.paused {
            return Err(ContractError::Paused);
        }
        let reservation = state
            .reservations
            .get(&params.reservation_id)
            .ok_or(ContractError::ReservationNotFound)?
            .clone();
        if reservation.settled {
            return Err(ContractError::AlreadySettled);
        }
        if reservation.released {
            return Err(ContractError::AlreadyReleased);
        }
        if now >= reservation.expiry {
            return Err(ContractError::ReservationExpired);
        }
        // Only the agent account named in the reservation may settle it.
        match ctx.sender() {
            Address::Account(account) if account == reservation.agent_account => {}
            _ => return Err(ContractError::UnauthorizedSender),
        }
        // Revocation on chain blocks settlement even of a signed reservation.
        if let Some(budget) = state.budgets.get(&reservation.agent) {
            if budget.revoked {
                return Err(ContractError::AgentRevoked);
            }
        }
        reservation
    };

    // Transfer from the contract to the authorised recipient only.
    host.invoke_transfer(&reservation.recipient, reservation.amount)
        .map_err(|_| ContractError::TransferFailed)?;

    // Record the spend. The reservation is settled, so it drops out of the
    // live-reserved sum on its own.
    {
        let state = host.state_mut();
        let mut reservation = reservation;
        reservation.settled = true;
        let _ = state
            .reservations
            .insert(params.reservation_id, reservation);
        if let Some(mut budget) = state.budgets.get_mut(&reservation.agent) {
            roll_day(&mut *budget, now);
            budget.spent += reservation.amount;
            budget.daily_spent += reservation.amount;
        }
        logger.log(&SpendWalletEvent::Settled {
            reservation_id: params.reservation_id,
            agent: reservation.agent,
            amount: reservation.amount,
            recipient: reservation.recipient,
        }).map_err(|_| ContractError::LogFailed)?;
    }
    Ok(())
}

/// Release a reservation, freeing its amount back into the budget.
/// The agent named in the reservation or the owner may release a live
/// reservation; once it has expired, anyone may release it. Release is
/// deliberately not blocked by the pause: freeing a reservation moves no
/// funds, and blocking it would trap funds while paused.
#[receive(
    contract = "spend-wallet",
    name = "release",
    parameter = "ReservationIdParams",
    error = "ContractError",
    enable_logger,
    mutable
)]
fn release(
    ctx: &ReceiveContext,
    host: &mut Host<State>,
    logger: &mut impl HasLogger,
) -> ContractResult<()> {
    let params: ReservationIdParams = ctx
        .parameter_cursor()
        .get()
        .map_err(|_| ContractError::InvalidParameter)?;
    let now = ctx.metadata().slot_time();

    let reservation = {
        let state = host.state_mut();
        let reservation = state
            .reservations
            .get(&params.reservation_id)
            .ok_or(ContractError::ReservationNotFound)?
            .clone();
        if reservation.settled {
            return Err(ContractError::AlreadySettled);
        }
        if reservation.released {
            return Err(ContractError::AlreadyReleased);
        }
        if now < reservation.expiry {
            // Live reservation: only the agent account or the owner.
            match ctx.sender() {
                Address::Account(account)
                    if account == reservation.agent_account || account == state.owner => {}
                _ => return Err(ContractError::CannotReleaseLive),
            }
        }
        let mut reservation = reservation;
        reservation.released = true;
        let _ = state
            .reservations
            .insert(params.reservation_id, reservation);
        reservation
    };
    logger
        .log(&SpendWalletEvent::Released {
            reservation_id: params.reservation_id,
            agent: reservation.agent,
            amount: reservation.amount,
        })
        .map_err(|_| ContractError::LogFailed)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Views: fixed-size little-endian layouts, no schema needed.
// ---------------------------------------------------------------------------

/// getStatus: 97 bytes.
///   [0]    paused (1 = paused)
///   [1..9] contract balance, microCCD, u64 LE
///   [9..41] verifier public key (32 bytes)
///   [41..73] pending verifier key (32 bytes, zero when none)
///   [73..81] pending key proposed at, unix seconds, u64 LE (0 when none)
///   [81..89] key rotation delay, seconds, u64 LE
///   [89..97] next reservation id, u64 LE
#[receive(
    contract = "spend-wallet",
    name = "getStatus",
    return_value = "[u8; 97]",
    error = "ContractError"
)]
fn get_status(_ctx: &ReceiveContext, host: &Host<State>) -> ContractResult<[u8; 97]> {
    let state = host.state();
    let mut out = [0u8; 97];
    out[0] = u8::from(state.paused);
    out[1..9].copy_from_slice(&host.self_balance().micro_ccd().to_le_bytes());
    out[9..41].copy_from_slice(&state.verifier_key);
    if let Some((pending, proposed_at)) = state.pending_verifier_key {
        out[41..73].copy_from_slice(&pending);
        out[73..81].copy_from_slice(&(proposed_at.timestamp_millis() / 1000).to_le_bytes());
    }
    out[81..89].copy_from_slice(&state.key_rotation_delay_seconds.to_le_bytes());
    out[89..97].copy_from_slice(&state.next_reservation_id.to_le_bytes());
    Ok(out)
}

/// getBudget: 57 bytes.
///   [0..8]   total budget, microCCD, u64 LE
///   [8..16]  per-tx max, microCCD, u64 LE
///   [16..24] daily limit, microCCD, u64 LE
///   [24..32] spent, microCCD, u64 LE
///   [32..40] spent today, microCCD, u64 LE (0 after a day rollover)
///   [40..48] live reserved, microCCD, u64 LE
///   [48..56] day start, unix seconds, u64 LE
///   [56]     revoked (1 = revoked)
/// All zeros when no budget is set for the agent.
#[receive(
    contract = "spend-wallet",
    name = "getBudget",
    parameter = "AgentParams",
    return_value = "[u8; 57]",
    error = "ContractError"
)]
fn get_budget(ctx: &ReceiveContext, host: &Host<State>) -> ContractResult<[u8; 57]> {
    let params: AgentParams = ctx
        .parameter_cursor()
        .get()
        .map_err(|_| ContractError::InvalidParameter)?;
    let now = ctx.metadata().slot_time();
    let state = host.state();
    let mut out = [0u8; 57];
    if let Some(budget) = state.budgets.get(&params.agent) {
        let reserved = live_reserved(state, &params.agent, now);
        out[0..8].copy_from_slice(&budget.total.micro_ccd().to_le_bytes());
        out[8..16].copy_from_slice(&budget.per_tx_max.micro_ccd().to_le_bytes());
        out[16..24].copy_from_slice(&budget.daily_limit.micro_ccd().to_le_bytes());
        out[24..32].copy_from_slice(&budget.spent.micro_ccd().to_le_bytes());
        out[32..40].copy_from_slice(
            &effective_daily_spent(&budget, now).micro_ccd().to_le_bytes(),
        );
        out[40..48].copy_from_slice(&reserved.micro_ccd().to_le_bytes());
        out[48..56].copy_from_slice(&(budget.day_start.timestamp_millis() / 1000).to_le_bytes());
        out[56] = u8::from(budget.revoked);
    }
    Ok(out)
}

/// getReservation: 75 bytes.
///   [0]      found (1 = a reservation with this id exists)
///   [1..9]   agent registry index, u64 LE
///   [9..17]  agent registry subindex, u64 LE
///   [17..25] agent token id, u64 LE
///   [25..33] amount, microCCD, u64 LE
///   [33..65] recipient account bytes (32 bytes)
///   [65..73] expiry, unix seconds, u64 LE
///   [73]     settled (1 = settled)
///   [74]     released (1 = released)
#[receive(
    contract = "spend-wallet",
    name = "getReservation",
    parameter = "ReservationIdParams",
    return_value = "[u8; 75]",
    error = "ContractError"
)]
fn get_reservation(
    ctx: &ReceiveContext,
    host: &Host<State>,
) -> ContractResult<[u8; 75]> {
    let params: ReservationIdParams = ctx
        .parameter_cursor()
        .get()
        .map_err(|_| ContractError::InvalidParameter)?;
    let state = host.state();
    let mut out = [0u8; 75];
    if let Some(reservation) = state.reservations.get(&params.reservation_id) {
        out[0] = 1;
        out[1..9].copy_from_slice(&reservation.agent.registry_index.to_le_bytes());
        out[9..17].copy_from_slice(&reservation.agent.registry_subindex.to_le_bytes());
        out[17..25].copy_from_slice(&reservation.agent.token_id.to_le_bytes());
        out[25..33].copy_from_slice(&reservation.amount.micro_ccd().to_le_bytes());
        out[33..65].copy_from_slice(reservation.recipient.as_ref());
        out[65..73].copy_from_slice(
            &(reservation.expiry.timestamp_millis() / 1000).to_le_bytes(),
        );
        out[73] = u8::from(reservation.settled);
        out[74] = u8::from(reservation.released);
    }
    Ok(out)
}
