use crate::{
    AccountId, Assets, Balance, Balances, BlockNumber, Contracts, Hash, PoolAssets, Runtime,
    RuntimeCall, RuntimeEvent, RuntimeHoldReason, Timestamp, UNIT,
};
use codec::Encode;
use frame_support::{
    parameter_types,
    traits::{
        fungibles::Inspect,
        ConstBool, ConstU128, ConstU32, Contains, GetStorageVersion, OnRuntimeUpgrade, Randomness,
        StorageVersion,
    },
    weights::{IdentityFee, Weight, WeightToFee},
};
use frame_system::EnsureSigned;
use pallet_contracts::chain_extension::{
    ChainExtension, Environment, Ext, InitState, RetVal,
};
use sp_runtime::{traits::Convert, DispatchError, Perbill};

parameter_types! {
    pub ProgramSchedule: pallet_contracts::Schedule<Runtime> = Default::default();
    pub const CodeDepositHold: Perbill = Perbill::from_percent(0);
}

pub struct NoRandomness;
impl Randomness<Hash, BlockNumber> for NoRandomness {
    fn random(_: &[u8]) -> (Hash, BlockNumber) {
        // The deprecated randomness host function is unavailable for uploads.
        (Hash::default(), 0)
    }
}

/// Program runtime-call whitelist.
///
/// Pallet indices are fixed: Assets=26, PoolAssets=27, AssetConversion=28.
/// `transfer_approved` is included so a lock program can atomically pull an
/// exact amount the caller already approved, avoiding the "donate then race"
/// window of a two-transaction transfer-then-lock flow.
pub struct ProgramCalls;
impl Contains<RuntimeCall> for ProgramCalls {
    fn contains(call: &RuntimeCall) -> bool {
        matches!(
            call,
            RuntimeCall::Assets(pallet_assets::Call::transfer { .. })
                | RuntimeCall::Assets(pallet_assets::Call::transfer_keep_alive { .. })
                | RuntimeCall::Assets(pallet_assets::Call::transfer_approved { .. })
                | RuntimeCall::PoolAssets(pallet_assets::Call::transfer { .. })
                | RuntimeCall::PoolAssets(pallet_assets::Call::transfer_keep_alive { .. })
                | RuntimeCall::PoolAssets(pallet_assets::Call::transfer_approved { .. })
                | RuntimeCall::AssetConversion(
                    pallet_asset_conversion::Call::swap_exact_tokens_for_tokens { .. }
                )
        )
    }
}

pub struct ProgramWeightPrice;
impl Convert<Weight, Balance> for ProgramWeightPrice {
    fn convert(weight: Weight) -> Balance {
        IdentityFee::<Balance>::weight_to_fee(&weight)
    }
}

/// Chain extension so a Program can read its own Assets / PoolAssets balances.
///
/// func_id 1100: Assets.balance(asset_id) of the contract
/// func_id 1101: PoolAssets.balance(lp_id) of the contract
///
/// Input: SCALE `u32` asset id. Output: SCALE `u128` balance.
/// This is required for the lock vault idle check:
/// `idle = contract_balance - booked_remaining`.
#[derive(Default)]
pub struct AssetBalanceExt;

impl ChainExtension<Runtime> for AssetBalanceExt {
    fn call<E>(&mut self, env: Environment<E, InitState>) -> Result<RetVal, DispatchError>
    where
        E: Ext<T = Runtime>,
    {
        let func_id = env.func_id();
        let mut env = env.buf_in_buf_out();
        env.charge_weight(Weight::from_parts(20_000_000, 2_048))?;
        let id: u32 = env.read_as()?;
        let who = env.ext().address().clone();
        let balance: Balance = match func_id {
            1100 => Assets::balance(id, &who),
            1101 => PoolAssets::balance(id, &who),
            _ => return Err(DispatchError::Other("unsupported chain extension")),
        };
        env.write(&balance.encode(), false, None)?;
        Ok(RetVal::Converging(0))
    }
}

impl pallet_contracts::Config for Runtime {
    type Time = Timestamp;
    type Randomness = NoRandomness;
    type Currency = Balances;
    type RuntimeEvent = RuntimeEvent;
    type RuntimeCall = RuntimeCall;
    type RuntimeHoldReason = RuntimeHoldReason;
    type CallFilter = ProgramCalls;
    type WeightPrice = ProgramWeightPrice;
    type WeightInfo = pallet_contracts::weights::SubstrateWeight<Runtime>;
    type ChainExtension = AssetBalanceExt;
    type Schedule = ProgramSchedule;
    type CallStack = [pallet_contracts::Frame<Self>; 3];
    type DepositPerByte = ConstU128<{ UNIT / 100_000 }>;
    type DefaultDepositLimit = ConstU128<{ 5 * UNIT }>;
    type DepositPerItem = ConstU128<{ UNIT / 100 }>;
    type CodeHashLockupDepositPercent = CodeDepositHold;
    type AddressGenerator = pallet_contracts::DefaultAddressGenerator;
    type MaxCodeLen = ConstU32<{ 64 * 1024 }>;
    type MaxStorageKeyLen = ConstU32<128>;
    type MaxTransientStorageSize = ConstU32<{ 64 * 1024 }>;
    type MaxDelegateDependencies = ConstU32<4>;
    type UnsafeUnstableInterface = ConstBool<false>;
    type MaxDebugBufferLen = ConstU32<4096>;
    type UploadOrigin = EnsureSigned<AccountId>;
    type InstantiateOrigin = EnsureSigned<AccountId>;
    type Migrations = ();
    type Debug = ();
    type Environment = ();
    type ApiVersion = ();
    type Xcm = ();
}

/// The first scheduled runtime adding Contracts starts with an empty pallet.
pub struct InitializeContracts;
impl OnRuntimeUpgrade for InitializeContracts {
    fn on_runtime_upgrade() -> Weight {
        let db = <Runtime as frame_system::Config>::DbWeight::get();
        if Contracts::on_chain_storage_version() == StorageVersion::new(0) {
            Contracts::in_code_storage_version().put::<Contracts>();
            return db.reads_writes(1, 1);
        }
        db.reads(1)
    }
}
