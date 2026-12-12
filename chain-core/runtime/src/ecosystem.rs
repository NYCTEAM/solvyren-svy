use crate::{AccountId, Assets, Balance, Balances, PoolAssets, Runtime, RuntimeEvent};
use frame_support::{
    instances::Instance1,
    parameter_types,
    traits::{
        tokens::{
            fungible::{NativeFromLeft, NativeOrWithId, UnionOf},
            imbalance::ResolveAssetTo,
        },
        AsEnsureOriginWithArg, ConstU128, ConstU32, NeverEnsureOrigin,
    },
    PalletId,
};
use frame_system::{EnsureRoot, EnsureSigned};
use pallet_asset_conversion::{AccountIdConverter, WithFirstAsset};
use sp_runtime::{traits::AccountIdConversion, Permill};

// Testnet parameters, in native SVY atoms where used for deposits or fees.
const SVY: Balance = 1_000_000_000_000;

impl pallet_assets::Config for Runtime {
    type RuntimeEvent = RuntimeEvent;
    type Balance = Balance;
    type RemoveItemsLimit = ConstU32<1000>;
    type AssetId = u32;
    type AssetIdParameter = u32;
    type Currency = Balances;
    type CreateOrigin = AsEnsureOriginWithArg<EnsureSigned<AccountId>>;
    type ForceOrigin = EnsureRoot<AccountId>;
    type AssetDeposit = ConstU128<SVY>;
    type AssetAccountDeposit = ConstU128<{ SVY / 100 }>;
    type MetadataDepositBase = ConstU128<{ SVY / 100 }>;
    type MetadataDepositPerByte = ConstU128<{ SVY / 1000 }>;
    type ApprovalDeposit = ConstU128<{ SVY / 100 }>;
    type StringLimit = ConstU32<50>;
    type Holder = ();
    type Freezer = ();
    type Extra = ();
    type WeightInfo = pallet_assets::weights::SubstrateWeight<Runtime>;
    type CallbackHandle = ();
    #[cfg(feature = "runtime-benchmarks")]
    type BenchmarkHelper = ();
}

impl pallet_assets::Config<Instance1> for Runtime {
    type RuntimeEvent = RuntimeEvent;
    type Balance = Balance;
    type RemoveItemsLimit = ConstU32<1000>;
    type AssetId = u32;
    type AssetIdParameter = u32;
    type Currency = Balances;
    type CreateOrigin = AsEnsureOriginWithArg<NeverEnsureOrigin<AccountId>>;
    type ForceOrigin = EnsureRoot<AccountId>;
    type AssetDeposit = ConstU128<0>;
    type AssetAccountDeposit = ConstU128<{ SVY / 100 }>;
    type MetadataDepositBase = ConstU128<{ SVY / 100 }>;
    type MetadataDepositPerByte = ConstU128<{ SVY / 1000 }>;
    type ApprovalDeposit = ConstU128<{ SVY / 100 }>;
    type StringLimit = ConstU32<50>;
    type Holder = ();
    type Freezer = ();
    type Extra = ();
    type WeightInfo = pallet_assets::weights::SubstrateWeight<Runtime>;
    type CallbackHandle = ();
    #[cfg(feature = "runtime-benchmarks")]
    type BenchmarkHelper = ();
}

parameter_types! {
    pub const ExchangeId: PalletId = PalletId(*b"svy/swap");
    pub ExchangeAccount: AccountId = ExchangeId::get().into_account_truncating();
    pub const Native: NativeOrWithId<u32> = NativeOrWithId::Native;
    pub const WithdrawalFee: Permill = Permill::zero();
}

pub type AssetKind = NativeOrWithId<u32>;
pub type TradeAssets = UnionOf<Balances, Assets, NativeFromLeft, AssetKind, AccountId>;
pub type PoolAccount = AccountIdConverter<ExchangeId, (AssetKind, AssetKind)>;

impl pallet_asset_conversion::Config for Runtime {
    type RuntimeEvent = RuntimeEvent;
    type Balance = Balance;
    type HigherPrecisionBalance = sp_core::U256;
    type AssetKind = AssetKind;
    type Assets = TradeAssets;
    type PoolId = (AssetKind, AssetKind);
    type PoolLocator = WithFirstAsset<Native, AccountId, AssetKind, PoolAccount>;
    type PoolAssetId = u32;
    type PoolAssets = PoolAssets;
    type PoolSetupFee = ConstU128<SVY>;
    type PoolSetupFeeAsset = Native;
    type PoolSetupFeeTarget = ResolveAssetTo<ExchangeAccount, TradeAssets>;
    type PalletId = ExchangeId;
    type WeightInfo = pallet_asset_conversion::weights::SubstrateWeight<Runtime>;
    type LPFee = ConstU32<3>;
    type LiquidityWithdrawalFee = WithdrawalFee;
    type MaxSwapPathLength = ConstU32<2>;
    type MintMinLiquidity = ConstU128<100>;
    #[cfg(feature = "runtime-benchmarks")]
    type BenchmarkHelper = ();
}
