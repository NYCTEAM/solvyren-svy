use crate::{apis, AccountId, Balances, Runtime, RuntimeCall, RuntimeEvent};
use frame_support::traits::{ConstU128, ConstU32, Get};
#[cfg(test)]
use sp_keyring::Sr25519Keyring;
use sp_version::RuntimeVersion;

#[cfg(not(feature = "svy-vault-mainnet"))]
#[sp_version::runtime_version]
pub const VERSION: RuntimeVersion = RuntimeVersion {
    spec_name: alloc::borrow::Cow::Borrowed("solvyren-matrix-runtime"),
    impl_name: alloc::borrow::Cow::Borrowed("solvyren-matrix-runtime"),
    authoring_version: 1,
    spec_version: 8,
    impl_version: 1,
    apis: apis::RUNTIME_API_VERSIONS,
    transaction_version: 1,
    system_version: 1,
};

#[cfg(all(feature = "svy-vault-mainnet", not(feature = "svy-ecosystem-mainnet")))]
#[sp_version::runtime_version]
pub const VERSION: RuntimeVersion = RuntimeVersion {
    spec_name: alloc::borrow::Cow::Borrowed("solvyren-matrix-runtime"),
    impl_name: alloc::borrow::Cow::Borrowed("solvyren-matrix-runtime"),
    authoring_version: 1,
    spec_version: 9,
    impl_version: 1,
    apis: apis::RUNTIME_API_VERSIONS,
    transaction_version: 1,
    system_version: 1,
};

#[cfg(all(feature = "svy-ecosystem-mainnet", not(feature = "svy-program-mainnet")))]
#[sp_version::runtime_version]
pub const VERSION: RuntimeVersion = RuntimeVersion {
    spec_name: alloc::borrow::Cow::Borrowed("solvyren-matrix-runtime"),
    impl_name: alloc::borrow::Cow::Borrowed("solvyren-matrix-runtime"),
    authoring_version: 1,
    spec_version: 10,
    impl_version: 1,
    apis: apis::RUNTIME_API_VERSIONS,
    transaction_version: 1,
    system_version: 1,
};

#[cfg(feature = "svy-program-mainnet")]
#[sp_version::runtime_version]
pub const VERSION: RuntimeVersion = RuntimeVersion {
    spec_name: alloc::borrow::Cow::Borrowed("solvyren-matrix-runtime"),
    impl_name: alloc::borrow::Cow::Borrowed("solvyren-matrix-runtime"),
    authoring_version: 1,
    spec_version: 11,
    impl_version: 1,
    apis: apis::RUNTIME_API_VERSIONS,
    transaction_version: 1,
    system_version: 1,
};

const MULTISIG_THRESHOLD: u16 = 2;
#[cfg(test)]
const REHEARSAL_SIGNERS: [Sr25519Keyring; 3] = [
    Sr25519Keyring::Alice,
    Sr25519Keyring::Bob,
    Sr25519Keyring::Charlie,
];

#[cfg(all(not(test), not(feature = "svy-vault-rehearsal-authority")))]
const MAINNET_SIGNERS: [[u8; 32]; 3] = [
    [0x3a, 0x21, 0x59, 0xfd, 0x5c, 0x77, 0x99, 0x10, 0xbd, 0x37, 0x96, 0xc5, 0x4f, 0xcb, 0x79, 0x35, 0x22, 0xf4, 0xf5, 0x04, 0xa7, 0x9f, 0xde, 0x17, 0x1c, 0xa1, 0x21, 0x17, 0x25, 0x68, 0x16, 0x5e],
    [0x54, 0xfe, 0xa6, 0x2c, 0x6a, 0xfb, 0x47, 0x72, 0x3f, 0x21, 0x1e, 0x5e, 0x8f, 0xb3, 0x3c, 0x0a, 0x56, 0x0d, 0x19, 0x59, 0x08, 0xf7, 0x0b, 0x4b, 0x8a, 0xa3, 0x83, 0x8a, 0xba, 0x08, 0x23, 0x1a],
    [0xca, 0xcd, 0x9d, 0x12, 0xd7, 0xab, 0x4e, 0x5c, 0xce, 0x07, 0xd2, 0xf0, 0x88, 0x5e, 0x5a, 0xe5, 0x72, 0x35, 0x91, 0xbe, 0xa8, 0xd2, 0x15, 0x42, 0xa1, 0xe7, 0x20, 0x2a, 0x77, 0x2f, 0x63, 0x2f],
];

// Public development keys for the isolated v8 -> v9 rehearsal.
#[cfg(all(not(test), feature = "svy-vault-rehearsal-authority"))]
const MAINNET_SIGNERS: [[u8; 32]; 3] = [
    [212, 53, 147, 199, 21, 253, 211, 28, 97, 20, 26, 189, 4, 169, 159, 214, 130, 44, 133, 88, 133, 76, 205, 227, 154, 86, 132, 231, 165, 109, 162, 125],
    [142, 175, 4, 21, 22, 135, 115, 99, 38, 201, 254, 161, 126, 37, 252, 82, 135, 97, 54, 147, 201, 18, 144, 156, 178, 38, 170, 71, 148, 242, 106, 72],
    [144, 181, 171, 32, 92, 105, 116, 201, 234, 132, 27, 230, 136, 134, 70, 51, 220, 156, 168, 163, 87, 132, 62, 234, 207, 35, 20, 100, 153, 101, 254, 34],
];

pub struct OfficialAuthority;
impl Get<AccountId> for OfficialAuthority {
    fn get() -> AccountId {
        #[cfg(test)]
        let mut members = REHEARSAL_SIGNERS.map(Sr25519Keyring::to_account_id);
        #[cfg(not(test))]
        let mut members = MAINNET_SIGNERS.map(AccountId::new);
        members.sort();
        pallet_multisig::Pallet::<Runtime>::multi_account_id(&members, MULTISIG_THRESHOLD)
    }
}

impl pallet_multisig::Config for Runtime {
    type RuntimeEvent = RuntimeEvent;
    type RuntimeCall = RuntimeCall;
    type Currency = Balances;
    type DepositBase = ConstU128<1_000_000_000_000>;
    type DepositFactor = ConstU128<100_000_000_000>;
    type MaxSignatories = ConstU32<16>;
    type WeightInfo = pallet_multisig::weights::SubstrateWeight<Runtime>;
    type BlockNumberProvider = crate::System;
}

impl pallet::Config for Runtime {
    type Authority = OfficialAuthority;
    type MaximumCodeSize = ConstU32<{ 3 * 1024 * 1024 }>;
}

#[frame_support::pallet]
pub mod pallet {
    use frame_support::{dispatch::DispatchClass, pallet_prelude::*, transactional};
    use frame_system::{pallet_prelude::*, weights::WeightInfo as _};
    use sp_runtime::traits::Hash as _;

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        #[pallet::constant]
        type Authority: Get<Self::AccountId>;
        #[pallet::constant]
        type MaximumCodeSize: Get<u32>;
    }

    #[pallet::storage]
    pub type ApprovedCode<T: Config> = StorageValue<_, T::Hash>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        Approved { code_hash: T::Hash },
        Revoked { code_hash: T::Hash },
        Applied { code_hash: T::Hash },
    }

    #[pallet::error]
    pub enum Error<T> {
        NotOfficialMultisig,
        NoApproval,
        CodeHashMismatch,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(T::DbWeight::get().writes(2).saturating_add(Weight::from_parts(35_000_000, 2_048)))]
        pub fn authorize(origin: OriginFor<T>, code_hash: T::Hash) -> DispatchResult {
            ensure!(
                ensure_signed(origin)? == T::Authority::get(),
                Error::<T>::NotOfficialMultisig
            );
            ApprovedCode::<T>::put(code_hash);
            Self::deposit_event(Event::Approved { code_hash });
            Ok(())
        }

        #[pallet::call_index(1)]
        #[pallet::weight(T::DbWeight::get().reads_writes(1, 2).saturating_add(Weight::from_parts(35_000_000, 4_096)))]
        pub fn revoke(origin: OriginFor<T>) -> DispatchResult {
            ensure!(
                ensure_signed(origin)? == T::Authority::get(),
                Error::<T>::NotOfficialMultisig
            );
            let code_hash = ApprovedCode::<T>::take().ok_or(Error::<T>::NoApproval)?;
            Self::deposit_event(Event::Revoked { code_hash });
            Ok(())
        }

        #[pallet::call_index(2)]
        #[pallet::weight((
            T::SystemWeightInfo::set_code()
                .saturating_add(T::DbWeight::get().reads_writes(2, 3))
                .saturating_add(Weight::from_parts(60_000_000, 4_096)),
            DispatchClass::Operational,
        ))]
        #[transactional]
        pub fn apply(
            origin: OriginFor<T>,
            code: BoundedVec<u8, T::MaximumCodeSize>,
        ) -> DispatchResultWithPostInfo {
            ensure_signed(origin)?;
            let code_hash = ApprovedCode::<T>::get().ok_or(Error::<T>::NoApproval)?;
            ensure!(
                T::Hashing::hash(&code) == code_hash,
                Error::<T>::CodeHashMismatch
            );
            frame_system::Pallet::<T>::set_code(
                frame_system::RawOrigin::Root.into(),
                code.into_inner(),
            )?;
            ApprovedCode::<T>::kill();
            Self::deposit_event(Event::Applied { code_hash });
            // FRAME's set_code returns the full block as post-dispatch weight.
            // Keep this call's declared charge and record the unused block
            // budget separately so the post-dispatch weight is never clamped.
            let consumed = frame_system::Pallet::<T>::block_weight().total();
            let remaining = T::BlockWeights::get().max_block.saturating_sub(consumed);
            frame_system::Pallet::<T>::register_extra_weight_unchecked(
                remaining,
                DispatchClass::Operational,
            );
            Ok(().into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        configs::RewardRuntimeCallFilter, Multisig, OfficialUpgrade, RuntimeOrigin, System,
    };
    use codec::Encode;
    use frame_support::{
        assert_noop, assert_ok, dispatch::GetDispatchInfo, traits::Contains, BoundedVec,
    };
    use sp_core::{
        storage::well_known_keys::CODE,
        traits::{ReadRuntimeVersion, ReadRuntimeVersionExt},
    };
    use sp_externalities::Externalities;
    use sp_runtime::{
        traits::{BlakeTwo256, Hash},
        BuildStorage,
    };

    struct CandidateVersionReader;

    impl ReadRuntimeVersion for CandidateVersionReader {
        fn read_runtime_version(
            &self,
            code: &[u8],
            _: &mut dyn Externalities,
        ) -> Result<Vec<u8>, String> {
            let mut version = VERSION;
            match code {
                b"old" => {}
                b"approved" | b"other" => version.spec_version += 1,
                b"foreign-runtime" => {
                    version.spec_name = alloc::borrow::Cow::Borrowed("solvyren-other-chain");
                    version.spec_version += 1;
                }
                _ => return Err("Unrecognized test code".into()),
            }
            Ok(version.encode())
        }
    }

    fn externalities() -> sp_io::TestExternalities {
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        pallet_balances::GenesisConfig::<Runtime> {
            balances: REHEARSAL_SIGNERS
                .map(|member| (member.to_account_id(), 5_000_000_000_000))
                .to_vec(),
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext = sp_io::TestExternalities::new_with_code(b"initial", storage);
        ext.register_extension(ReadRuntimeVersionExt::new(CandidateVersionReader));
        ext
    }

    fn approve_at_two_signatures(call: RuntimeCall) {
        let alice = Sr25519Keyring::Alice.to_account_id();
        let bob = Sr25519Keyring::Bob.to_account_id();
        let charlie = Sr25519Keyring::Charlie.to_account_id();
        let weight = call.get_dispatch_info().call_weight;
        let timepoint = Multisig::timepoint();
        let mut others = vec![bob.clone(), charlie.clone()];
        others.sort();
        assert_ok!(Multisig::as_multi(
            RuntimeOrigin::signed(alice.clone()),
            2,
            others,
            None,
            Box::new(call.clone()),
            weight
        ));
        let mut others = vec![alice, charlie];
        others.sort();
        assert_ok!(Multisig::as_multi(
            RuntimeOrigin::signed(bob),
            2,
            others,
            Some(timepoint),
            Box::new(call),
            weight
        ));
    }

    fn authorize(code: &[u8]) -> RuntimeCall {
        RuntimeCall::OfficialUpgrade(pallet::Call::authorize {
            code_hash: BlakeTwo256::hash(code),
        })
    }

    fn payload(bytes: &[u8]) -> BoundedVec<u8, ConstU32<{ 3 * 1024 * 1024 }>> {
        bytes.to_vec().try_into().unwrap()
    }

    #[test]
    fn two_signatures_enable_only_the_approved_hash_once() {
        externalities().execute_with(|| {
            System::set_block_number(1);
            let alice = Sr25519Keyring::Alice.to_account_id();
            let bob = Sr25519Keyring::Bob.to_account_id();
            let charlie = Sr25519Keyring::Charlie.to_account_id();
            let outsider = || RuntimeOrigin::signed(Sr25519Keyring::Dave.to_account_id());
            let hash = BlakeTwo256::hash(b"approved");
            assert_noop!(
                OfficialUpgrade::authorize(RuntimeOrigin::signed(alice.clone()), hash),
                pallet::Error::<Runtime>::NotOfficialMultisig
            );
            assert!(!RewardRuntimeCallFilter::contains(&RuntimeCall::System(
                frame_system::Call::set_code {
                    code: b"approved".to_vec()
                },
            )));
            let call = authorize(b"approved");
            let weight = call.get_dispatch_info().call_weight;
            let timepoint = Multisig::timepoint();
            let mut others = vec![bob.clone(), charlie.clone()];
            others.sort();
            assert_ok!(Multisig::as_multi(
                RuntimeOrigin::signed(alice.clone()),
                2,
                others.clone(),
                None,
                Box::new(call.clone()),
                weight
            ));
            assert_noop!(
                Multisig::as_multi(
                    RuntimeOrigin::signed(alice.clone()),
                    2,
                    others,
                    Some(timepoint),
                    Box::new(call.clone()),
                    weight,
                ),
                pallet_multisig::Error::<Runtime>::AlreadyApproved
            );
            assert_noop!(
                OfficialUpgrade::apply(outsider(), payload(b"approved")),
                pallet::Error::<Runtime>::NoApproval
            );
            let mut others = vec![alice, charlie];
            others.sort();
            assert_ok!(Multisig::as_multi(
                RuntimeOrigin::signed(bob),
                2,
                others,
                Some(timepoint),
                Box::new(call),
                weight
            ));
            assert_eq!(pallet::ApprovedCode::<Runtime>::get(), Some(hash));
            assert_noop!(
                OfficialUpgrade::apply(outsider(), payload(b"other")),
                pallet::Error::<Runtime>::CodeHashMismatch
            );
            let post = OfficialUpgrade::apply(outsider(), payload(b"approved")).unwrap();
            assert_eq!(post.actual_weight, None);
            let limit = crate::configs::RuntimeBlockWeights::get().max_block;
            assert_eq!(System::block_weight().total(), limit);
            let next = RuntimeCall::System(frame_system::Call::remark { remark: vec![1] });
            let info = next.get_dispatch_info();
            assert_noop!(
                frame_system::CheckWeight::<Runtime>::do_prepare(&info, 32, 32),
                sp_runtime::transaction_validity::InvalidTransaction::ExhaustsResources
            );
            assert_eq!(
                sp_io::storage::get(CODE).as_deref(),
                Some(b"approved".as_slice())
            );
            assert_noop!(
                OfficialUpgrade::apply(outsider(), payload(b"approved")),
                pallet::Error::<Runtime>::NoApproval
            );
        });
    }

    #[test]
    fn approved_foreign_runtime_cannot_replace_chain_code() {
        externalities().execute_with(|| {
            System::set_block_number(1);
            let code = b"foreign-runtime";
            approve_at_two_signatures(authorize(code));
            assert_noop!(
                OfficialUpgrade::apply(
                    RuntimeOrigin::signed(Sr25519Keyring::Alice.to_account_id()),
                    payload(code),
                ),
                frame_system::Error::<Runtime>::InvalidSpecName
            );
            assert_eq!(
                pallet::ApprovedCode::<Runtime>::get(),
                Some(BlakeTwo256::hash(code))
            );
            assert_eq!(
                sp_io::storage::get(CODE).as_deref(),
                Some(b"initial".as_slice())
            );
            approve_at_two_signatures(RuntimeCall::OfficialUpgrade(pallet::Call::revoke {}));
            assert_eq!(pallet::ApprovedCode::<Runtime>::get(), None);
        });
    }

    #[test]
    fn invalid_version_is_rejected_and_only_official_multisig_can_revoke() {
        externalities().execute_with(|| {
            System::set_block_number(1);
            approve_at_two_signatures(authorize(b"old"));
            let signer = || RuntimeOrigin::signed(Sr25519Keyring::Alice.to_account_id());
            assert_noop!(
                OfficialUpgrade::apply(signer(), payload(b"old")),
                frame_system::Error::<Runtime>::SpecVersionNeedsToIncrease
            );
            assert_noop!(
                OfficialUpgrade::revoke(signer()),
                pallet::Error::<Runtime>::NotOfficialMultisig
            );
            approve_at_two_signatures(RuntimeCall::OfficialUpgrade(pallet::Call::revoke {}));
            assert_noop!(
                OfficialUpgrade::apply(signer(), payload(b"old")),
                pallet::Error::<Runtime>::NoApproval
            );
            assert_eq!(
                sp_io::storage::get(CODE).as_deref(),
                Some(b"initial".as_slice())
            );
        });
    }

    #[test]
    fn another_multisig_cannot_authorize_runtime_code() {
        externalities().execute_with(|| {
            System::set_block_number(1);
            let alice = Sr25519Keyring::Alice.to_account_id();
            let bob = Sr25519Keyring::Bob.to_account_id();
            let call = authorize(b"approved");
            let weight = call.get_dispatch_info().call_weight;
            let timepoint = Multisig::timepoint();
            assert_ok!(Multisig::as_multi(
                RuntimeOrigin::signed(alice.clone()),
                2,
                vec![bob.clone()],
                None,
                Box::new(call.clone()),
                weight
            ));
            assert_ok!(Multisig::as_multi(
                RuntimeOrigin::signed(bob),
                2,
                vec![alice],
                Some(timepoint),
                Box::new(call),
                weight
            ));
            // FRAME reports errors of the inner call in its event.
            assert!(pallet::ApprovedCode::<Runtime>::get().is_none());
        });
    }
}
