use crate::{AccountId, Balances, Runtime, RuntimeFreezeReason, Timestamp};
use codec::Encode;

impl pallet::Config for Runtime {
    type Funds = Balances;
    type Reason = RuntimeFreezeReason;
    type Clock = Timestamp;

    fn vault_account(owner: &AccountId, id: u64) -> AccountId {
        let seed = (b"solvyren/team-vault/v1", owner, id).encode();
        AccountId::new(sp_core::blake2_256(&seed))
    }
}

#[frame_support::pallet]
pub mod pallet {
    use frame_support::{
        pallet_prelude::*,
        traits::{
            fungible::{Inspect, Mutate, MutateFreeze},
            tokens::Preservation,
            Time,
        },
        transactional,
    };
    use frame_system::pallet_prelude::*;

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        type Reason: From<FreezeReason>;
        type Funds: Mutate<Self::AccountId, Balance = u128>
            + MutateFreeze<Self::AccountId, Balance = u128, Id = Self::Reason>;
        type Clock: Time<Moment = u64>;
        fn vault_account(owner: &Self::AccountId, id: u64) -> Self::AccountId;
    }

    #[pallet::composite_enum]
    pub enum FreezeReason {
        LockedPrincipal,
    }

    #[derive(Encode, Decode, MaxEncodedLen, TypeInfo, Clone, PartialEq, Eq, Debug)]
    pub struct Vault<Account> {
        pub id: u64,
        pub owner: Account,
        pub approvers: [Account; 3],
        pub principal: u128,
        pub claimed: u128,
        pub first_ms: u64,
        pub interval_ms: u64,
        pub periods: u32,
    }

    impl<Account> Vault<Account> {
        fn matured_amount(&self, now: u64) -> u128 {
            if now < self.first_ms {
                return 0;
            }
            let periods = ((now - self.first_ms) / self.interval_ms).saturating_add(1);
            if periods >= u64::from(self.periods) {
                return self.principal;
            }
            self.principal / u128::from(self.periods) * u128::from(periods)
        }
    }

    #[derive(Encode, Decode, MaxEncodedLen, TypeInfo, Clone, PartialEq, Eq, Debug)]
    pub struct ClaimRequest {
        pub id: u64,
        pub amount: u128,
        pub approval_mask: u8,
    }

    #[pallet::storage]
    pub type NextVaultId<T> = StorageValue<_, u64, ValueQuery>;
    #[pallet::storage]
    pub type NextRequestId<T> = StorageValue<_, u64, ValueQuery>;
    #[pallet::storage]
    pub type Vaults<T: Config> = StorageMap<_, Blake2_128Concat, T::AccountId, Vault<T::AccountId>>;
    #[pallet::storage]
    pub type Requests<T: Config> = StorageMap<_, Blake2_128Concat, T::AccountId, ClaimRequest>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        VaultCreated {
            id: u64,
            vault: T::AccountId,
            owner: T::AccountId,
            principal: u128,
        },
        ClaimRequested {
            vault: T::AccountId,
            request_id: u64,
            amount: u128,
        },
        ClaimApproved {
            vault: T::AccountId,
            request_id: u64,
            approver: T::AccountId,
            approvals: u32,
        },
        ClaimCancelled {
            vault: T::AccountId,
            request_id: u64,
        },
        Claimed {
            vault: T::AccountId,
            request_id: u64,
            owner: T::AccountId,
            amount: u128,
            claimed: u128,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        InvalidSchedule,
        InvalidApprovers,
        VaultCollision,
        UnknownVault,
        NotOwner,
        NotApprover,
        NothingMatured,
        RequestPending,
        StaleRequest,
        AlreadyApproved,
        InsufficientApprovals,
        Overflow,
    }

    // Conservative testnet weights. Benchmark each call before proposing a mainnet upgrade.
    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(Weight::from_parts(600_000_000, 22000).saturating_add(T::DbWeight::get().reads_writes(18, 14)))]
        #[transactional]
        pub fn create(
            origin: OriginFor<T>,
            approvers: [T::AccountId; 3],
            principal: u128,
            first_ms: u64,
            interval_ms: u64,
            periods: u32,
        ) -> DispatchResult {
            let owner = ensure_signed(origin)?;
            ensure!(
                periods != 0
                    && interval_ms != 0
                    && first_ms > T::Clock::now()
                    && principal != 0
                    && principal / u128::from(periods) >= T::Funds::minimum_balance(),
                Error::<T>::InvalidSchedule
            );
            u64::from(periods - 1)
                .checked_mul(interval_ms)
                .and_then(|offset| first_ms.checked_add(offset))
                .ok_or(Error::<T>::InvalidSchedule)?;
            ensure!(
                approvers[0] != approvers[1]
                    && approvers[0] != approvers[2]
                    && approvers[1] != approvers[2]
                    && approvers.iter().all(|key| key != &owner),
                Error::<T>::InvalidApprovers
            );
            let id = NextVaultId::<T>::get();
            let next = id.checked_add(1).ok_or(Error::<T>::Overflow)?;
            let vault = T::vault_account(&owner, id);
            ensure!(
                vault != owner && !Vaults::<T>::contains_key(&vault),
                Error::<T>::VaultCollision
            );
            ensure!(!approvers.contains(&vault), Error::<T>::InvalidApprovers);
            T::Funds::transfer(&owner, &vault, principal, Preservation::Preserve)?;
            T::Funds::set_freeze(&FreezeReason::LockedPrincipal.into(), &vault, principal)?;
            Vaults::<T>::insert(
                &vault,
                Vault {
                    id,
                    owner: owner.clone(),
                    approvers,
                    principal,
                    claimed: 0,
                    first_ms,
                    interval_ms,
                    periods,
                },
            );
            NextVaultId::<T>::put(next);
            Self::deposit_event(Event::VaultCreated {
                id,
                vault,
                owner,
                principal,
            });
            Ok(())
        }

        #[pallet::call_index(1)]
        #[pallet::weight(Weight::from_parts(150_000_000, 9000).saturating_add(T::DbWeight::get().reads_writes(5, 3)))]
        pub fn request_claim(origin: OriginFor<T>, vault: T::AccountId) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let lock = Self::owned_vault(&vault, &who)?;
            ensure!(
                !Requests::<T>::contains_key(&vault),
                Error::<T>::RequestPending
            );
            let amount = lock
                .matured_amount(T::Clock::now())
                .checked_sub(lock.claimed)
                .ok_or(Error::<T>::Overflow)?;
            ensure!(amount != 0, Error::<T>::NothingMatured);
            let request_id = NextRequestId::<T>::get();
            let next = request_id.checked_add(1).ok_or(Error::<T>::Overflow)?;
            Requests::<T>::insert(
                &vault,
                ClaimRequest {
                    id: request_id,
                    amount,
                    approval_mask: 0,
                },
            );
            NextRequestId::<T>::put(next);
            Self::deposit_event(Event::ClaimRequested {
                vault,
                request_id,
                amount,
            });
            Ok(())
        }

        #[pallet::call_index(2)]
        #[pallet::weight(Weight::from_parts(150_000_000, 9000).saturating_add(T::DbWeight::get().reads_writes(3, 2)))]
        pub fn approve_claim(
            origin: OriginFor<T>,
            vault: T::AccountId,
            request_id: u64,
        ) -> DispatchResult {
            let approver = ensure_signed(origin)?;
            let lock = Vaults::<T>::get(&vault).ok_or(Error::<T>::UnknownVault)?;
            let position = lock
                .approvers
                .iter()
                .position(|key| key == &approver)
                .ok_or(Error::<T>::NotApprover)?;
            let bit = 1u8 << position;
            let mut request = Self::request(&vault, request_id)?;
            ensure!(
                request.approval_mask & bit == 0,
                Error::<T>::AlreadyApproved
            );
            request.approval_mask |= bit;
            let approvals = request.approval_mask.count_ones();
            Requests::<T>::insert(&vault, request);
            Self::deposit_event(Event::ClaimApproved {
                vault,
                request_id,
                approver,
                approvals,
            });
            Ok(())
        }

        #[pallet::call_index(3)]
        #[pallet::weight(Weight::from_parts(125_000_000, 9000).saturating_add(T::DbWeight::get().reads_writes(3, 2)))]
        pub fn cancel_claim(
            origin: OriginFor<T>,
            vault: T::AccountId,
            request_id: u64,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            Self::owned_vault(&vault, &who)?;
            Self::request(&vault, request_id)?;
            Requests::<T>::remove(&vault);
            Self::deposit_event(Event::ClaimCancelled { vault, request_id });
            Ok(())
        }

        #[pallet::call_index(4)]
        #[pallet::weight(Weight::from_parts(650_000_000, 24000).saturating_add(T::DbWeight::get().reads_writes(18, 14)))]
        #[transactional]
        pub fn claim(origin: OriginFor<T>, vault: T::AccountId, request_id: u64) -> DispatchResult {
            let owner = ensure_signed(origin)?;
            let mut lock = Self::owned_vault(&vault, &owner)?;
            let request = Self::request(&vault, request_id)?;
            ensure!(
                request.approval_mask.count_ones() >= 2,
                Error::<T>::InsufficientApprovals
            );
            let claimed = lock
                .claimed
                .checked_add(request.amount)
                .ok_or(Error::<T>::Overflow)?;
            let remaining = lock
                .principal
                .checked_sub(claimed)
                .ok_or(Error::<T>::Overflow)?;
            T::Funds::set_freeze(&FreezeReason::LockedPrincipal.into(), &vault, remaining)?;
            T::Funds::transfer(&vault, &owner, request.amount, Preservation::Expendable)?;
            lock.claimed = claimed;
            Vaults::<T>::insert(&vault, lock);
            Requests::<T>::remove(&vault);
            Self::deposit_event(Event::Claimed {
                vault,
                request_id,
                owner,
                amount: request.amount,
                claimed,
            });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        fn owned_vault(
            vault: &T::AccountId,
            who: &T::AccountId,
        ) -> Result<Vault<T::AccountId>, DispatchError> {
            let lock = Vaults::<T>::get(vault).ok_or(Error::<T>::UnknownVault)?;
            ensure!(&lock.owner == who, Error::<T>::NotOwner);
            Ok(lock)
        }

        fn request(vault: &T::AccountId, request_id: u64) -> Result<ClaimRequest, DispatchError> {
            Requests::<T>::get(vault)
                .filter(|request| request.id == request_id)
                .ok_or_else(|| Error::<T>::StaleRequest.into())
        }
    }
}
