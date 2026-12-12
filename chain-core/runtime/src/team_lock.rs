use crate::{Balances, Runtime, RuntimeHoldReason, Timestamp};
use frame_support::traits::{fungible, Time};

impl pallet::Config for Runtime {
    type Funds = Balances;
    type Reason = RuntimeHoldReason;
    type Clock = Timestamp;
}

#[frame_support::pallet]
pub mod pallet {
    use super::*;
    use frame_support::{
        pallet_prelude::*,
        traits::{
            fungible::{Inspect, MutateHold},
            tokens::{Fortitude, Precision, Restriction},
        },
    };
    use frame_system::pallet_prelude::*;

    #[pallet::pallet]
    pub struct Pallet<T>(_);
    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        type Reason: From<HoldReason>;
        type Funds: fungible::MutateHold<Self::AccountId, Balance = u128, Reason = Self::Reason>;
        type Clock: Time<Moment = u64>;
    }
    #[pallet::composite_enum]
    pub enum HoldReason {
        TeamVesting,
    }
    #[derive(Encode, Decode, MaxEncodedLen, TypeInfo, Clone, PartialEq, Eq, Debug)]
    pub struct Schedule<Account> {
        pub owner: Account,
        pub beneficiary: Account,
        pub amount: u128,
        pub claimed: u128,
        pub periods: u32,
        pub accrued_periods: u32,
        pub next_ms: u64,
        pub interval_ms: u64,
    }
    impl<Account> Schedule<Account> {
        fn matured(&self, now: u64) -> u32 {
            if now < self.next_ms {
                return self.accrued_periods;
            }
            let remaining = self.periods - self.accrued_periods;
            self.accrued_periods
                + (1u64.saturating_add((now - self.next_ms) / self.interval_ms))
                    .min(remaining.into()) as u32
        }
        fn vested(&self, periods: u32) -> u128 {
            if periods == self.periods {
                self.amount
            } else {
                (self.amount / u128::from(self.periods)) * u128::from(periods)
            }
        }
    }
    #[pallet::storage]
    pub type NextId<T> = StorageValue<_, u64, ValueQuery>;
    #[pallet::storage]
    pub type Locks<T: Config> = StorageMap<_, Blake2_128Concat, u64, Schedule<T::AccountId>>;
    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        Created {
            id: u64,
            owner: T::AccountId,
            beneficiary: T::AccountId,
            amount: u128,
            first_ms: u64,
            interval_ms: u64,
            periods: u32,
        },
        Claimed {
            id: u64,
            amount: u128,
        },
        Extended {
            id: u64,
            next_ms: u64,
            accrued_periods: u32,
        },
    }
    #[pallet::error]
    pub enum Error<T> {
        InvalidSchedule,
        UnknownLock,
        NotBeneficiary,
        NothingMatured,
        MustExtend,
        Overflow,
    }
    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(Weight::from_parts(410_000_000, 12000).saturating_add(T::DbWeight::get().reads_writes(8, 6)))]
        pub fn create(
            origin: OriginFor<T>,
            beneficiary: T::AccountId,
            amount: u128,
            first_ms: u64,
            interval_ms: u64,
            periods: u32,
        ) -> DispatchResult {
            let owner = ensure_signed(origin)?;
            ensure!(
                periods > 0
                    && interval_ms > 0
                    && first_ms > T::Clock::now()
                    && amount > 0
                    && amount / u128::from(periods) >= T::Funds::minimum_balance(),
                Error::<T>::InvalidSchedule
            );
            Self::last_date(first_ms, interval_ms, periods)?;
            let id = NextId::<T>::get();
            let next = id.checked_add(1).ok_or(Error::<T>::Overflow)?;
            T::Funds::hold(&HoldReason::TeamVesting.into(), &owner, amount)?;
            Locks::<T>::insert(
                id,
                Schedule {
                    owner: owner.clone(),
                    beneficiary: beneficiary.clone(),
                    amount,
                    claimed: 0,
                    periods,
                    accrued_periods: 0,
                    next_ms: first_ms,
                    interval_ms,
                },
            );
            NextId::<T>::put(next);
            Self::deposit_event(Event::Created {
                id,
                owner,
                beneficiary,
                amount,
                first_ms,
                interval_ms,
                periods,
            });
            Ok(())
        }
        #[pallet::call_index(1)]
        #[pallet::weight(Weight::from_parts(480_000_000, 16000).saturating_add(T::DbWeight::get().reads_writes(10, 8)))]
        pub fn claim(origin: OriginFor<T>, id: u64) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let mut s = Locks::<T>::get(id).ok_or(Error::<T>::UnknownLock)?;
            ensure!(who == s.beneficiary, Error::<T>::NotBeneficiary);
            let vested = s.vested(s.matured(T::Clock::now()));
            let due = vested.checked_sub(s.claimed).ok_or(Error::<T>::Overflow)?;
            ensure!(due > 0, Error::<T>::NothingMatured);
            let reason = HoldReason::TeamVesting.into();
            if who == s.owner {
                T::Funds::release(&reason, &who, due, Precision::Exact)?;
            } else {
                T::Funds::transfer_on_hold(
                    &reason,
                    &s.owner,
                    &who,
                    due,
                    Precision::Exact,
                    Restriction::Free,
                    Fortitude::Polite,
                )?;
            }
            s.claimed = vested;
            if vested == s.amount {
                Locks::<T>::remove(id)
            } else {
                Locks::<T>::insert(id, s)
            }
            Self::deposit_event(Event::Claimed { id, amount: due });
            Ok(())
        }
        #[pallet::call_index(2)]
        #[pallet::weight(Weight::from_parts(130_000_000, 6000).saturating_add(T::DbWeight::get().reads_writes(3, 1)))]
        pub fn extend(origin: OriginFor<T>, id: u64, next_ms: u64) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let mut s = Locks::<T>::get(id).ok_or(Error::<T>::UnknownLock)?;
            ensure!(who == s.beneficiary, Error::<T>::NotBeneficiary);
            let matured = s.matured(T::Clock::now());
            ensure!(matured < s.periods, Error::<T>::MustExtend);
            let scheduled = s.next_ms + u64::from(matured - s.accrued_periods) * s.interval_ms;
            ensure!(next_ms > scheduled, Error::<T>::MustExtend);
            Self::last_date(next_ms, s.interval_ms, s.periods - matured)?;
            s.accrued_periods = matured;
            s.next_ms = next_ms;
            Locks::<T>::insert(id, s);
            Self::deposit_event(Event::Extended {
                id,
                next_ms,
                accrued_periods: matured,
            });
            Ok(())
        }
    }
    impl<T: Config> Pallet<T> {
        fn last_date(first: u64, interval: u64, periods: u32) -> DispatchResult {
            u64::from(periods - 1)
                .checked_mul(interval)
                .and_then(|offset| first.checked_add(offset))
                .ok_or(Error::<T>::Overflow)?;
            Ok(())
        }
    }
}
#[cfg(feature = "runtime-benchmarks")]
mod benchmarking {
    use super::pallet::*;
    use frame_benchmarking::v2::*;
    use frame_support::traits::{fungible::{Inspect, Mutate}, Time};
    use frame_system::RawOrigin;

    #[benchmarks(where T::Funds: Mutate<T::AccountId>)]
    mod benches {
        use super::*;
        fn funded<T:Config>() -> (T::AccountId,T::AccountId,u128) where T::Funds: Mutate<T::AccountId> {
            let owner=account("owner",0,0);
            let recipient=account("recipient",0,0);
            let unit=T::Funds::minimum_balance().max(1);
            T::Funds::mint_into(&owner,10*unit).unwrap();
            (owner,recipient,unit)
        }
        #[benchmark]
        fn create(){
            let (owner,recipient,unit)=funded::<T>();
            let now=T::Clock::now();
            let id=NextId::<T>::get();
            #[extrinsic_call]
            _(RawOrigin::Signed(owner),recipient,3*unit,now+10,10,3);
            assert!(Locks::<T>::contains_key(id));
        }
        fn schedule<T:Config>(same:bool,partial:bool)->(T::AccountId,u64,u128) where T::Funds:Mutate<T::AccountId>{
            let (owner,mut recipient,unit)=funded::<T>();
            if same {recipient=owner.clone();}
            let id=NextId::<T>::get();let now=T::Clock::now();
            Pallet::<T>::create(RawOrigin::Signed(owner).into(),recipient.clone(),3*unit,now+10,10,3).unwrap();
            Locks::<T>::mutate(id,|entry|{let s=entry.as_mut().unwrap();s.accrued_periods=if partial{1}else{3};});
            (recipient,id,unit)
        }
        #[benchmark]
        fn claim_external_partial(){
            let (who,id,unit)=schedule::<T>(false,true);
            #[extrinsic_call]
            claim(RawOrigin::Signed(who),id);
            assert_eq!(Locks::<T>::get(id).unwrap().claimed,unit);
        }
        #[benchmark]
        fn claim_external_final(){
            let (who,id,_)=schedule::<T>(false,false);
            #[extrinsic_call]
            claim(RawOrigin::Signed(who),id);
            assert!(!Locks::<T>::contains_key(id));
        }
        #[benchmark]
        fn claim_self_partial(){
            let (who,id,unit)=schedule::<T>(true,true);
            #[extrinsic_call]
            claim(RawOrigin::Signed(who),id);
            assert_eq!(Locks::<T>::get(id).unwrap().claimed,unit);
        }
        #[benchmark]
        fn claim_self_final(){
            let (who,id,_)=schedule::<T>(true,false);
            #[extrinsic_call]
            claim(RawOrigin::Signed(who),id);
            assert!(!Locks::<T>::contains_key(id));
        }
        #[benchmark]
        fn extend(){
            let (who,id,_)=schedule::<T>(false,true);
            let later=T::Clock::now()+100;
            #[extrinsic_call]
            _(RawOrigin::Signed(who),id,later);
            assert_eq!(Locks::<T>::get(id).unwrap().next_ms,later);
        }
    }
}
