#![cfg_attr(not(feature = "std"), no_std)]

//! Experimental governance for voting on one runtime code hash at a time.

extern crate alloc;

use alloc::vec::Vec;
use frame_support::dispatch::DispatchResult;

pub use pallet::*;

/// The runtime decides how to validate and install the approved code.
pub trait ApplyUpgrade {
    fn apply(code: Vec<u8>) -> DispatchResult;
}

#[cfg(test)]
mod tests;

#[frame_support::pallet]
pub mod pallet {
    use super::ApplyUpgrade;
    use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
    use frame_support::{
        dispatch::DispatchClass,
        pallet_prelude::*,
        traits::tokens::{fungible, fungible::MutateHold, Precision},
        transactional,
    };
    use frame_system::pallet_prelude::*;
    use frame_system::weights::WeightInfo as _;
    use scale_info::TypeInfo;
    use sp_runtime::{
        traits::{CheckedAdd, Hash, Zero},
        Perbill,
    };

    pub type BalanceOf<T> = <<T as Config>::Currency as fungible::Inspect<
        <T as frame_system::Config>::AccountId,
    >>::Balance;
    pub type ProposalOf<T> = Proposal<
        <T as frame_system::Config>::AccountId,
        <T as frame_system::Config>::Hash,
        BalanceOf<T>,
        BlockNumberFor<T>,
    >;

    #[derive(Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo)]
    pub struct Proposal<AccountId, Hash, Balance, BlockNumber> {
        pub id: u64,
        pub proposer: AccountId,
        pub code_hash: Hash,
        pub deposit: Balance,
        pub vote_ends: BlockNumber,
        pub yes: Balance,
        pub no: Balance,
        pub execution: Option<Execution<BlockNumber>>,
    }

    #[derive(Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo)]
    pub struct Execution<BlockNumber> {
        pub starts: BlockNumber,
        pub ends: BlockNumber,
    }

    #[derive(Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo)]
    pub struct Vote<Balance, BlockNumber> {
        pub amount: Balance,
        pub approve: bool,
        pub vote_ends: BlockNumber,
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        type Currency: fungible::Inspect<Self::AccountId>
            + fungible::MutateHold<Self::AccountId, Reason = Self::RuntimeHoldReason>;
        type RuntimeHoldReason: From<HoldReason>;
        #[pallet::constant]
        type ProposalDeposit: Get<BalanceOf<Self>>;
        #[pallet::constant]
        type MinimumParticipation: Get<BalanceOf<Self>>;
        #[pallet::constant]
        type ApprovalThreshold: Get<Perbill>;
        #[pallet::constant]
        type VotingPeriod: Get<BlockNumberFor<Self>>;
        #[pallet::constant]
        type ExecutionDelay: Get<BlockNumberFor<Self>>;
        #[pallet::constant]
        type ExecutionWindow: Get<BlockNumberFor<Self>>;
        #[pallet::constant]
        type MaximumCodeSize: Get<u32>;
        type Upgrade: ApplyUpgrade;
    }

    #[pallet::composite_enum]
    pub enum HoldReason {
        #[codec(index = 0)]
        ProposalDeposit,
        #[codec(index = 1)]
        Vote,
    }

    #[pallet::storage]
    pub type NextProposalId<T> = StorageValue<_, u64, ValueQuery>;

    #[pallet::storage]
    pub type ActiveProposal<T: Config> = StorageValue<_, ProposalOf<T>>;

    #[pallet::storage]
    pub type Votes<T: Config> = StorageDoubleMap<
        _,
        Twox64Concat,
        u64,
        Blake2_128Concat,
        T::AccountId,
        Vote<BalanceOf<T>, BlockNumberFor<T>>,
    >;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        Proposed {
            id: u64,
            proposer: T::AccountId,
            code_hash: T::Hash,
            vote_ends: BlockNumberFor<T>,
        },
        Voted {
            id: u64,
            voter: T::AccountId,
            approve: bool,
            amount: BalanceOf<T>,
        },
        Rejected {
            id: u64,
            yes: BalanceOf<T>,
            no: BalanceOf<T>,
        },
        Approved {
            id: u64,
            code_hash: T::Hash,
            yes: BalanceOf<T>,
            no: BalanceOf<T>,
            executable_from: BlockNumberFor<T>,
            executable_until: BlockNumberFor<T>,
        },
        VoteUnlocked {
            id: u64,
            voter: T::AccountId,
            amount: BalanceOf<T>,
        },
        Executed {
            id: u64,
            code_hash: T::Hash,
        },
        Expired {
            id: u64,
        },
        AutomaticTransitionFailed {
            id: u64,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        ActiveProposalExists,
        ProposalNotFound,
        ArithmeticOverflow,
        ZeroVote,
        AlreadyVoted,
        VotingClosed,
        VotingOpen,
        VoteNotFound,
        AlreadyFinalized,
        NotApproved,
        ExecutionTooEarly,
        ExecutionWindowClosed,
        ExecutionWindowOpen,
        CodeHashMismatch,
    }

    #[pallet::hooks]
    impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
        fn on_initialize(now: BlockNumberFor<T>) -> Weight {
            let db = T::DbWeight::get();
            let read_weight = db
                .reads(1)
                .saturating_add(Weight::from_parts(5_000_000, 4_096));
            let Some(proposal) = ActiveProposal::<T>::get() else {
                return read_weight;
            };
            let id = proposal.id;
            let result = match &proposal.execution {
                None if now >= proposal.vote_ends => Self::finish_vote(proposal),
                Some(window) if now >= window.ends => Self::expire_proposal(&proposal),
                _ => return read_weight,
            };
            if result.is_err() {
                Self::deposit_event(Event::AutomaticTransitionFailed { id });
            }
            // One proposal per block. No iteration over voters or Wasm processing.
            db.reads_writes(9, 7)
                .saturating_add(Weight::from_parts(60_000_000, 8_192))
        }

        fn integrity_test() {
            assert!(!T::ProposalDeposit::get().is_zero());
            assert!(!T::MinimumParticipation::get().is_zero());
            assert!(T::ApprovalThreshold::get() > Perbill::from_percent(50));
            assert!(!T::VotingPeriod::get().is_zero());
            assert!(!T::ExecutionDelay::get().is_zero());
            assert!(!T::ExecutionWindow::get().is_zero());
            assert!(T::MaximumCodeSize::get() > 0);
        }
    }

    // These provisional weights are for an isolated development runtime.
    // The production runtime must benchmark the calls and upgrade callback.
    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(T::DbWeight::get().reads_writes(8, 6).saturating_add(Weight::from_parts(60_000_000, 8_192)))]
        #[transactional]
        pub fn propose(origin: OriginFor<T>, code_hash: T::Hash) -> DispatchResult {
            let proposer = ensure_signed(origin)?;
            ensure!(
                !ActiveProposal::<T>::exists(),
                Error::<T>::ActiveProposalExists
            );
            let id = NextProposalId::<T>::get();
            let next = id.checked_add(1).ok_or(Error::<T>::ArithmeticOverflow)?;
            let vote_ends = frame_system::Pallet::<T>::block_number()
                .checked_add(&T::VotingPeriod::get())
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            Self::execution_window(vote_ends)?;
            let deposit = T::ProposalDeposit::get();
            T::Currency::hold(&HoldReason::ProposalDeposit.into(), &proposer, deposit)?;
            ActiveProposal::<T>::put(Proposal {
                id,
                proposer: proposer.clone(),
                code_hash,
                deposit,
                vote_ends,
                yes: Zero::zero(),
                no: Zero::zero(),
                execution: None,
            });
            NextProposalId::<T>::put(next);
            Self::deposit_event(Event::Proposed {
                id,
                proposer,
                code_hash,
                vote_ends,
            });
            Ok(())
        }

        #[pallet::call_index(1)]
        #[pallet::weight(T::DbWeight::get().reads_writes(8, 6).saturating_add(Weight::from_parts(60_000_000, 8_192)))]
        #[transactional]
        pub fn vote(
            origin: OriginFor<T>,
            id: u64,
            approve: bool,
            amount: BalanceOf<T>,
        ) -> DispatchResult {
            let voter = ensure_signed(origin)?;
            ensure!(!amount.is_zero(), Error::<T>::ZeroVote);
            let mut proposal = Self::proposal(id)?;
            ensure!(
                frame_system::Pallet::<T>::block_number() < proposal.vote_ends,
                Error::<T>::VotingClosed
            );
            ensure!(
                !Votes::<T>::contains_key(id, &voter),
                Error::<T>::AlreadyVoted
            );
            let tally = if approve {
                &mut proposal.yes
            } else {
                &mut proposal.no
            };
            *tally = tally
                .checked_add(&amount)
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            T::Currency::hold(&HoldReason::Vote.into(), &voter, amount)?;
            Votes::<T>::insert(
                id,
                &voter,
                Vote {
                    amount,
                    approve,
                    vote_ends: proposal.vote_ends,
                },
            );
            ActiveProposal::<T>::put(proposal);
            Self::deposit_event(Event::Voted {
                id,
                voter,
                approve,
                amount,
            });
            Ok(())
        }

        #[pallet::call_index(2)]
        #[pallet::weight(T::DbWeight::get().reads_writes(8, 6).saturating_add(Weight::from_parts(60_000_000, 8_192)))]
        pub fn finalize(origin: OriginFor<T>, id: u64) -> DispatchResult {
            ensure_signed(origin)?;
            let proposal = Self::proposal(id)?;
            ensure!(proposal.execution.is_none(), Error::<T>::AlreadyFinalized);
            ensure!(
                frame_system::Pallet::<T>::block_number() >= proposal.vote_ends,
                Error::<T>::VotingOpen
            );
            Self::finish_vote(proposal)
        }

        #[pallet::call_index(3)]
        #[pallet::weight(T::DbWeight::get().reads_writes(8, 6).saturating_add(Weight::from_parts(60_000_000, 8_192)))]
        #[transactional]
        pub fn unlock(origin: OriginFor<T>, id: u64) -> DispatchResult {
            let voter = ensure_signed(origin)?;
            let vote = Votes::<T>::get(id, &voter).ok_or(Error::<T>::VoteNotFound)?;
            ensure!(
                frame_system::Pallet::<T>::block_number() >= vote.vote_ends,
                Error::<T>::VotingOpen
            );
            T::Currency::release(
                &HoldReason::Vote.into(),
                &voter,
                vote.amount,
                Precision::Exact,
            )?;
            Votes::<T>::remove(id, &voter);
            Self::deposit_event(Event::VoteUnlocked {
                id,
                voter,
                amount: vote.amount,
            });
            Ok(())
        }

        #[pallet::call_index(4)]
        #[pallet::weight((
            T::SystemWeightInfo::set_code()
                .saturating_add(T::DbWeight::get().reads_writes(9, 8))
                .saturating_add(Weight::from_parts(60_000_000, 8_192)),
            DispatchClass::Operational,
        ))]
        #[transactional]
        pub fn execute(
            origin: OriginFor<T>,
            id: u64,
            code: BoundedVec<u8, T::MaximumCodeSize>,
        ) -> DispatchResultWithPostInfo {
            ensure_signed(origin)?;
            let proposal = Self::proposal(id)?;
            let execution = proposal.execution.as_ref().ok_or(Error::<T>::NotApproved)?;
            let now = frame_system::Pallet::<T>::block_number();
            ensure!(now >= execution.starts, Error::<T>::ExecutionTooEarly);
            ensure!(now < execution.ends, Error::<T>::ExecutionWindowClosed);
            ensure!(
                T::Hashing::hash(&code) == proposal.code_hash,
                Error::<T>::CodeHashMismatch
            );
            Self::clear_proposal(&proposal)?;
            T::Upgrade::apply(code.into_inner())?;
            Self::deposit_event(Event::Executed {
                id,
                code_hash: proposal.code_hash,
            });
            // Request the same post-dispatch weight as System::set_code.
            Ok(Some(T::BlockWeights::get().max_block).into())
        }

        #[pallet::call_index(5)]
        #[pallet::weight(T::DbWeight::get().reads_writes(8, 6).saturating_add(Weight::from_parts(60_000_000, 8_192)))]
        pub fn expire(origin: OriginFor<T>, id: u64) -> DispatchResult {
            ensure_signed(origin)?;
            let proposal = Self::proposal(id)?;
            let execution = proposal.execution.as_ref().ok_or(Error::<T>::NotApproved)?;
            ensure!(
                frame_system::Pallet::<T>::block_number() >= execution.ends,
                Error::<T>::ExecutionWindowOpen
            );
            Self::expire_proposal(&proposal)
        }
    }

    impl<T: Config> Pallet<T> {
        fn proposal(id: u64) -> Result<ProposalOf<T>, DispatchError> {
            ActiveProposal::<T>::get()
                .filter(|proposal| proposal.id == id)
                .ok_or(Error::<T>::ProposalNotFound.into())
        }

        fn execution_window(
            vote_ends: BlockNumberFor<T>,
        ) -> Result<Execution<BlockNumberFor<T>>, DispatchError> {
            let starts = vote_ends
                .checked_add(&T::ExecutionDelay::get())
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            let ends = starts
                .checked_add(&T::ExecutionWindow::get())
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            Ok(Execution { starts, ends })
        }

        #[transactional]
        fn finish_vote(mut proposal: ProposalOf<T>) -> DispatchResult {
            let total = proposal
                .yes
                .checked_add(&proposal.no)
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            let yes_required = T::ApprovalThreshold::get().mul_ceil(total);
            if total < T::MinimumParticipation::get()
                || proposal.yes.is_zero()
                || proposal.yes < yes_required
            {
                Self::clear_proposal(&proposal)?;
                Self::deposit_event(Event::Rejected {
                    id: proposal.id,
                    yes: proposal.yes,
                    no: proposal.no,
                });
                return Ok(());
            }
            let window = Self::execution_window(proposal.vote_ends)?;
            Self::deposit_event(Event::Approved {
                id: proposal.id,
                code_hash: proposal.code_hash,
                yes: proposal.yes,
                no: proposal.no,
                executable_from: window.starts,
                executable_until: window.ends,
            });
            proposal.execution = Some(window);
            ActiveProposal::<T>::put(proposal);
            Ok(())
        }

        #[transactional]
        fn expire_proposal(proposal: &ProposalOf<T>) -> DispatchResult {
            Self::clear_proposal(proposal)?;
            Self::deposit_event(Event::Expired { id: proposal.id });
            Ok(())
        }

        fn clear_proposal(proposal: &ProposalOf<T>) -> DispatchResult {
            T::Currency::release(
                &HoldReason::ProposalDeposit.into(),
                &proposal.proposer,
                proposal.deposit,
                Precision::Exact,
            )?;
            ActiveProposal::<T>::kill();
            Ok(())
        }
    }
}
