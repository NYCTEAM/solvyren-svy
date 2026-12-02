use super::*;
use frame_support::{
    assert_noop, assert_ok, derive_impl, parameter_types,
    traits::{tokens::fungible::InspectHold, ConstU128, ConstU32, ConstU64, Hooks},
    BoundedVec,
};
use sp_runtime::{
    traits::{BlakeTwo256, Hash},
    BuildStorage, DispatchError, Perbill,
};

type Block = frame_system::mocking::MockBlock<Test>;

frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        Governance: crate,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountData = pallet_balances::AccountData<u128>;
}

#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Test {
    type AccountStore = System;
    type Balance = u128;
    type ExistentialDeposit = ConstU128<1>;
    type RuntimeHoldReason = RuntimeHoldReason;
}

parameter_types! {
    pub const Approval: Perbill = Perbill::from_percent(60);
}

const APPLIED: &[u8] = b"governance-tests-applied";

pub struct TestUpgrade;
impl ApplyUpgrade for TestUpgrade {
    fn apply(code: Vec<u8>) -> DispatchResult {
        sp_io::storage::set(APPLIED, &code);
        if code == [0] {
            Err(DispatchError::Other("invalid runtime version"))
        } else {
            Ok(())
        }
    }
}

impl Config for Test {
    type Currency = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type ProposalDeposit = ConstU128<10>;
    type MinimumParticipation = ConstU128<500>;
    type ApprovalThreshold = Approval;
    type VotingPeriod = ConstU64<3>;
    type ExecutionDelay = ConstU64<2>;
    type ExecutionWindow = ConstU64<3>;
    type MaximumCodeSize = ConstU32<16>;
    type Upgrade = TestUpgrade;
}

fn externalities() -> sp_io::TestExternalities {
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    pallet_balances::GenesisConfig::<Test> {
        balances: vec![(1, 21), (2, 601), (3, 501), (4, 1), (5, 1)],
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    let mut ext: sp_io::TestExternalities = storage.into();
    ext.execute_with(|| System::set_block_number(1));
    ext
}

fn signed(who: u64) -> RuntimeOrigin {
    RuntimeOrigin::signed(who)
}

fn code(bytes: &[u8]) -> BoundedVec<u8, ConstU32<16>> {
    bytes.to_vec().try_into().unwrap()
}

fn propose(bytes: &[u8]) {
    assert_ok!(Governance::propose(signed(1), BlakeTwo256::hash(bytes)));
}

fn held(who: u64, reason: HoldReason) -> u128 {
    Balances::balance_on_hold(&reason.into(), &who)
}

fn start_block(number: u64) {
    System::set_block_number(number);
    <Governance as Hooks<u64>>::on_initialize(number);
}

#[test]
fn split_wallets_preserve_voting_power() {
    let tally = |split| {
        externalities().execute_with(|| {
            propose(b"runtime");
            if split {
                assert_ok!(Balances::transfer_keep_alive(signed(2), 4, 300));
                assert_ok!(Governance::vote(signed(2), 0, true, 300));
                assert_ok!(Governance::vote(signed(4), 0, true, 300));
                assert_noop!(
                    Governance::vote(signed(4), 0, true, 1),
                    Error::<Test>::AlreadyVoted
                );
            } else {
                assert_ok!(Governance::vote(signed(2), 0, true, 600));
            }
            ActiveProposal::<Test>::get().unwrap().yes
        })
    };
    assert_eq!(tally(false), 600);
    assert_eq!(tally(true), 600);
}

#[test]
fn held_svy_cannot_be_transferred_reused_or_unlocked_early() {
    externalities().execute_with(|| {
        propose(b"runtime");
        assert_ok!(Governance::vote(signed(2), 0, true, 600));
        assert_eq!(held(2, HoldReason::Vote), 600);
        assert!(Balances::transfer_keep_alive(signed(2), 4, 600).is_err());
        assert!(Governance::vote(signed(4), 0, true, 600).is_err());
        assert_eq!(ActiveProposal::<Test>::get().unwrap().yes, 600);
        assert_noop!(Governance::unlock(signed(2), 0), Error::<Test>::VotingOpen);
        System::set_block_number(4);
        assert_ok!(Governance::unlock(signed(2), 0));
        assert_noop!(
            Governance::unlock(signed(2), 0),
            Error::<Test>::VoteNotFound
        );
        assert_ok!(Balances::transfer_keep_alive(signed(2), 4, 600));
        assert_noop!(
            Governance::vote(signed(4), 0, true, 600),
            Error::<Test>::VotingClosed
        );
    });
}

#[test]
fn empty_and_low_participation_proposals_are_rejected_and_deposits_refunded() {
    for voted in [false, true] {
        externalities().execute_with(|| {
            propose(b"runtime");
            assert_eq!(held(1, HoldReason::ProposalDeposit), 10);
            if voted {
                assert_ok!(Governance::vote(signed(2), 0, true, 499));
            }
            assert_noop!(
                Governance::finalize(signed(4), 0),
                Error::<Test>::VotingOpen
            );
            start_block(3);
            assert!(ActiveProposal::<Test>::exists());
            start_block(4);
            System::assert_last_event(
                Event::<Test>::Rejected {
                    id: 0,
                    yes: if voted { 499 } else { 0 },
                    no: 0,
                }
                .into(),
            );
            assert_eq!(held(1, HoldReason::ProposalDeposit), 0);
            assert!(!ActiveProposal::<Test>::exists());
            assert_noop!(
                Governance::execute(signed(4), 0, code(b"runtime")),
                Error::<Test>::ProposalNotFound
            );
        });
    }
}

#[test]
fn participation_without_the_approval_threshold_fails() {
    externalities().execute_with(|| {
        propose(b"runtime");
        assert_ok!(Governance::vote(signed(2), 0, true, 599));
        assert_ok!(Governance::vote(signed(3), 0, false, 400));
        System::set_block_number(4);
        assert_ok!(Governance::finalize(signed(4), 0));
        assert!(!ActiveProposal::<Test>::exists());
    });
}

#[test]
fn approval_is_hash_bound_delayed_and_single_use() {
    externalities().execute_with(|| {
        propose(b"runtime v2");
        assert_ok!(Governance::vote(signed(2), 0, true, 600));
        assert_ok!(Governance::vote(signed(3), 0, false, 400));
        assert_noop!(
            Governance::execute(signed(4), 0, code(b"runtime v2")),
            Error::<Test>::NotApproved
        );
        start_block(4);
        let window = ActiveProposal::<Test>::get().unwrap().execution.unwrap();
        assert_eq!((window.starts, window.ends), (6, 9));
        assert!(sp_io::storage::get(APPLIED).is_none());
        start_block(5);
        assert_noop!(
            Governance::execute(signed(4), 0, code(b"runtime v2")),
            Error::<Test>::ExecutionTooEarly
        );
        start_block(6);
        assert_noop!(
            Governance::execute(signed(4), 0, code(b"other code")),
            Error::<Test>::CodeHashMismatch
        );
        assert_ok!(Governance::execute(signed(4), 0, code(b"runtime v2")));
        assert_eq!(
            sp_io::storage::get(APPLIED).as_deref(),
            Some(b"runtime v2".as_slice())
        );
        assert_eq!(held(1, HoldReason::ProposalDeposit), 0);
        assert_noop!(
            Governance::execute(signed(4), 0, code(b"runtime v2")),
            Error::<Test>::ProposalNotFound
        );
    });
}

#[test]
fn failed_callback_is_atomic_and_expiration_allows_a_new_proposal() {
    externalities().execute_with(|| {
        propose(&[0]);
        assert_noop!(
            Governance::propose(signed(1), BlakeTwo256::hash(b"other")),
            Error::<Test>::ActiveProposalExists
        );
        assert_ok!(Governance::vote(signed(2), 0, true, 500));
        start_block(4);
        start_block(6);
        assert_noop!(
            Governance::execute(signed(4), 0, code(&[0])),
            DispatchError::Other("invalid runtime version")
        );
        assert_eq!(sp_io::storage::get(APPLIED), None);
        assert_eq!(held(1, HoldReason::ProposalDeposit), 10);
        assert!(ActiveProposal::<Test>::exists());
        assert_noop!(
            Governance::expire(signed(4), 0),
            Error::<Test>::ExecutionWindowOpen
        );
        System::set_block_number(9);
        assert_noop!(
            Governance::execute(signed(4), 0, code(&[0])),
            Error::<Test>::ExecutionWindowClosed
        );
        start_block(9);
        System::assert_last_event(Event::<Test>::Expired { id: 0 }.into());
        assert!(!ActiveProposal::<Test>::exists());
        assert_eq!(held(1, HoldReason::ProposalDeposit), 0);
        propose(b"next runtime");
        assert_eq!(ActiveProposal::<Test>::get().unwrap().id, 1);
        assert_ok!(Governance::unlock(signed(2), 0));
    });
}
