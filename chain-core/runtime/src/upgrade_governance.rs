use crate::{apis, Balance, Balances, BlockNumber, Runtime, RuntimeHoldReason};
use alloc::vec::Vec;
use frame_support::{dispatch::DispatchResult, parameter_types, traits::ConstU32};
use sp_runtime::Perbill;
use sp_version::RuntimeVersion;

// Use a separate identity for rehearsals. Live runtime v6 does not include this module.
#[sp_version::runtime_version]
pub const VERSION: RuntimeVersion = RuntimeVersion {
    spec_name: alloc::borrow::Cow::Borrowed("solvyren-governance-rehearsal"),
    impl_name: alloc::borrow::Cow::Borrowed("solvyren-governance-rehearsal"),
    authoring_version: 1,
    spec_version: 2,
    impl_version: 1,
    apis: apis::RUNTIME_API_VERSIONS,
    transaction_version: 1,
    system_version: 1,
};

parameter_types! {
    // Rehearsal values. Production participation and voting periods require a separate decision.
    pub const ProposalDeposit: Balance = 10_000_000_000_000;
    pub const MinimumParticipation: Balance = 100_000_000_000_000;
    pub const ApprovalThreshold: Perbill = Perbill::from_parts(666_666_667);
    pub const VotingPeriod: BlockNumber = 30;
    pub const ExecutionDelay: BlockNumber = 12;
    pub const ExecutionWindow: BlockNumber = 120;
}

pub struct GovernanceUpgrade;

impl pallet_upgrade_governance::ApplyUpgrade for GovernanceUpgrade {
    fn apply(code: Vec<u8>) -> DispatchResult {
        // The pallet calls this only after a vote, delay and exact Wasm hash check.
        // FRAME validates the candidate runtime identity and version before saving it.
        frame_system::Pallet::<Runtime>::set_code(frame_system::RawOrigin::Root.into(), code)
            .map(|_| ())
            .map_err(|error| error.error)
    }
}

impl pallet_upgrade_governance::Config for Runtime {
    type RuntimeHoldReason = RuntimeHoldReason;
    type Currency = Balances;
    type ProposalDeposit = ProposalDeposit;
    type MinimumParticipation = MinimumParticipation;
    type ApprovalThreshold = ApprovalThreshold;
    type VotingPeriod = VotingPeriod;
    type ExecutionDelay = ExecutionDelay;
    type ExecutionWindow = ExecutionWindow;
    type MaximumCodeSize = ConstU32<{ 3 * 1024 * 1024 }>;
    type Upgrade = GovernanceUpgrade;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        configs::RewardRuntimeCallFilter, AccountId, RuntimeCall, RuntimeOrigin, System,
        UpgradeGovernance,
    };
    use codec::Encode;
    use frame_support::{
        assert_noop, assert_ok,
        traits::{Contains, Hooks},
        BoundedVec,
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
                b"next-runtime" => version.spec_version += 1,
                b"current-version" => {}
                _ => return Err("Unrecognized test code".into()),
            }
            Ok(version.encode())
        }
    }

    #[test]
    fn approved_rehearsal_calls_the_checked_system_upgrade() {
        let voter = AccountId::new([1; 32]);
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![(voter.clone(), MinimumParticipation::get() * 2)],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut externalities =
            sp_io::TestExternalities::new_with_code(b"original-runtime", storage);
        externalities.register_extension(ReadRuntimeVersionExt::new(CandidateVersionReader));
        externalities.execute_with(|| {
            assert!(!RewardRuntimeCallFilter::contains(&RuntimeCall::System(
                frame_system::Call::set_code { code: Vec::new() },
            )));
            let signed = || RuntimeOrigin::signed(voter.clone());
            for (id, code) in [
                (0, b"current-version".as_slice()),
                (1, b"next-runtime".as_slice()),
            ] {
                let start = System::block_number() + 1;
                System::set_block_number(start);
                assert_ok!(UpgradeGovernance::propose(
                    signed(),
                    BlakeTwo256::hash(code)
                ));
                assert_ok!(UpgradeGovernance::vote(
                    signed(),
                    id,
                    true,
                    MinimumParticipation::get()
                ));
                let vote_end = start + VotingPeriod::get();
                System::set_block_number(vote_end);
                <UpgradeGovernance as Hooks<BlockNumber>>::on_initialize(vote_end);
                assert_ok!(UpgradeGovernance::unlock(signed(), id));
                System::set_block_number(System::block_number() + ExecutionDelay::get());
                let payload = BoundedVec::try_from(code.to_vec()).unwrap();
                if id == 0 {
                    assert_noop!(
                        UpgradeGovernance::execute(signed(), id, payload),
                        frame_system::Error::<Runtime>::SpecVersionNeedsToIncrease
                    );
                    assert_eq!(
                        sp_io::storage::get(CODE).as_deref(),
                        Some(b"original-runtime".as_slice())
                    );
                    let expiration = System::block_number() + ExecutionWindow::get();
                    System::set_block_number(expiration);
                    <UpgradeGovernance as Hooks<BlockNumber>>::on_initialize(expiration);
                } else {
                    assert_ok!(UpgradeGovernance::execute(signed(), id, payload));
                    assert_eq!(sp_io::storage::get(CODE).as_deref(), Some(code));
                }
            }
        });
    }
}
