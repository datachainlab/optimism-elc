#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct L1Config {
    #[prost(bytes = "vec", tag = "1")]
    pub genesis_validators_root: ::prost::alloc::vec::Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub min_sync_committee_participants: u64,
    #[prost(uint64, tag = "3")]
    pub genesis_time: u64,
    #[prost(message, optional, tag = "4")]
    pub fork_parameters: ::core::option::Option<
        ::ethereum_light_client_proto::ibc::lightclients::ethereum::v1::ForkParameters,
    >,
    #[prost(uint64, tag = "5")]
    pub seconds_per_slot: u64,
    #[prost(uint64, tag = "6")]
    pub slots_per_epoch: u64,
    #[prost(uint64, tag = "7")]
    pub epochs_per_sync_committee_period: u64,
    #[prost(message, optional, tag = "8")]
    pub trust_level: ::core::option::Option<
        ::ethereum_light_client_proto::ibc::lightclients::ethereum::v1::Fraction,
    >,
    #[prost(message, optional, tag = "9")]
    pub trusting_period: ::core::option::Option<
        super::super::super::super::google::protobuf::Duration,
    >,
    #[prost(message, optional, tag = "10")]
    pub max_clock_drift: ::core::option::Option<
        super::super::super::super::google::protobuf::Duration,
    >,
}
#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct FaultDisputeGameConfig {
    #[prost(bytes = "vec", tag = "1")]
    pub dispute_game_factory_address: ::prost::alloc::vec::Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub dispute_game_factory_target_storage_slot: u32,
    #[prost(uint32, tag = "3")]
    pub fault_dispute_game_status_slot: u32,
    #[prost(uint32, tag = "4")]
    pub fault_dispute_game_status_slot_offset: u32,
    #[prost(uint32, tag = "5")]
    pub fault_dispute_game_created_at_slot_offset: u32,
    #[prost(uint32, tag = "6")]
    pub status_defender_win: u32,
}
#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ClientState {
    #[prost(uint64, tag = "1")]
    pub chain_id: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub ibc_store_address: ::prost::alloc::vec::Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub ibc_commitments_slot: ::prost::alloc::vec::Vec<u8>,
    #[prost(message, optional, tag = "4")]
    pub latest_height: ::core::option::Option<
        ::ibc_proto::ibc::core::client::v1::Height,
    >,
    #[prost(bool, tag = "5")]
    pub frozen: bool,
    #[prost(message, optional, tag = "6")]
    pub l1_config: ::core::option::Option<L1Config>,
    #[prost(message, optional, tag = "7")]
    pub fault_dispute_game_config: ::core::option::Option<FaultDisputeGameConfig>,
}
#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct L1Header {
    #[prost(message, optional, tag = "1")]
    pub trusted_sync_committee: ::core::option::Option<
        ::ethereum_light_client_proto::ibc::lightclients::ethereum::v1::TrustedSyncCommittee,
    >,
    #[prost(message, optional, tag = "2")]
    pub consensus_update: ::core::option::Option<
        ::ethereum_light_client_proto::ibc::lightclients::ethereum::v1::ConsensusUpdate,
    >,
    #[prost(message, optional, tag = "3")]
    pub execution_update: ::core::option::Option<
        ::ethereum_light_client_proto::ibc::lightclients::ethereum::v1::ExecutionUpdate,
    >,
}
#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Derivation {
    /// The super root the transition starts from. Must equal ConsensusState.super_root at
    /// the trusted height.
    #[prost(bytes = "vec", tag = "1")]
    pub agreed_pre_state: ::prost::alloc::vec::Vec<u8>,
    /// The super root the transition is claimed to reach.
    #[prost(bytes = "vec", tag = "2")]
    pub claimed_post_state: ::prost::alloc::vec::Vec<u8>,
    /// The timestamp claimed_post_state is taken at. The transition advances one second at a
    /// time until it reaches this, and it must be the timestamp of a block of the chain
    /// identified by ClientState.chain_id.
    #[prost(uint64, tag = "3")]
    pub claimed_l2_timestamp: u64,
    /// That block's number, which is the height this header updates the client to. It is not
    /// an input to the transition; it is checked against the block the transition reached.
    #[prost(uint64, tag = "4")]
    pub claimed_l2_block_number: u64,
}
#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Header {
    #[prost(message, optional, tag = "1")]
    pub trusted_height: ::core::option::Option<
        ::ibc_proto::ibc::core::client::v1::Height,
    >,
    #[prost(message, optional, tag = "2")]
    pub account_update: ::core::option::Option<
        ::ethereum_light_client_proto::ibc::lightclients::ethereum::v1::AccountUpdate,
    >,
    /// derivation and preimage must be generated using rollup_config in ClientState.
    #[prost(message, optional, tag = "3")]
    pub derivation: ::core::option::Option<Derivation>,
    #[prost(bytes = "vec", tag = "4")]
    pub preimages: ::prost::alloc::vec::Vec<u8>,
    #[prost(message, repeated, tag = "5")]
    pub trusted_to_deterministic: ::prost::alloc::vec::Vec<L1Header>,
    #[prost(message, repeated, tag = "6")]
    pub deterministic_to_latest: ::prost::alloc::vec::Vec<L1Header>,
}
#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConsensusState {
    #[prost(bytes = "vec", tag = "1")]
    pub storage_root: ::prost::alloc::vec::Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub timestamp: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub super_root: ::prost::alloc::vec::Vec<u8>,
    #[prost(uint64, tag = "4")]
    pub l1_slot: u64,
    #[prost(bytes = "vec", tag = "5")]
    pub l1_current_sync_committee: ::prost::alloc::vec::Vec<u8>,
    #[prost(bytes = "vec", tag = "6")]
    pub l1_next_sync_committee: ::prost::alloc::vec::Vec<u8>,
    #[prost(uint64, tag = "7")]
    pub l1_timestamp: u64,
    #[prost(uint64, tag = "8")]
    pub l1_origin: u64,
}
#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct FaultDisputeGameProof {
    #[prost(bytes = "vec", tag = "1")]
    pub state_root: ::prost::alloc::vec::Vec<u8>,
    #[prost(message, optional, tag = "3")]
    pub dispute_game_factory_account: ::core::option::Option<
        ::ethereum_light_client_proto::ibc::lightclients::ethereum::v1::AccountUpdate,
    >,
    #[prost(bytes = "vec", tag = "4")]
    pub dispute_game_factory_game_id_proof: ::prost::alloc::vec::Vec<u8>,
    #[prost(message, optional, tag = "5")]
    pub fault_dispute_game_account: ::core::option::Option<
        ::ethereum_light_client_proto::ibc::lightclients::ethereum::v1::AccountUpdate,
    >,
    #[prost(bytes = "vec", tag = "6")]
    pub fault_dispute_game_game_status_proof: ::prost::alloc::vec::Vec<u8>,
    #[prost(uint64, tag = "7")]
    pub fault_dispute_game_source_game_type: u64,
}
#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Misbehaviour {
    #[prost(string, tag = "1")]
    pub client_id: ::prost::alloc::string::String,
    #[prost(message, optional, tag = "2")]
    pub trusted_height: ::core::option::Option<
        ::ibc_proto::ibc::core::client::v1::Height,
    >,
    /// The resolved game's extraData, which is the encoded SuperRootProof its rootClaim
    /// commits to:
    ///    version(1) || timestamp(8) || (chainId(32) || outputRoot(32))*n
    /// The l2SequenceNumber is its timestamp and this chain's output root is the entry
    /// matching ClientState.chain_id. SuperFaultDisputeGame.initialize enforces
    /// keccak256(extraData) == rootClaim, and the game UUID is derived from both, so a
    /// storage proof against DisputeGameFactory pins this preimage to the game.
    #[prost(bytes = "vec", tag = "3")]
    pub super_root_proof: ::prost::alloc::vec::Vec<u8>,
    #[prost(message, optional, tag = "4")]
    pub fault_dispute_game_proof: ::core::option::Option<FaultDisputeGameProof>,
    #[prost(message, optional, tag = "5")]
    pub latest_l1_header: ::core::option::Option<L1Header>,
    /// Only for past game
    #[prost(message, optional, tag = "6")]
    pub first_l2_to_l1_message_passer_account: ::core::option::Option<
        ::ethereum_light_client_proto::ibc::lightclients::ethereum::v1::AccountUpdate,
    >,
    #[prost(message, optional, tag = "7")]
    pub last_l2_to_l1_message_passer_account: ::core::option::Option<
        ::ethereum_light_client_proto::ibc::lightclients::ethereum::v1::AccountUpdate,
    >,
    #[prost(bytes = "vec", repeated, tag = "8")]
    pub l2_header_history: ::prost::alloc::vec::Vec<::prost::alloc::vec::Vec<u8>>,
    /// Only for future game
    /// L1 block which the resolved FaultDisputeGameFactory.create(gameType, rootClaim, extraData) is called at
    #[prost(message, optional, tag = "9")]
    pub submitted_l1_proof: ::core::option::Option<FaultDisputeGameProof>,
    #[prost(bytes = "vec", repeated, tag = "10")]
    pub l1_header_history: ::prost::alloc::vec::Vec<::prost::alloc::vec::Vec<u8>>,
    /// Only for past game
    /// The preimage of ConsensusState.super_root, encoded like super_root_proof.
    #[prost(bytes = "vec", tag = "11")]
    pub trusted_super_root_proof: ::prost::alloc::vec::Vec<u8>,
}
#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct FinalizedHeaderMisbehaviour {
    #[prost(string, tag = "1")]
    pub client_id: ::prost::alloc::string::String,
    #[prost(message, optional, tag = "2")]
    pub trusted_sync_committee: ::core::option::Option<
        ::ethereum_light_client_proto::ibc::lightclients::ethereum::v1::TrustedSyncCommittee,
    >,
    #[prost(message, optional, tag = "3")]
    pub consensus_update_1: ::core::option::Option<
        ::ethereum_light_client_proto::ibc::lightclients::ethereum::v1::ConsensusUpdate,
    >,
    #[prost(message, optional, tag = "4")]
    pub consensus_update_2: ::core::option::Option<
        ::ethereum_light_client_proto::ibc::lightclients::ethereum::v1::ConsensusUpdate,
    >,
}
#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct NextSyncCommitteeMisbehaviour {
    #[prost(string, tag = "1")]
    pub client_id: ::prost::alloc::string::String,
    #[prost(message, optional, tag = "2")]
    pub trusted_sync_committee: ::core::option::Option<
        ::ethereum_light_client_proto::ibc::lightclients::ethereum::v1::TrustedSyncCommittee,
    >,
    #[prost(message, optional, tag = "3")]
    pub consensus_update_1: ::core::option::Option<
        ::ethereum_light_client_proto::ibc::lightclients::ethereum::v1::ConsensusUpdate,
    >,
    #[prost(message, optional, tag = "4")]
    pub consensus_update_2: ::core::option::Option<
        ::ethereum_light_client_proto::ibc::lightclients::ethereum::v1::ConsensusUpdate,
    >,
}
