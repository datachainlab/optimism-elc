use crate::errors::Error;
use alloc::sync::Arc;
use alloc::vec::Vec;
use alloy_consensus::Sealed;
use alloy_op_evm::post_exec::PostExecEvmFactoryAdapter;
use alloy_primitives::B256;
use alloy_rlp::Decodable;
use core::fmt::Debug;
use kona_client::fpvm_evm::FpvmOpEvmFactory;
use kona_client::interop::util::fetch_output_block_hash;
use kona_derive::EthereumDataSource;
use kona_driver::Driver;
use kona_executor::TrieDBProvider;
use kona_genesis::{L1ChainConfig, RollupConfig};
use kona_interop::{DependencySet, SuperRoot};
use kona_preimage::{CommsClient, PreimageKey};
use kona_proof::executor::KonaExecutor;
use kona_proof::l1::{OracleBlobProvider, OracleL1ChainProvider, OraclePipeline};
use kona_proof::l2::OracleL2ChainProvider;
use kona_proof::sync::new_oracle_pipeline_cursor;
use kona_proof::FlushableCache;
use kona_proof_interop::boot::{DEPENDENCY_SET_KEY, L1_CONFIG_KEY, L2_ROLLUP_CONFIG_KEY};
use kona_proof_interop::{
    BootInfo, HintType, OptimisticBlock, OracleInteropProvider, PreState, SuperchainConsolidator,
    TRANSITION_STATE_MAX_STEPS,
};
use kona_registry::{HashMap, DEPENDENCY_SETS, L1_CONFIGS, ROLLUP_CONFIGS};
use serde::{Deserialize, Serialize};

/// The interop counterpart of [`crate::derivation::Derivation`].
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InteropDerivation {
    pub l1_head_hash: B256,
    pub agreed_pre_state: B256,
    pub claimed_post_state: B256,
    pub claimed_l2_timestamp: u64,
}

#[derive(Clone, Debug)]
pub struct InteropVerifyResult {
    pub super_root: SuperRoot,
    pub target_header: alloy_consensus::Header,
    /// [None] when the target chain produced no block over the proven range.
    pub target_l1_origin: Option<u64>,
}

struct SubTransition {
    chain_id: u64,
    optimistic_block: OptimisticBlock,
    l1_origin: Option<u64>,
}

impl InteropDerivation {
    pub fn new(
        l1_head_hash: B256,
        agreed_pre_state: B256,
        claimed_post_state: B256,
        claimed_l2_timestamp: u64,
    ) -> Self {
        Self {
            l1_head_hash,
            agreed_pre_state,
            claimed_post_state,
            claimed_l2_timestamp,
        }
    }

    pub fn verify<C: Comms>(
        &self,
        target_chain_id: u64,
        oracle: C,
    ) -> Result<InteropVerifyResult, Error> {
        kona_proof::block_on(self.run(target_chain_id, oracle))
    }

    /// [`Self::run_transitions`] plus the tracked chain's head.
    ///
    /// The preimage maker awaits this directly; [`Self::verify`] is for the no-std light client.
    pub async fn run<C: Comms>(
        &self,
        target_chain_id: u64,
        oracle: C,
    ) -> Result<InteropVerifyResult, Error> {
        let (super_root, target_l1_origin) = self
            .run_transitions(target_chain_id, oracle.clone())
            .await?;
        let target_header = resolve_target_header(oracle, &super_root, target_chain_id).await?;
        Ok(InteropVerifyResult {
            super_root,
            target_header,
            target_l1_origin,
        })
    }

    /// Advance the superchain state transition from the agreed pre-state to the claimed timestamp.
    ///
    /// Split out from [`Self::run`] for the preimage maker: the kona host resolves output root
    /// lookups against one super root timestamp per run, so the head lookup that follows the
    /// last transition has to be collected separately.
    pub async fn run_transitions<C: Comms>(
        &self,
        target_chain_id: u64,
        oracle: C,
    ) -> Result<(SuperRoot, Option<u64>), Error> {
        let oracle_for_preimage = oracle.clone();
        let oracle = Arc::new(oracle);

        let agreed_pre_state = read_pre_state(oracle.as_ref(), self.agreed_pre_state).await?;
        if agreed_pre_state.timestamp() >= self.claimed_l2_timestamp {
            return Err(Error::UnexpectedClaimedTimestamp(
                agreed_pre_state.timestamp(),
                self.claimed_l2_timestamp,
            ));
        }

        let chain_ids = chain_ids(&agreed_pre_state);
        if !chain_ids.contains(&target_chain_id) {
            return Err(Error::MissingTargetChain(target_chain_id));
        }
        let rollup_configs = load_rollup_configs(oracle.as_ref(), &chain_ids).await?;
        let dependency_set = load_dependency_set(oracle.as_ref(), &chain_ids).await?;
        let l1_config = load_l1_config(oracle.as_ref(), &rollup_configs).await?;

        let mut boot = BootInfo {
            l1_head: self.l1_head_hash,
            agreed_pre_state_commitment: self.agreed_pre_state,
            agreed_pre_state,
            claimed_post_state: self.claimed_post_state,
            claimed_l2_timestamp: self.claimed_l2_timestamp,
            rollup_configs,
            dependency_set,
            l1_config,
        };

        let evm_factory = PostExecEvmFactoryAdapter::new(FpvmOpEvmFactory::new(
            oracle_for_preimage.clone(),
            oracle_for_preimage,
        ));

        let mut target_l1_origin = None;
        while boot.agreed_pre_state.timestamp() < self.claimed_l2_timestamp {
            for _ in 0..chain_ids.len() {
                let sub = sub_transition(oracle.clone(), &boot, evm_factory.clone()).await?;
                if sub.chain_id == target_chain_id && sub.l1_origin.is_some() {
                    target_l1_origin = sub.l1_origin;
                }
                boot.agreed_pre_state = boot
                    .agreed_pre_state
                    .transition(Some(sub.optimistic_block))
                    .ok_or(Error::StateTransitionFailed)?;
            }

            saturate_steps(&mut boot.agreed_pre_state)?;
            consolidate(oracle.clone(), &mut boot, evm_factory.clone()).await?;

            boot.agreed_pre_state = boot
                .agreed_pre_state
                .transition(None)
                .ok_or(Error::StateTransitionFailed)?;
        }

        let post_state_commitment = boot.agreed_pre_state.hash();
        if post_state_commitment != self.claimed_post_state {
            return Err(Error::InvalidClaim(
                post_state_commitment,
                self.claimed_post_state,
            ));
        }

        let PreState::SuperRoot(super_root) = boot.agreed_pre_state else {
            return Err(Error::StateTransitionFailed);
        };

        Ok((super_root, target_l1_origin))
    }
}

async fn sub_transition<C: Comms>(
    oracle: Arc<C>,
    boot: &BootInfo,
    evm_factory: EvmFactory<C>,
) -> Result<SubTransition, Error> {
    let active_output_root = boot
        .agreed_pre_state
        .active_l2_output_root()
        .ok_or(Error::StateTransitionFailed)?;
    let agreed_l2_output_root = active_output_root.output_root;
    let chain_id = active_output_root.chain_id;

    let safe_head_hash =
        fetch_output_block_hash(oracle.as_ref(), agreed_l2_output_root, chain_id).await?;

    let rollup_config = boot
        .rollup_config(chain_id)
        .map(Arc::new)
        .ok_or(Error::MissingRollupConfig(chain_id))?;
    let l1_config = boot.active_l1_config();

    let mut l1_provider = OracleL1ChainProvider::new(boot.l1_head, oracle.clone());
    let mut l2_provider =
        OracleL2ChainProvider::new(safe_head_hash, rollup_config.clone(), oracle.clone());
    l2_provider.set_chain_id(Some(chain_id));
    let beacon = OracleBlobProvider::new(oracle.clone());

    let safe_head = l2_provider
        .header_by_hash(safe_head_hash)
        .map(|header| Sealed::new_unchecked(header, safe_head_hash))?;
    let disputed_l2_block_number = safe_head.number + 1;

    if safe_head.timestamp + rollup_config.block_time > boot.agreed_pre_state.timestamp() + 1 {
        return Ok(SubTransition {
            chain_id,
            optimistic_block: OptimisticBlock::new(safe_head.hash(), agreed_l2_output_root),
            l1_origin: None,
        });
    }

    let cursor = new_oracle_pipeline_cursor(
        rollup_config.as_ref(),
        safe_head,
        agreed_l2_output_root,
        &mut l1_provider,
        &mut l2_provider,
    )
    .await?;
    l2_provider.set_cursor(cursor.clone());

    let da_provider =
        EthereumDataSource::new_from_parts(l1_provider.clone(), beacon, &rollup_config);
    let pipeline = OraclePipeline::new(
        rollup_config.clone(),
        l1_config.into(),
        cursor.clone(),
        oracle.clone(),
        da_provider,
        l1_provider.clone(),
        l2_provider.clone(),
        Some(Arc::new(boot.dependency_set.clone())),
    )
    .await?;
    let executor = KonaExecutor::new(
        rollup_config.as_ref(),
        l2_provider.clone(),
        l2_provider,
        evm_factory,
        alloy_op_evm::block::OpAlloyReceiptBuilder::default(),
        None,
    );
    let mut driver = Driver::new(cursor, executor, pipeline);

    let (safe_head, output_root) = driver
        .advance_to_target(rollup_config.as_ref(), Some(disputed_l2_block_number))
        .await?;
    if safe_head.block_info.number < disputed_l2_block_number {
        return Err(Error::ExhaustedL1DataSource(
            chain_id,
            disputed_l2_block_number,
        ));
    }

    let l1_origin = driver.cursor.read().l2_safe_head().l1_origin.number;
    Ok(SubTransition {
        chain_id,
        optimistic_block: OptimisticBlock::new(safe_head.block_info.hash, output_root),
        l1_origin: Some(l1_origin),
    })
}

/// [`fetch_target_header`] for a caller that only wants that lookup.
///
/// The preimage maker drives the host one super root step at a time, and this lookup belongs
/// to the step after the last one, so it has to be collected on its own.
pub async fn resolve_target_header<C: Comms>(
    oracle: C,
    super_root: &SuperRoot,
    target_chain_id: u64,
) -> Result<alloy_consensus::Header, Error> {
    let oracle = Arc::new(oracle);
    let chain_ids = super_root
        .output_roots
        .iter()
        .map(|r| r.chain_id)
        .collect::<Vec<_>>();
    let rollup_configs = load_rollup_configs(oracle.as_ref(), &chain_ids).await?;
    fetch_target_header(oracle, &rollup_configs, super_root, target_chain_id).await
}

async fn fetch_target_header<C: Comms>(
    oracle: Arc<C>,
    rollup_configs: &HashMap<u64, RollupConfig>,
    super_root: &SuperRoot,
    target_chain_id: u64,
) -> Result<alloy_consensus::Header, Error> {
    let output_root = super_root
        .output_roots
        .iter()
        .find(|r| r.chain_id == target_chain_id)
        .ok_or(Error::MissingTargetChain(target_chain_id))?
        .output_root;
    let block_hash = fetch_output_block_hash(oracle.as_ref(), output_root, target_chain_id).await?;

    let rollup_config = rollup_configs
        .get(&target_chain_id)
        .cloned()
        .ok_or(Error::MissingRollupConfig(target_chain_id))?;
    let mut provider = OracleL2ChainProvider::new(block_hash, Arc::new(rollup_config), oracle);
    provider.set_chain_id(Some(target_chain_id));
    Ok(provider.header_by_hash(block_hash)?)
}

async fn consolidate<C: Comms>(
    oracle: Arc<C>,
    boot: &mut BootInfo,
    evm_factory: EvmFactory<C>,
) -> Result<(), Error> {
    let PreState::TransitionState(transition_state) = &boot.agreed_pre_state else {
        return Err(Error::StateTransitionFailed);
    };

    let mut headers = HashMap::default();
    let mut l2_providers = HashMap::default();
    for (cross_safe_output, optimistic_block) in transition_state
        .pre_state
        .output_roots
        .iter()
        .zip(transition_state.pending_progress.iter())
    {
        let chain_id = cross_safe_output.chain_id;
        let cross_safe_head_hash =
            fetch_output_block_hash(oracle.as_ref(), cross_safe_output.output_root, chain_id)
                .await?;
        let rollup_config = boot
            .rollup_config(chain_id)
            .ok_or(Error::MissingRollupConfig(chain_id))?;

        let mut local_provider = OracleL2ChainProvider::new(
            cross_safe_head_hash,
            Arc::new(rollup_config),
            oracle.clone(),
        );
        local_provider.set_chain_id(Some(chain_id));

        HintType::L2BlockData
            .with_data(&[
                cross_safe_head_hash.as_slice(),
                optimistic_block.block_hash.as_slice(),
                chain_id.to_be_bytes().as_slice(),
            ])
            .send(oracle.as_ref())
            .await?;

        let header = local_provider.header_by_hash(optimistic_block.block_hash)?;
        headers.insert(chain_id, header.seal(optimistic_block.block_hash));
        l2_providers.insert(chain_id, local_provider);
    }

    let global_provider = OracleInteropProvider::new(oracle, boot.clone(), headers);
    SuperchainConsolidator::new(boot, global_provider, l2_providers, evm_factory)
        .consolidate()
        .await
        .map_err(Error::ConsolidationError)
}

/// Collapse the bisection padding of a saturated transition state.
fn saturate_steps(pre_state: &mut PreState) -> Result<(), Error> {
    let PreState::TransitionState(transition_state) = pre_state else {
        return Err(Error::StateTransitionFailed);
    };
    if transition_state.pending_progress.len() != transition_state.pre_state.output_roots.len() {
        return Err(Error::StateTransitionFailed);
    }
    transition_state.step = TRANSITION_STATE_MAX_STEPS;
    Ok(())
}

fn chain_ids(pre_state: &PreState) -> Vec<u64> {
    match pre_state {
        PreState::SuperRoot(super_root) => {
            super_root.output_roots.iter().map(|r| r.chain_id).collect()
        }
        PreState::TransitionState(transition_state) => transition_state
            .pre_state
            .output_roots
            .iter()
            .map(|r| r.chain_id)
            .collect(),
    }
}

async fn read_pre_state<C: Comms>(oracle: &C, agreed_pre_state: B256) -> Result<PreState, Error> {
    HintType::AgreedPreState
        .with_data(&[agreed_pre_state.as_ref()])
        .send(oracle)
        .await?;
    let raw = oracle
        .get(PreimageKey::new_keccak256(*agreed_pre_state))
        .await
        .map_err(|e| Error::UnexpectedPreimageKey {
            source: e,
            key: agreed_pre_state.0,
        })?;
    PreState::decode(&mut raw.as_slice()).map_err(Error::RlpError)
}

async fn load_rollup_configs<C: Comms>(
    oracle: &C,
    chain_ids: &[u64],
) -> Result<HashMap<u64, RollupConfig>, Error> {
    if chain_ids.iter().all(|id| ROLLUP_CONFIGS.contains_key(id)) {
        return Ok(chain_ids
            .iter()
            .map(|id| (*id, ROLLUP_CONFIGS[id].clone()))
            .collect());
    }
    // for devnet only
    let key = PreimageKey::new_local(L2_ROLLUP_CONFIG_KEY.to());
    let ser_cfg = oracle
        .get(key)
        .await
        .map_err(|e| Error::UnexpectedPreimageKey {
            source: e,
            key: key.key_value().to_be_bytes(),
        })?;
    serde_json::from_slice(&ser_cfg).map_err(Error::SerdeError)
}

async fn load_dependency_set<C: Comms>(
    oracle: &C,
    chain_ids: &[u64],
) -> Result<DependencySet, Error> {
    if let Some(ds) = chain_ids.first().and_then(|id| DEPENDENCY_SETS.get(id)) {
        return Ok(ds.clone());
    }
    // for devnet only
    let key = PreimageKey::new_local(DEPENDENCY_SET_KEY.to());
    let ser_cfg = oracle
        .get(key)
        .await
        .map_err(|e| Error::UnexpectedPreimageKey {
            source: e,
            key: key.key_value().to_be_bytes(),
        })?;
    serde_json::from_slice(&ser_cfg).map_err(Error::SerdeError)
}

async fn load_l1_config<C: Comms>(
    oracle: &C,
    rollup_configs: &HashMap<u64, RollupConfig>,
) -> Result<L1ChainConfig, Error> {
    let mut l1_chain_ids = rollup_configs.values().map(|cfg| cfg.l1_chain_id);
    let l1_chain_id = l1_chain_ids.next().ok_or(Error::StateTransitionFailed)?;
    if l1_chain_ids.any(|id| id != l1_chain_id) {
        return Err(Error::InconsistentL1ChainId);
    }

    if let Some(config) = L1_CONFIGS.get(&l1_chain_id) {
        return Ok(config.clone());
    }
    // for devnet only
    let key = PreimageKey::new_local(L1_CONFIG_KEY.to());
    let ser_cfg = oracle
        .get(key)
        .await
        .map_err(|e| Error::UnexpectedPreimageKey {
            source: e,
            key: key.key_value().to_be_bytes(),
        })?;
    serde_json::from_slice(&ser_cfg).map_err(Error::SerdeError)
}

/// The oracle and hint writer the derivation talks to. The light client passes an in-memory
/// store whose hints are dropped; the preimage maker passes an online backend that serves them.
pub trait Comms: CommsClient + FlushableCache + Send + Sync + Debug + Clone + 'static {}
impl<T: CommsClient + FlushableCache + Send + Sync + Debug + Clone + 'static> Comms for T {}

type EvmFactory<C> = PostExecEvmFactoryAdapter<FpvmOpEvmFactory<C, C>>;
