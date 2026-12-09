# Optimism Enclave Light Client (ELC) Specification

## 1. Introduction

This document defines the **Enclave Light Client (ELC)** protocol for tracking the state of an Optimism-based L2 chain in a secure and deterministic manner. Unlike traditional light clients that verify state using block headers and Merkle proofs, this client performs full **execution-based verification** of the L2 chain derivation (replay of L2 chain execution) from L1 data, closely resembling full node behavior while remaining stateless.

An Optimism-based L2 chain may belong to an **interop cluster**: a set of chains that declare one another in a shared *dependency set* and whose states are advanced and agreed upon together. The state of a single chain in such a cluster is not settled on its own, so this client verifies the state transition of the entire cluster and takes the tracked chain's state from the result.

## 2. Overview

This section describes an overview of the Optimism ELC (hereafter referred to as "OP ELC").

The first is the purpose of the OP ELC. When an OP ELC instance is initialized, a specific interop cluster, a specific L2 chain within that cluster, and a specific smart contract (address) deployed on that chain are designated. These parameters remain constant within the OP ELC instance. Based on this configuration, the OP ELC aims to verify whether a given data exists or does not exist in a specified storage slot of the specified smart contract at a particular block height on the designated L2 chain.

Functionally, OP ELC provides two types of verification operations, which together fulfill the stated objective:

- Verification of the storage root of the target smart contract at a given block height (`update_client`)
- Verification of the presence or absence of slot data under the given storage root (`verify_membership`)

The latter one is a simple Merkle proof against the storage root. The former is implemented through the following three-step verification procedure:

1. Verifies the finality of an L1 head via Ethereum’s ***Sync Committee Protocol***
2. Verifies the finality of a cluster state via Optimism’s ***Superchain State Transition***
    - Recursively applies a ***Preimage Oracle*** to the verified L1 head to deterministically reconstruct required L1/L2 data
    - Executes the **superchain state transition** using the reconstructed L1/L2 data up to the target cluster state
3. Verifies the existence of the storage root of a target smart contract in the tracked chain's L2 head, which is committed to by the verified cluster state

### Sync Committee Protocol

The Sync Committee Protocol is a Light Client Protocol used to verify the existence and finality of Ethereum blocks. Its details are beyond the scope of this document.

### Super Root

A **super root** is the commitment to the state of an entire interop cluster at a single point in time. It commits to a timestamp and, for every chain in the cluster's dependency set, to that chain's output root:

```
super_root = hash( version ‖ timestamp ‖ (chain_id ‖ output_root) * N )
```

The leaves are ordered by chain ID. The encoding is a flat concatenation rather than a Merkle tree, so no inclusion proof exists for an individual leaf: a party that needs the output root of one chain must be given the entire preimage and recompute the commitment from it.

The super root is what the cluster proposes to L1, and what the dispute game resolves over. The output root of an individual chain is not settled on L1 by itself.

### Superchain State Transition

The state of a cluster advances through the **superchain state transition**. One transition advances the super root timestamp by exactly one second, and consists of:

1. For each chain in the dependency set, advancing that chain through **L2 chain derivation** up to the new timestamp. A chain whose block time is longer than one second may have no block at that timestamp, in which case its output root is carried over unchanged.
2. **Consolidation** of the resulting blocks. Every cross-chain message executed in them is checked against the logs of the chain that initiated it. A block that executes a message which was never initiated is not canonical; it is replaced by re-executing the block with deposit transactions only, which changes that chain's output root.

Because consolidation can replace a block after it has been derived, the output root produced by a chain's own derivation is not necessarily the one that ends up in the super root. Verifying the output root of a single chain in isolation is therefore insufficient; only the super root reflects the consolidated result.

### L2 Chain Derivation

L2 chain derivation is the process used to obtain a new L2 head.
This process begins with a previously verified L2 block and replays the L2 history up to the target L2 block.
To do so, it starts from a given L1 head and traverses the L1 history backward to reconstruct the necessary L1 data.
From this L1 data, it extracts both L2 deposit transactions and batch data.
Using these L2 inputs, the derivation process re-executes the L2 chain logic to deterministically reconstruct the target L2 head.

To carry out this process, the ability to retrieve preimages for various cryptographic commitments (e.g., hash value) is required.
Examples include:

- Retrieving the previous L1 block header from a given L1 block hash
- Extracting individual contract storage entries from a state root of an L2 block

Such capabilities rely on a **preimage oracle** that provides the necessary preimages on demand.

### Timestamps and L2 Blocks

L2 block timestamps are not chosen freely. Derivation accepts a block only if its timestamp is exactly the one assigned to its block number by the chain's genesis and block time, and it fills the chain with empty blocks if no batch arrives for a slot. Consequently:

- A super root timestamp identifies, for every chain in the cluster, a unique block: the one whose timestamp is the greatest among those not later than it.
- Delayed block production does not create gaps on this grid. It only delays how far the cluster's state can advance.

This is what allows a single super root timestamp to address all chains of a cluster at once.

### Preimage Oracle

"Preimage oracle" is a conceptual component that returns a preimage for a given cryptographic commitment. 

Cryptographic commitments have a property known as the hiding property, which ensures that it is computationally infeasible to derive the preimage from the commitment value alone.
Nevertheless, there are limited ways to realize the functionality of a preimage oracle in practice.
For example, a block header corresponding to a given block hash can be obtained by querying a blockchain node.
Alternatively, if some commitment–preimage pairs are preloaded and stored, the oracle can return the correct preimage for those specific commitments.

In addition, cryptographic commitments also possess the binding property.
This means that, regardless of how the preimage oracle is implemented, its behavior is cryptographically guaranteed to be deterministic --- i.e., a specific commitment corresponds to a unique preimage.

- Online Preimage Oracle
    - A preimage oracle that accepts various types of commitments as input and queries L1/L2 blockchain nodes to retrieve the corresponding preimages.
    - By using this type of oracle to execute the superchain state transition, all commitment–preimage pairs required during the process can be cached in a key-value store.
    - This oracle is used for generating the input data passed to the Enclave Light Client (ELC).
- Offline Preimage Oracle
    - A preimage oracle based on a key-value store, where commitments are used as keys and their corresponding preimages as values.
    - This oracle is constructed from the cache generated by the aforementioned Online Preimage Oracle. By using it, the superchain state transition can be executed again without accessing any blockchain node
    - This type of oracle is used during the verification process of the Enclave Light Client (ELC).

## 3. Architecture

This section describes the basic architecture of the Optimism Enclave Light Client (OP ELC).

### Operations

The OP ELC runs within a Trusted Execution Environment (TEE) via the Light Client Proxy (LCP). It receives inputs through the LCP and performs one of the following five operations:

- `create_client`: Initializes a new OP ELC instance.
- `update_client`: Updates the internal state of an existing OP ELC instance.
- `verify_membership`: Verifies that specified data exists in the target smart contract at a given block height.
- `verify_non_membership`: Verifies that specified data does not exist in the target smart contract at a given block height.
- `submit_misbehaviour`: Freezes an OP ELC instance on proof of the misbehaviour described in section 7.

For all of these operations, the OP ELC first verifies the input. If the verification is successful, it returns a signed response proving the result.

For `create_client` and `update_client`, if and only if verification succeeds, the ELC also writes certain pieces of internal state into the key-value store provided by the LCP.

### Internal State

The internal state of each OP ELC instance is created via `create_client` and updated via `update_client`.

This state consists of two components: `ClientState` and `ConsensusState`.

- **`ClientState`**
    - Created by `create_client`and stored persistently for each OP ELC instance.
    - Most fields in this structure are immutable configuration parameters, such as the identifier of the L1 chain, the identifier of the L2 chain tracked within the cluster, or the address of the target smart contract.
    - It does not name the other chains of the cluster. Which chains a state transition covers is fixed by the leaves of the super root the transition starts from, and the dependency set itself is read from the preimage oracle.
    - Mutable fields include, for example, the latest verified L2 block height.
- **`ConsensusState`**
    - Created by `create_client` and `update_client`, and stored per L2 block height.
    - Contains:
        - The storage root of the target smart contract at the corresponding L2 block of the tracked chain
        - That block's timestamp
        - The super root the cluster agreed on at that height
        - Sync committee data (current and next) used to verify future L1 heads
        (This data enables the client to verify the validity of the L1 head during the next `update_client` operation)

### Heights

The revision height of this client is a **block number of the tracked chain**, and `update_client` only accepts a cluster state whose timestamp is exactly the timestamp of that block.

The superchain state transition advances once per second, while the block time of a chain may be longer, so several consecutive cluster states carry the same block of the tracked chain. Without the restriction those states would collapse onto one height and overwrite one another's `ConsensusState`. With it, a height admits exactly one cluster state: the block fixes the timestamp through the grid described in *Timestamps and L2 Blocks*, and the timestamp fixes the super root through the state transition. The client does not need the chain's genesis or block time to enforce this — it compares the timestamp the state transition produced against the timestamp of the block the super root commits to.

### Inputs

- **`Header`**
    - Used as the input to the `update_client` operation
    - Contains both:
        - The data to be stored in the new `ConsensusState`
        - The proofs required to verify a new L1 head via **the Sync Committee Protocol**
        - The preimages required to verify a new cluster state via **the Superchain State Transition**

## 4. Data Structures

This section outlines the key data structures used in the Optimism Enclave Light Client (ELC).

- `optimism_elc::ClientState`
    - L1 immutable configuration
    - the identifier of the tracked L2 chain
    - latest L2 height
    - flag that specifies whether this client is frozen or not
- `optimism_elc::ConsensusState` (for each L2 height)
    - storage root (of the target smart contract)
    - timestamp (of the tracked chain's block at this height)
    - super root (of the interop cluster)
    - L1 origin
    - sync committee information
- `optimism_elc::Header`
    - newly claimed L1 block information
    - the claimed cluster state transition: the agreed pre-state super root, the claimed post-state super root, the claimed timestamp, and the block number of the tracked chain that timestamp belongs to
    - proof data that support the above claims
        - proof required for sync committee protocol
        - preimages required for the superchain state transition
- `optimism_derivation::MemoryOracleClient`
    - an implementation of the offline preimage oracle

## 5. Functions

This section describes the core functions that make up the Optimism Enclave Light Client (ELC) behavior.

- `optimism_elc::ClientState::check_header_and_update_state`
    - Overview
        - core logic of ELC’s `update_client`
        - verifies a `Header` and stores the storage root in it into  `ConsensusState`
    - Details
        1. `optimism_elc::Header::verify_l1`
            - verifies that the newly claimed L1 head is finalized in L1 using the Ethereum’s sync committee protocol
        2. `optimism_elc::Header::verify_l2`
            - verifies that the agreed pre-state is the super root held by the trusted `ConsensusState`
            - executes the superchain state transition using the offline preimage oracle
                - logic: `optimism_derivation::derivation::run` (≒ `kona_client::interop::run`)
                - oracle: `optimism_derivation::MemoryOracleClient`
            - verifies that the resulting super root is identical to the claimed post-state
            - resolves the L2 head of the tracked chain from the verified super root
            - verifies that the resulting super root's timestamp is that head's timestamp, which is what makes a height identify one cluster state
            - verifies that the claimed block number is that head's number, so the height the client stores is the one the submitter expects
        3. `ethereum_light_client_types::commitment::verify_account_storage`
            - verifies that the storage root of the target smart contract is included in the resolved L2 head’s state trie
        4. `ethereum_light_client_types::time::validate_state_timestamp_within_trusting_period`
            - verifies that the trusted `ConsensusState` has not outlived the trusting period. The L1 timestamp it holds is what is checked, since the cluster state is derived from L1
        5. `ethereum_light_client_types::time::validate_header_timestamp_not_future`
            - verifies that the newly claimed L1 head is not further ahead of the current time than the configured clock drift allows
- `optimism_elc::ClientState::verify_membership`
    - verifies that a state (e.g. IBC packet) exists in the verified storage trie (`ConsensusState::storage_root`)
- `optimism_elc::ClientState::verify_non_membership`
    - verify that a state (e.g. IBC packet) does NOT exist in the verified storage trie (`ConsensusState::storage_root`)
- `optimism_preimage_maker::derivation`
    - performs the superchain state transition from the already verified cluster state to the newly claimed one using the online preimage oracle
    - caches all commitment-preimage pairs required during the transition

    > Note: `optimism_preimage_maker` is not part of the enclave light client itself, but is a reference implementation to prepare inputs. It performs the superchain state transition starting from the given cluster state up to the target one, populating the required preimage oracle by querying the L1/L2 nodes and caching the results.

## 6. Security Assumptions

This section outlines the security assumptions under which the Optimism Enclave Light Client (ELC) is designed to operate. These assumptions are necessary to ensure the correctness and finality of the data verified by the ELC.

### L1 Assumptions

- For each block height, there is a **unique finalized L1 block** that cannot be reverted.
- The **Sync Committee protocol** is correctly implemented and secure, allowing light clients to verify the existence and finality of any L1 block.

### L2 Assumptions

- The system assumes the **at least one honest validator** property: any invalid proposal will eventually be rejected via the dispute game (fault proof mechanism). For an interop cluster, proposals and the dispute game are over **super roots**.
- All valid cluster state updates are **eventually reflected on L1** through a canonical proposal process.

### Interop Cluster Assumptions

- The **dependency set is constant** over the range of states a client instance verifies. The client does not pin it: the chains covered come from the super root it starts from, and the set's own parameters are read from the preimage oracle, which for a registered cluster means the superchain registry the enclave was built with.
- The tracked chain cannot advance on its own: a new cluster state exists only once **every** chain in the dependency set has reached the corresponding timestamp. A chain halting therefore halts updates of this client, even if the tracked chain itself is healthy.

### Preimage Oracle / Cryptographic Commitment Assumptions

- **Hiding Property**:
    - It is computationally infeasible to recover a preimage from a cryptographic commitment.

- **Binding Property**:
    - Each commitment corresponds to a **unique** preimage.
    - This ensures that the behavior of the preimage oracle is deterministic, regardless of how it is implemented (e.g., online vs. offline oracle).

### LC Security under These Assumptions above

- The Optimism ELC
    - uses the **Sync Committee protocol** to verify the finality of the L1 head.
    - performs the superchain state transition using the (offline)preimage oracle starting from the verified L1 head.
- Due to the uniqueness of the behavior of the preimage oracle, the super root obtained by the superchain state transition is correct and unique.
- Because valid cluster states are guaranteed to be reflected on L1, the derived super root is canonically correct.
- The L2 head from which the storage root is read is the one committed to by that super root, so it reflects the consolidated state of the tracked chain.

## 7. Misbehaviour Detection

Among the Security Assumptions described above, the OP ELC can detect occurrences of misbehaviour that violate the assumptions related to either L1 or L2, using the procedures outlined below.

### Misbehaviour Detection for L1 Assumptions

If a Sync Committee acts in violation of the Sync Committee Protocol, the OP ELC will be unable to correctly verify the provided L1 head. Such misbehaviour is defined and the detection procedure is described in the following document. The OP ELC can detect it using the same method:

[https://github.com/datachainlab/ethereum-light-client-rs/blob/v0.1.0/README.md#misbehaviour-detection](https://github.com/datachainlab/ethereum-light-client-rs/blob/v0.1.0/README.md#misbehaviour-detection)

### Misbehaviour Detection for L2 Assumptions

In this section, we assume that the L1 assumptions hold --- that is, the OP ELC is provided with a finalized L1 head --- and we describe scenarios in which misbehaviour related to the L2 assumptions can occur, as well as how such misbehaviour can be handled.

The cluster state, derived from the L1 head via the superchain state transition, is cryptographically unique. The OP ELC also derives it from the L1 head using the same transition. Therefore, a conflicting cluster state can only be reflected on L1 in the case where an invalid proposal --- one that is inconsistent with the L1 data (e.g., deposit or batch data) bound to the L1 head --- remains unchallenged until the end of the challenge period. We refer to this type of misbehaviour as `NoHonestValidatorMisbehaviour`.

`NoHonestValidatorMisbehaviour` can be detected if the OP ELC instance possesses a `ConsensusState` containing a super root, along with a conflicting proposal and the necessary proofs to trace from the state of the former to that of the latter.

Two properties of the super root shape the procedure. First, a proposal commits to the whole cluster, so the comparison starts between super roots and descends to the output root of the tracked chain only after the two states are known to be at comparable points in time. Second, since the super root is not a Merkle tree, both super roots must be opened in full rather than proven leaf by leaf.

The pseudocode for this detection is as follows.

```rust
// This function returns true if a misbehaviour is detected
fn check_misbehaviour(
    agreed_l1_origin_hash: H256,
    agreed_super_root: H256,
    tracked_chain_id: ChainId,
    dispute_game_address: H160,
    oracle: &PreimageOracle,
) -> bool {
    // agreed L1Origin + cluster state
    let agreed_l1_origin = oracle.get_block_by_hash(agreed_l1_origin_hash);
    let agreed = oracle.get_super_root(agreed_super_root);

    // fields of the target dispute game
    let dispute_game_root = oracle.get_storage_root(agreed_l1_origin.state_root, dispute_game_address);
    let dispute_l1_head_hash = oracle.get_storage_entry(dispute_game_root, L1_HEAD_SLOT);
    let dispute_l1_head = oracle.get_block_by_hash(dispute_l1_head_hash);
    let dispute_status = oracle.get_storage_entry(dispute_game_root, STATUS_SLOT);
    let dispute_root_claim = oracle.get_storage_entry(dispute_game_root, ROOT_CLAIM_SLOT);
    let disputed = oracle.get_super_root(dispute_root_claim);

    // prerequisites
    if dispute_l1_head.slot >= agreed_l1_origin.slot {
        return false;
    }
    if dispute_status != DEFENDER_WINS {
        return false;
    }

    // MISBEHAVIOUR1: The target proposal claims a future (non-existent) cluster state
    if disputed.timestamp > agreed.timestamp {
        return true;
    }

    // MISBEHAVIOUR2: The target proposal claims an inconsistent output root for the tracked chain
    let agreed_l2_block = oracle.get_block_from_output_root(agreed.output_root(tracked_chain_id));
    let contradict_l2_block = oracle.get_block_at_timestamp(agreed_l2_block, disputed.timestamp);
    return calc_output_root(contradict_l2_block) != disputed.output_root(tracked_chain_id);
}
```

`get_block_at_timestamp` walks back from the agreed block to the block the disputed state commits to, which is the latest block of the tracked chain that is not later than `disputed.timestamp`. Each step is checked against the parent hash and block number of the block that follows it, so the traversal cannot leave the chain that the agreed cluster state commits to.
