/*
 * Copyright 2026 Consensys Incorporated.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */
package tech.pegasys.web3signer.core.service.http.handlers.signing.eth2;

import tech.pegasys.teku.infrastructure.bytes.Bytes4;
import tech.pegasys.teku.infrastructure.ssz.primitive.SszUInt64;
import tech.pegasys.teku.infrastructure.unsigned.UInt64;
import tech.pegasys.teku.spec.Spec;
import tech.pegasys.teku.spec.SpecMilestone;
import tech.pegasys.teku.spec.SpecVersion;
import tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader;
import tech.pegasys.teku.spec.datastructures.state.Checkpoint;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.altair.ContributionAndProof;
import tech.pegasys.web3signer.enclave.protocol.Containers;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.ObjectRoot;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignPayload;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.SignType;

import org.apache.tuweni.bytes.Bytes;

/**
 * Maps an eth2 signing request to the typed request an enclave key signs. The enclave recomputes
 * the signing root from it, so the objects and fork versions match what Teku signs for the handler.
 */
public class EnclaveSignRequestMapper {
  private static final byte[] ZERO_ROOT = new byte[32];

  private final Spec spec;

  public EnclaveSignRequestMapper(final Spec spec) {
    this.spec = spec;
  }

  /**
   * The typed request for a body whose signing root the handler has already computed and checked.
   */
  public SignRequest map(
      final Eth2SigningRequestBody body, final Bytes pubKey, final Bytes signingRoot) {
    final ForkInfo forkInfo = body.forkInfo();
    final Mapped mapped = mapBody(body, forkInfo);
    // a genesis domain request may have no fork info, and the enclave ignores its root
    final byte[] genesisValidatorsRoot =
        mapped.payload instanceof ObjectRoot objectRoot && objectRoot.type().genesisDomain()
            ? ZERO_ROOT
            : forkInfo.getGenesisValidatorsRoot().toArray();
    return new SignRequest(
        pubKey.toArray(),
        mapped.forkVersion.getWrappedBytes().toArray(),
        genesisValidatorsRoot,
        mapped.payload,
        signingRoot.toArray());
  }

  @SuppressWarnings("deprecation")
  private Mapped mapBody(final Eth2SigningRequestBody body, final ForkInfo forkInfo) {
    return switch (body.type()) {
      case BLOCK -> {
        final var header = BeaconBlockHeader.fromBlock(body.block().asInternalBeaconBlock(spec));
        yield atEpoch(forkInfo, epochAtSlot(header.getSlot()), container(header));
      }
      case BLOCK_V2 -> {
        final var header = blockHeader(body.blockRequest());
        yield atEpoch(forkInfo, epochAtSlot(header.getSlot()), container(header));
      }
      case ATTESTATION -> {
        final var data = body.attestation().asInternalAttestationData();
        yield atEpoch(
            forkInfo,
            data.getTarget().getEpoch(),
            new Containers.AttestationData(
                data.getSlot().longValue(),
                data.getIndex().longValue(),
                data.getBeaconBlockRoot().toArray(),
                checkpoint(data.getSource()),
                checkpoint(data.getTarget())));
      }
      case AGGREGATION_SLOT -> {
        final UInt64 slot = body.aggregationSlot().getSlot();
        yield atEpoch(
            forkInfo, epochAtSlot(slot), objectRoot(SignType.AGGREGATION_SLOT, uint64Root(slot)));
      }
      case AGGREGATE_AND_PROOF, AGGREGATE_AND_PROOF_V2 -> {
        final var aggregateAndProof =
            body.aggregateAndProofV2().data().asInternalAggregateAndProof(spec);
        yield atEpoch(
            forkInfo,
            epochAtSlot(aggregateAndProof.getAggregate().getData().getSlot()),
            objectRoot(SignType.AGGREGATE_AND_PROOF, aggregateAndProof.hashTreeRoot()));
      }
      case RANDAO_REVEAL -> {
        final UInt64 epoch = body.randaoReveal().getEpoch();
        yield atEpoch(forkInfo, epoch, objectRoot(SignType.RANDAO_REVEAL, uint64Root(epoch)));
      }
      case SYNC_COMMITTEE_MESSAGE -> {
        final SyncCommitteeMessage message = body.syncCommitteeMessage();
        yield atEpoch(
            forkInfo,
            epochAtSlot(message.getSlot()),
            objectRoot(SignType.SYNC_COMMITTEE_MESSAGE, message.getBeaconBlockRoot()));
      }
      case SYNC_COMMITTEE_SELECTION_PROOF -> {
        final SyncAggregatorSelectionData selectionData = body.syncAggregatorSelectionData();
        yield atEpoch(
            forkInfo,
            epochAtSlot(selectionData.getSlot()),
            objectRoot(
                SignType.SYNC_COMMITTEE_SELECTION_PROOF,
                selectionData.asInternalSyncAggregatorSelectionData().hashTreeRoot()));
      }
      case SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF -> {
        final ContributionAndProof contributionAndProof = body.contributionAndProof();
        yield atEpoch(
            forkInfo,
            epochAtSlot(contributionAndProof.contribution.slot),
            objectRoot(
                SignType.SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF,
                contributionAndProof.asInternalContributionAndProof(spec).hashTreeRoot()));
      }
      case PAYLOAD_ATTESTATION_MESSAGE -> {
        final var request = body.payloadAttestationMessage();
        final var data =
            request.data().asInternalPayloadAttestationData(spec.forMilestone(request.version()));
        yield atEpoch(
            forkInfo,
            epochAtSlot(data.getSlot()),
            objectRoot(SignType.PAYLOAD_ATTESTATION_MESSAGE, data.hashTreeRoot()));
      }
      case PROPOSER_PREFERENCES -> {
        final var request = body.proposerPreferences();
        final var preferences =
            request.data().asInternalProposerPreferences(spec.forMilestone(request.version()));
        yield atEpoch(
            forkInfo,
            epochAtSlot(preferences.getProposalSlot()),
            objectRoot(SignType.PROPOSER_PREFERENCES, preferences.hashTreeRoot()));
      }
      case VOLUNTARY_EXIT -> {
        final var exit = body.voluntaryExit().asInternalVoluntaryExit();
        yield new Mapped(
            voluntaryExitForkVersion(forkInfo, exit.getEpoch()),
            objectRoot(SignType.VOLUNTARY_EXIT, exit.hashTreeRoot()));
      }
      case VALIDATOR_REGISTRATION ->
          atGenesisForkVersion(
              objectRoot(
                  SignType.VALIDATOR_REGISTRATION,
                  body.validatorRegistration().asInternalValidatorRegistration().hashTreeRoot()));
      // a deposit names its own genesis fork version, which may be another network's
      case DEPOSIT ->
          new Mapped(
              body.deposit().getGenesisForkVersion(),
              objectRoot(
                  SignType.DEPOSIT, body.deposit().asInternalDepositMessage().hashTreeRoot()));
      case BUILDER_REQUEST_AUTH ->
          atGenesisForkVersion(
              objectRoot(
                  SignType.BUILDER_REQUEST_AUTH,
                  body.builderRequestAuth().data().asInternalBuilderRequestAuth().hashTreeRoot()));
      case EXECUTION_PAYLOAD_BID -> {
        final var request = body.executionPayloadBid();
        final var bid =
            request.data().asInternalExecutionPayloadBid(spec.forMilestone(request.version()));
        yield atEpoch(
            forkInfo,
            epochAtSlot(bid.getSlot()),
            objectRoot(SignType.BEACON_BUILDER, bid.hashTreeRoot()));
      }
      case EXECUTION_PAYLOAD_ENVELOPE -> {
        final var request = body.executionPayloadEnvelope();
        final var envelope =
            request.data().asInternalExecutionPayloadEnvelope(spec.forMilestone(request.version()));
        yield atEpoch(
            forkInfo,
            epochAtSlot(envelope.getSlot()),
            objectRoot(SignType.BEACON_BUILDER, envelope.hashTreeRoot()));
      }
    };
  }

  /** The version Teku's {@code get_domain} picks from the request's fork for {@code epoch}. */
  Bytes4 forkVersion(final ForkInfo forkInfo, final UInt64 epoch) {
    final var fork = forkInfo.getFork();
    return epoch.isLessThan(fork.epoch) ? fork.previous_version : fork.current_version;
  }

  /** Like Teku: from Deneb on, exits are pinned to the network's Capella version (EIP-7044). */
  Bytes4 voluntaryExitForkVersion(final ForkInfo forkInfo, final UInt64 exitEpoch) {
    final SpecVersion specVersion = spec.atEpoch(forkInfo.getFork().epoch);
    return specVersion.getMilestone().isGreaterThanOrEqualTo(SpecMilestone.DENEB)
        ? specVersion.getConfig().getCapellaForkVersion()
        : forkVersion(forkInfo, exitEpoch);
  }

  private BeaconBlockHeader blockHeader(final BlockRequest blockRequest) {
    return switch (blockRequest.getVersion()) {
      case PHASE0, ALTAIR ->
          BeaconBlockHeader.fromBlock(blockRequest.getBeaconBlock().asInternalBeaconBlock(spec));
      default -> blockRequest.getBeaconBlockHeader().asInternalBeaconBlockHeader();
    };
  }

  private Mapped atEpoch(final ForkInfo forkInfo, final UInt64 epoch, final SignPayload payload) {
    return new Mapped(forkVersion(forkInfo, epoch), payload);
  }

  private Mapped atGenesisForkVersion(final SignPayload payload) {
    return new Mapped(spec.getGenesisSpecConfig().getGenesisForkVersion(), payload);
  }

  /** What is specific to one request type. */
  private record Mapped(Bytes4 forkVersion, SignPayload payload) {}

  private Containers.BeaconBlockHeader container(final BeaconBlockHeader header) {
    return new Containers.BeaconBlockHeader(
        header.getSlot().longValue(),
        header.getProposerIndex().longValue(),
        header.getParentRoot().toArray(),
        header.getStateRoot().toArray(),
        header.getBodyRoot().toArray());
  }

  private ObjectRoot objectRoot(final SignType type, final Bytes root) {
    return new ObjectRoot(type, root.toArray());
  }

  private Containers.Checkpoint checkpoint(final Checkpoint checkpoint) {
    return new Containers.Checkpoint(
        checkpoint.getEpoch().longValue(), checkpoint.getRoot().toArray());
  }

  private UInt64 epochAtSlot(final UInt64 slot) {
    return spec.computeEpochAtSlot(slot);
  }

  private Bytes uint64Root(final UInt64 value) {
    return SszUInt64.of(value).hashTreeRoot();
  }
}
