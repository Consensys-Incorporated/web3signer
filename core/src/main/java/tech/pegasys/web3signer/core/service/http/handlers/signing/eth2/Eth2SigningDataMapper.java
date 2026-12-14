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
import tech.pegasys.teku.spec.constants.Domain;
import tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader;
import tech.pegasys.web3signer.core.service.http.ArtifactType;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.altair.ContributionAndProof;
import tech.pegasys.web3signer.signing.Eth2SigningData;
import tech.pegasys.web3signer.signing.Eth2SigningData.Attestation;
import tech.pegasys.web3signer.signing.Eth2SigningData.BlockHeader;
import tech.pegasys.web3signer.signing.Eth2SigningData.ObjectRoot;
import tech.pegasys.web3signer.signing.Eth2SigningData.SignedObject;

import org.apache.tuweni.bytes.Bytes32;

/**
 * Maps an eth2 signing request to what its signing root is computed from. A signer that recomputes
 * the root uses it, so the objects and fork versions match what Teku signs for the handler.
 */
class Eth2SigningDataMapper {
  private final Spec spec;

  Eth2SigningDataMapper(final Spec spec) {
    this.spec = spec;
  }

  @SuppressWarnings("deprecation")
  Eth2SigningData map(final Eth2SigningRequestBody body) {
    final ForkInfo forkInfo = body.forkInfo();
    return switch (body.type()) {
      case BLOCK, BLOCK_V2 -> {
        final var header = blockHeader(body);
        yield atEpoch(forkInfo, epochAtSlot(header.getSlot()), new BlockHeader(header));
      }
      case ATTESTATION -> {
        final var data = body.attestation().asInternalAttestationData();
        yield atEpoch(forkInfo, data.getTarget().getEpoch(), new Attestation(data));
      }
      case AGGREGATION_SLOT -> {
        final UInt64 slot = body.aggregationSlot().getSlot();
        yield atEpoch(
            forkInfo, epochAtSlot(slot), new ObjectRoot(Domain.SELECTION_PROOF, uint64Root(slot)));
      }
      case AGGREGATE_AND_PROOF, AGGREGATE_AND_PROOF_V2 -> {
        final var aggregateAndProof =
            body.aggregateAndProofV2().data().asInternalAggregateAndProof(spec);
        yield atEpoch(
            forkInfo,
            epochAtSlot(aggregateAndProof.getAggregate().getData().getSlot()),
            new ObjectRoot(Domain.AGGREGATE_AND_PROOF, aggregateAndProof.hashTreeRoot()));
      }
      case RANDAO_REVEAL -> {
        final UInt64 epoch = body.randaoReveal().getEpoch();
        yield atEpoch(forkInfo, epoch, new ObjectRoot(Domain.RANDAO, uint64Root(epoch)));
      }
      case SYNC_COMMITTEE_MESSAGE -> {
        final SyncCommitteeMessage message = body.syncCommitteeMessage();
        yield atEpoch(
            forkInfo,
            epochAtSlot(message.getSlot()),
            new ObjectRoot(Domain.SYNC_COMMITTEE, message.getBeaconBlockRoot()));
      }
      case SYNC_COMMITTEE_SELECTION_PROOF -> {
        final SyncAggregatorSelectionData selectionData = body.syncAggregatorSelectionData();
        yield atEpoch(
            forkInfo,
            epochAtSlot(selectionData.getSlot()),
            new ObjectRoot(
                Domain.SYNC_COMMITTEE_SELECTION_PROOF,
                selectionData.asInternalSyncAggregatorSelectionData().hashTreeRoot()));
      }
      case SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF -> {
        final ContributionAndProof contributionAndProof = body.contributionAndProof();
        yield atEpoch(
            forkInfo,
            epochAtSlot(contributionAndProof.contribution.slot),
            new ObjectRoot(
                Domain.CONTRIBUTION_AND_PROOF,
                contributionAndProof.asInternalContributionAndProof(spec).hashTreeRoot()));
      }
      case PAYLOAD_ATTESTATION_MESSAGE -> {
        final var request = body.payloadAttestationMessage();
        final var data =
            request.data().asInternalPayloadAttestationData(spec.forMilestone(request.version()));
        yield atEpoch(
            forkInfo,
            epochAtSlot(data.getSlot()),
            new ObjectRoot(Domain.PTC_ATTESTER, data.hashTreeRoot()));
      }
      case PROPOSER_PREFERENCES -> {
        final var request = body.proposerPreferences();
        final var preferences =
            request.data().asInternalProposerPreferences(spec.forMilestone(request.version()));
        yield atEpoch(
            forkInfo,
            epochAtSlot(preferences.getProposalSlot()),
            new ObjectRoot(Domain.PROPOSER_PREFERENCES, preferences.hashTreeRoot()));
      }
      case VOLUNTARY_EXIT -> {
        final var exit = body.voluntaryExit().asInternalVoluntaryExit();
        yield new Eth2SigningData(
            voluntaryExitForkVersion(forkInfo, exit.getEpoch()),
            forkInfo.getGenesisValidatorsRoot(),
            new ObjectRoot(Domain.VOLUNTARY_EXIT, exit.hashTreeRoot()));
      }
      case VALIDATOR_REGISTRATION ->
          atGenesis(
              spec.getGenesisSpecConfig().getGenesisForkVersion(),
              new ObjectRoot(
                  Domain.APPLICATION_BUILDER,
                  body.validatorRegistration().asInternalValidatorRegistration().hashTreeRoot()));
      // a deposit names its own genesis fork version, which may be another network's
      case DEPOSIT ->
          atGenesis(
              body.deposit().getGenesisForkVersion(),
              new ObjectRoot(
                  Domain.DEPOSIT, body.deposit().asInternalDepositMessage().hashTreeRoot()));
      case BUILDER_REQUEST_AUTH ->
          atGenesis(
              spec.getGenesisSpecConfig().getGenesisForkVersion(),
              new ObjectRoot(
                  Domain.BUILDER_REQUEST_AUTH,
                  body.builderRequestAuth().data().asInternalBuilderRequestAuth().hashTreeRoot()));
      case EXECUTION_PAYLOAD_BID -> {
        final var request = body.executionPayloadBid();
        final var bid =
            request.data().asInternalExecutionPayloadBid(spec.forMilestone(request.version()));
        yield atEpoch(
            forkInfo,
            epochAtSlot(bid.getSlot()),
            new ObjectRoot(Domain.BEACON_BUILDER, bid.hashTreeRoot()));
      }
      case EXECUTION_PAYLOAD_ENVELOPE -> {
        final var request = body.executionPayloadEnvelope();
        final var envelope =
            request.data().asInternalExecutionPayloadEnvelope(spec.forMilestone(request.version()));
        yield atEpoch(
            forkInfo,
            epochAtSlot(envelope.getSlot()),
            new ObjectRoot(Domain.BEACON_BUILDER, envelope.hashTreeRoot()));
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

  @SuppressWarnings("deprecation")
  private BeaconBlockHeader blockHeader(final Eth2SigningRequestBody body) {
    if (body.type() == ArtifactType.BLOCK) {
      return BeaconBlockHeader.fromBlock(body.block().asInternalBeaconBlock(spec));
    }
    final BlockRequest blockRequest = body.blockRequest();
    return switch (blockRequest.getVersion()) {
      case PHASE0, ALTAIR ->
          BeaconBlockHeader.fromBlock(blockRequest.getBeaconBlock().asInternalBeaconBlock(spec));
      default -> blockRequest.getBeaconBlockHeader().asInternalBeaconBlockHeader();
    };
  }

  private Eth2SigningData atEpoch(
      final ForkInfo forkInfo, final UInt64 epoch, final SignedObject object) {
    return new Eth2SigningData(
        forkVersion(forkInfo, epoch), forkInfo.getGenesisValidatorsRoot(), object);
  }

  // a genesis domain uses a zero genesis validators root, and its request may have no fork info
  private Eth2SigningData atGenesis(final Bytes4 genesisForkVersion, final SignedObject object) {
    return new Eth2SigningData(genesisForkVersion, Bytes32.ZERO, object);
  }

  private UInt64 epochAtSlot(final UInt64 slot) {
    return spec.computeEpochAtSlot(slot);
  }

  private Bytes32 uint64Root(final UInt64 value) {
    return SszUInt64.of(value).hashTreeRoot();
  }
}
