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
import tech.pegasys.teku.spec.datastructures.operations.versions.altair.SyncAggregatorSelectionDataSchema;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.altair.ContributionAndProof;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.altair.SyncCommitteeContribution;
import tech.pegasys.web3signer.enclave.protocol.ByteVector;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers;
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
  private static final ByteVector ZERO_FORK_VERSION = ByteVector.zeros(4);
  private static final ByteVector ZERO_ROOT = ByteVector.zeros(32);

  private final Spec spec;

  public EnclaveSignRequestMapper(final Spec spec) {
    this.spec = spec;
  }

  /**
   * The typed request for a body whose signing root the handler has already computed and checked.
   *
   * @throws UnsupportedOperationException for the beacon builder types, which enclave keys refuse
   */
  @SuppressWarnings("deprecation")
  public SignRequest map(
      final Eth2SigningRequestBody body, final Bytes pubKey, final Bytes signingRoot) {
    final ForkInfo forkInfo = body.forkInfo();
    return switch (body.type()) {
      case BLOCK -> {
        final var header =
            tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader.fromBlock(
                body.block().asInternalBeaconBlock(spec));
        yield atEpoch(
            pubKey, signingRoot, forkInfo, epochAtSlot(header.getSlot()), container(header));
      }
      case BLOCK_V2 -> {
        final var header = blockHeader(body.blockRequest());
        yield atEpoch(
            pubKey, signingRoot, forkInfo, epochAtSlot(header.getSlot()), container(header));
      }
      case ATTESTATION -> {
        final tech.pegasys.teku.spec.datastructures.operations.AttestationData data =
            body.attestation().asInternalAttestationData();
        yield atEpoch(
            pubKey,
            signingRoot,
            forkInfo,
            data.getTarget().getEpoch(),
            new Eth2Containers.AttestationData(
                data.getSlot().longValue(),
                data.getIndex().longValue(),
                vector(data.getBeaconBlockRoot()),
                checkpoint(data.getSource()),
                checkpoint(data.getTarget())));
      }
      case AGGREGATION_SLOT -> {
        final UInt64 slot = body.aggregationSlot().getSlot();
        yield atEpoch(
            pubKey,
            signingRoot,
            forkInfo,
            epochAtSlot(slot),
            objectRoot(SignType.AGGREGATION_SLOT, uint64Root(slot)));
      }
      case AGGREGATE_AND_PROOF, AGGREGATE_AND_PROOF_V2 -> {
        final tech.pegasys.teku.spec.datastructures.operations.AggregateAndProof aggregateAndProof =
            body.aggregateAndProofV2().data().asInternalAggregateAndProof(spec);
        yield atEpoch(
            pubKey,
            signingRoot,
            forkInfo,
            epochAtSlot(aggregateAndProof.getAggregate().getData().getSlot()),
            objectRoot(SignType.AGGREGATE_AND_PROOF, aggregateAndProof.hashTreeRoot()));
      }
      case RANDAO_REVEAL -> {
        final UInt64 epoch = body.randaoReveal().getEpoch();
        yield atEpoch(
            pubKey,
            signingRoot,
            forkInfo,
            epoch,
            objectRoot(SignType.RANDAO_REVEAL, uint64Root(epoch)));
      }
      case SYNC_COMMITTEE_MESSAGE -> {
        final SyncCommitteeMessage message = body.syncCommitteeMessage();
        yield atEpoch(
            pubKey,
            signingRoot,
            forkInfo,
            epochAtSlot(message.getSlot()),
            objectRoot(SignType.SYNC_COMMITTEE_MESSAGE, message.getBeaconBlockRoot()));
      }
      case SYNC_COMMITTEE_SELECTION_PROOF -> {
        final SyncAggregatorSelectionData selectionData = body.syncAggregatorSelectionData();
        yield atEpoch(
            pubKey,
            signingRoot,
            forkInfo,
            epochAtSlot(selectionData.getSlot()),
            objectRoot(
                SignType.SYNC_COMMITTEE_SELECTION_PROOF,
                asInternalSyncAggregatorSelectionData(selectionData).hashTreeRoot()));
      }
      case SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF -> {
        final ContributionAndProof contributionAndProof = body.contributionAndProof();
        yield atEpoch(
            pubKey,
            signingRoot,
            forkInfo,
            epochAtSlot(contributionAndProof.contribution.slot),
            objectRoot(
                SignType.SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF,
                asInternalContributionAndProof(contributionAndProof).hashTreeRoot()));
      }
      case PAYLOAD_ATTESTATION_MESSAGE -> {
        final VersionedRequest<
                tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas
                    .PayloadAttestationData>
            request = body.payloadAttestationMessage();
        final tech.pegasys.teku.spec.datastructures.epbs.versions.gloas.PayloadAttestationData
            data =
                request
                    .data()
                    .asInternalPayloadAttestationData(spec.forMilestone(request.version()));
        yield atEpoch(
            pubKey,
            signingRoot,
            forkInfo,
            epochAtSlot(data.getSlot()),
            objectRoot(SignType.PAYLOAD_ATTESTATION_MESSAGE, data.hashTreeRoot()));
      }
      case PROPOSER_PREFERENCES -> {
        final VersionedRequest<
                tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas
                    .ProposerPreferences>
            request = body.proposerPreferences();
        final tech.pegasys.teku.spec.datastructures.epbs.versions.gloas.ProposerPreferences
            preferences =
                request.data().asInternalProposerPreferences(spec.forMilestone(request.version()));
        yield atEpoch(
            pubKey,
            signingRoot,
            forkInfo,
            epochAtSlot(preferences.getProposalSlot()),
            new Eth2Containers.ProposerPreferences(
                vector(preferences.getDependentRoot()),
                preferences.getProposalSlot().longValue(),
                preferences.getValidatorIndex().longValue(),
                vector(preferences.getFeeRecipient().getWrappedBytes()),
                preferences.getTargetGasLimit().longValue()));
      }
      case VOLUNTARY_EXIT -> {
        final tech.pegasys.teku.spec.datastructures.operations.VoluntaryExit exit =
            body.voluntaryExit().asInternalVoluntaryExit();
        yield request(
            pubKey,
            voluntaryExitForkVersion(forkInfo, exit.getEpoch()),
            forkInfo,
            objectRoot(SignType.VOLUNTARY_EXIT, exit.hashTreeRoot()),
            signingRoot);
      }
      case VALIDATOR_REGISTRATION -> {
        final tech.pegasys.teku.spec.datastructures.builder.ValidatorRegistration registration =
            body.validatorRegistration().asInternalValidatorRegistration();
        yield genesisDomain(
            pubKey,
            signingRoot,
            new Eth2Containers.ValidatorRegistration(
                vector(registration.getFeeRecipient().getWrappedBytes()),
                registration.getGasLimit().longValue(),
                registration.getTimestamp().longValue(),
                vector(registration.getPublicKey().toBytesCompressed())));
      }
      case DEPOSIT ->
          genesisDomain(
              pubKey,
              signingRoot,
              objectRoot(
                  SignType.DEPOSIT, body.deposit().asInternalDepositMessage().hashTreeRoot()));
      case BUILDER_REQUEST_AUTH ->
          genesisDomain(
              pubKey,
              signingRoot,
              objectRoot(
                  SignType.BUILDER_REQUEST_AUTH,
                  body.builderRequestAuth().data().asInternalBuilderRequestAuth().hashTreeRoot()));
      case EXECUTION_PAYLOAD_BID, EXECUTION_PAYLOAD_ENVELOPE ->
          throw new UnsupportedOperationException("Enclave keys do not sign " + body.type());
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

  tech.pegasys.teku.spec.datastructures.operations.versions.altair.SyncAggregatorSelectionData
      asInternalSyncAggregatorSelectionData(
          final SyncAggregatorSelectionData syncAggregatorSelectionData) {
    return SyncAggregatorSelectionDataSchema.INSTANCE.create(
        syncAggregatorSelectionData.getSlot(), syncAggregatorSelectionData.getSubcommitteeIndex());
  }

  tech.pegasys.teku.spec.datastructures.operations.versions.altair.ContributionAndProof
      asInternalContributionAndProof(final ContributionAndProof contributionAndProof) {
    final tech.pegasys.teku.spec.datastructures.operations.versions.altair.SyncCommitteeContribution
        syncCommitteeContribution =
            SyncCommitteeContribution.asInternalSyncCommitteeContribution(
                spec, contributionAndProof.contribution);
    return spec.getSyncCommitteeUtilRequired(contributionAndProof.contribution.slot)
        .createContributionAndProof(
            contributionAndProof.aggregatorIndex,
            syncCommitteeContribution,
            contributionAndProof.selectionProof.asInternalBLSSignature());
  }

  private tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader blockHeader(
      final BlockRequest blockRequest) {
    return switch (blockRequest.getVersion()) {
      case PHASE0, ALTAIR ->
          tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader.fromBlock(
              blockRequest.getBeaconBlock().asInternalBeaconBlock(spec));
      default -> blockRequest.getBeaconBlockHeader().asInternalBeaconBlockHeader();
    };
  }

  private SignRequest atEpoch(
      final Bytes pubKey,
      final Bytes signingRoot,
      final ForkInfo forkInfo,
      final UInt64 epoch,
      final SignPayload payload) {
    return request(pubKey, forkVersion(forkInfo, epoch), forkInfo, payload, signingRoot);
  }

  private SignRequest request(
      final Bytes pubKey,
      final Bytes4 forkVersion,
      final ForkInfo forkInfo,
      final SignPayload payload,
      final Bytes signingRoot) {
    return new SignRequest(
        vector(pubKey),
        vector(forkVersion.getWrappedBytes()),
        vector(forkInfo.getGenesisValidatorsRoot()),
        payload,
        vector(signingRoot));
  }

  private SignRequest genesisDomain(
      final Bytes pubKey, final Bytes signingRoot, final SignPayload payload) {
    return new SignRequest(
        vector(pubKey), ZERO_FORK_VERSION, ZERO_ROOT, payload, vector(signingRoot));
  }

  private Eth2Containers.BeaconBlockHeader container(
      final tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader header) {
    return new Eth2Containers.BeaconBlockHeader(
        header.getSlot().longValue(),
        header.getProposerIndex().longValue(),
        vector(header.getParentRoot()),
        vector(header.getStateRoot()),
        vector(header.getBodyRoot()));
  }

  private ObjectRoot objectRoot(final SignType type, final Bytes root) {
    return new ObjectRoot(type, vector(root));
  }

  private Eth2Containers.Checkpoint checkpoint(
      final tech.pegasys.teku.spec.datastructures.state.Checkpoint checkpoint) {
    return new Eth2Containers.Checkpoint(
        checkpoint.getEpoch().longValue(), vector(checkpoint.getRoot()));
  }

  private ByteVector vector(final Bytes bytes) {
    return ByteVector.of(bytes.toArray());
  }

  private UInt64 epochAtSlot(final UInt64 slot) {
    return spec.computeEpochAtSlot(slot);
  }

  private Bytes uint64Root(final UInt64 value) {
    return SszUInt64.of(value).hashTreeRoot();
  }
}
