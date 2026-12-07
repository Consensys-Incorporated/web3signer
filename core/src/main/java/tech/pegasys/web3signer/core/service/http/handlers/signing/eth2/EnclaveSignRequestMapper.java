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
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignAttestation;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignBlock;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignObjectRoot;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignProposerPreferences;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignValidatorRegistration;
import tech.pegasys.web3signer.enclave.protocol.SignType;

import org.apache.tuweni.bytes.Bytes;

/**
 * Maps an eth2 signing request to the typed request an enclave key signs. The enclave recomputes
 * the signing root from it, so the objects and fork versions match what Teku signs for the handler.
 */
public class EnclaveSignRequestMapper {
  private static final byte[] ZERO_FORK_VERSION = new byte[4];
  private static final byte[] ZERO_ROOT = new byte[32];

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
    final byte[] key = pubKey.toArray();
    final byte[] root = signingRoot.toArray();
    final ForkInfo forkInfo = body.forkInfo();
    return switch (body.type()) {
      case BLOCK ->
          signBlock(
              key,
              forkInfo,
              tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader.fromBlock(
                  body.block().asInternalBeaconBlock(spec)),
              root);
      case BLOCK_V2 -> signBlock(key, forkInfo, blockHeader(body.blockRequest()), root);
      case ATTESTATION -> {
        final tech.pegasys.teku.spec.datastructures.operations.AttestationData data =
            body.attestation().asInternalAttestationData();
        yield new SignAttestation(
            key,
            forkVersion(forkInfo, data.getTarget().getEpoch()).getWrappedBytes().toArray(),
            forkInfo.getGenesisValidatorsRoot().toArray(),
            new Eth2Containers.AttestationData(
                data.getSlot().longValue(),
                data.getIndex().longValue(),
                data.getBeaconBlockRoot().toArray(),
                checkpoint(data.getSource()),
                checkpoint(data.getTarget())),
            root);
      }
      case AGGREGATION_SLOT -> {
        final UInt64 slot = body.aggregationSlot().getSlot();
        yield signObjectRoot(
            key, SignType.AGGREGATION_SLOT, forkInfo, epochAtSlot(slot), uint64Root(slot), root);
      }
      case AGGREGATE_AND_PROOF, AGGREGATE_AND_PROOF_V2 -> {
        final tech.pegasys.teku.spec.datastructures.operations.AggregateAndProof aggregateAndProof =
            body.aggregateAndProofV2().data().asInternalAggregateAndProof(spec);
        yield signObjectRoot(
            key,
            SignType.AGGREGATE_AND_PROOF,
            forkInfo,
            epochAtSlot(aggregateAndProof.getAggregate().getData().getSlot()),
            aggregateAndProof.hashTreeRoot(),
            root);
      }
      case RANDAO_REVEAL -> {
        final UInt64 epoch = body.randaoReveal().getEpoch();
        yield signObjectRoot(key, SignType.RANDAO_REVEAL, forkInfo, epoch, uint64Root(epoch), root);
      }
      case SYNC_COMMITTEE_MESSAGE -> {
        final SyncCommitteeMessage message = body.syncCommitteeMessage();
        yield signObjectRoot(
            key,
            SignType.SYNC_COMMITTEE_MESSAGE,
            forkInfo,
            epochAtSlot(message.getSlot()),
            message.getBeaconBlockRoot(),
            root);
      }
      case SYNC_COMMITTEE_SELECTION_PROOF -> {
        final SyncAggregatorSelectionData selectionData = body.syncAggregatorSelectionData();
        yield signObjectRoot(
            key,
            SignType.SYNC_COMMITTEE_SELECTION_PROOF,
            forkInfo,
            epochAtSlot(selectionData.getSlot()),
            asInternalSyncAggregatorSelectionData(selectionData).hashTreeRoot(),
            root);
      }
      case SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF -> {
        final ContributionAndProof contributionAndProof = body.contributionAndProof();
        yield signObjectRoot(
            key,
            SignType.SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF,
            forkInfo,
            epochAtSlot(contributionAndProof.contribution.slot),
            asInternalContributionAndProof(contributionAndProof).hashTreeRoot(),
            root);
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
        yield signObjectRoot(
            key,
            SignType.PAYLOAD_ATTESTATION_MESSAGE,
            forkInfo,
            epochAtSlot(data.getSlot()),
            data.hashTreeRoot(),
            root);
      }
      case PROPOSER_PREFERENCES -> {
        final VersionedRequest<
                tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas
                    .ProposerPreferences>
            request = body.proposerPreferences();
        final tech.pegasys.teku.spec.datastructures.epbs.versions.gloas.ProposerPreferences
            preferences =
                request.data().asInternalProposerPreferences(spec.forMilestone(request.version()));
        yield new SignProposerPreferences(
            key,
            forkVersion(forkInfo, epochAtSlot(preferences.getProposalSlot()))
                .getWrappedBytes()
                .toArray(),
            forkInfo.getGenesisValidatorsRoot().toArray(),
            new Eth2Containers.ProposerPreferences(
                preferences.getDependentRoot().toArray(),
                preferences.getProposalSlot().longValue(),
                preferences.getValidatorIndex().longValue(),
                preferences.getFeeRecipient().getWrappedBytes().toArray(),
                preferences.getTargetGasLimit().longValue()),
            root);
      }
      case VOLUNTARY_EXIT -> {
        final tech.pegasys.teku.spec.datastructures.operations.VoluntaryExit exit =
            body.voluntaryExit().asInternalVoluntaryExit();
        yield new SignObjectRoot(
            key,
            SignType.VOLUNTARY_EXIT,
            voluntaryExitForkVersion(forkInfo, exit.getEpoch()).getWrappedBytes().toArray(),
            forkInfo.getGenesisValidatorsRoot().toArray(),
            exit.hashTreeRoot().toArray(),
            root);
      }
      case VALIDATOR_REGISTRATION -> {
        final tech.pegasys.teku.spec.datastructures.builder.ValidatorRegistration registration =
            body.validatorRegistration().asInternalValidatorRegistration();
        yield new SignValidatorRegistration(
            key,
            new Eth2Containers.ValidatorRegistration(
                registration.getFeeRecipient().getWrappedBytes().toArray(),
                registration.getGasLimit().longValue(),
                registration.getTimestamp().longValue(),
                registration.getPublicKey().toBytesCompressed().toArray()),
            root);
      }
      // the enclave uses the key's genesis fork version, so these carry no fork fields
      case DEPOSIT ->
          new SignObjectRoot(
              key,
              SignType.DEPOSIT,
              ZERO_FORK_VERSION,
              ZERO_ROOT,
              body.deposit().asInternalDepositMessage().hashTreeRoot().toArray(),
              root);
      case BUILDER_REQUEST_AUTH ->
          new SignObjectRoot(
              key,
              SignType.BUILDER_REQUEST_AUTH,
              ZERO_FORK_VERSION,
              ZERO_ROOT,
              body.builderRequestAuth()
                  .data()
                  .asInternalBuilderRequestAuth()
                  .hashTreeRoot()
                  .toArray(),
              root);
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

  private SignBlock signBlock(
      final byte[] key,
      final ForkInfo forkInfo,
      final tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader header,
      final byte[] signingRoot) {
    return new SignBlock(
        key,
        forkVersion(forkInfo, epochAtSlot(header.getSlot())).getWrappedBytes().toArray(),
        forkInfo.getGenesisValidatorsRoot().toArray(),
        new Eth2Containers.BeaconBlockHeader(
            header.getSlot().longValue(),
            header.getProposerIndex().longValue(),
            header.getParentRoot().toArray(),
            header.getStateRoot().toArray(),
            header.getBodyRoot().toArray()),
        signingRoot);
  }

  private SignObjectRoot signObjectRoot(
      final byte[] key,
      final SignType type,
      final ForkInfo forkInfo,
      final UInt64 epoch,
      final Bytes objectRoot,
      final byte[] signingRoot) {
    return new SignObjectRoot(
        key,
        type,
        forkVersion(forkInfo, epoch).getWrappedBytes().toArray(),
        forkInfo.getGenesisValidatorsRoot().toArray(),
        objectRoot.toArray(),
        signingRoot);
  }

  private Eth2Containers.Checkpoint checkpoint(
      final tech.pegasys.teku.spec.datastructures.state.Checkpoint checkpoint) {
    return new Eth2Containers.Checkpoint(
        checkpoint.getEpoch().longValue(), checkpoint.getRoot().toArray());
  }

  private UInt64 epochAtSlot(final UInt64 slot) {
    return spec.computeEpochAtSlot(slot);
  }

  private Bytes uint64Root(final UInt64 value) {
    return SszUInt64.of(value).hashTreeRoot();
  }
}
