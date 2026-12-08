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
   *
   * @throws UnsupportedOperationException for the beacon builder types, which enclave keys refuse
   */
  public SignRequest map(
      final Eth2SigningRequestBody body, final Bytes pubKey, final Bytes signingRoot) {
    final Mapped mapped = mapBody(body);
    final ForkInfo forkInfo = body.forkInfo();
    final Bytes4 forkVersion =
        mapped.epoch != null ? forkVersion(forkInfo, mapped.epoch) : mapped.pinnedForkVersion;
    // a genesis domain request may have no fork info, and the enclave ignores its root
    final byte[] genesisValidatorsRoot =
        mapped.payload instanceof ObjectRoot objectRoot && objectRoot.type().genesisDomain()
            ? ZERO_ROOT
            : vector(forkInfo.getGenesisValidatorsRoot());
    return new SignRequest(
        vector(pubKey),
        vector(forkVersion.getWrappedBytes()),
        genesisValidatorsRoot,
        mapped.payload,
        vector(signingRoot));
  }

  @SuppressWarnings("deprecation")
  private Mapped mapBody(final Eth2SigningRequestBody body) {
    return switch (body.type()) {
      case BLOCK -> {
        final var header =
            tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader.fromBlock(
                body.block().asInternalBeaconBlock(spec));
        yield atEpoch(epochAtSlot(header.getSlot()), container(header));
      }
      case BLOCK_V2 -> {
        final var header = blockHeader(body.blockRequest());
        yield atEpoch(epochAtSlot(header.getSlot()), container(header));
      }
      case ATTESTATION -> {
        final tech.pegasys.teku.spec.datastructures.operations.AttestationData data =
            body.attestation().asInternalAttestationData();
        yield atEpoch(
            data.getTarget().getEpoch(),
            new Containers.AttestationData(
                data.getSlot().longValue(),
                data.getIndex().longValue(),
                vector(data.getBeaconBlockRoot()),
                checkpoint(data.getSource()),
                checkpoint(data.getTarget())));
      }
      case AGGREGATION_SLOT -> {
        final UInt64 slot = body.aggregationSlot().getSlot();
        yield atEpoch(epochAtSlot(slot), objectRoot(SignType.AGGREGATION_SLOT, uint64Root(slot)));
      }
      case AGGREGATE_AND_PROOF, AGGREGATE_AND_PROOF_V2 -> {
        final tech.pegasys.teku.spec.datastructures.operations.AggregateAndProof aggregateAndProof =
            body.aggregateAndProofV2().data().asInternalAggregateAndProof(spec);
        yield atEpoch(
            epochAtSlot(aggregateAndProof.getAggregate().getData().getSlot()),
            objectRoot(SignType.AGGREGATE_AND_PROOF, aggregateAndProof.hashTreeRoot()));
      }
      case RANDAO_REVEAL -> {
        final UInt64 epoch = body.randaoReveal().getEpoch();
        yield atEpoch(epoch, objectRoot(SignType.RANDAO_REVEAL, uint64Root(epoch)));
      }
      case SYNC_COMMITTEE_MESSAGE -> {
        final SyncCommitteeMessage message = body.syncCommitteeMessage();
        yield atEpoch(
            epochAtSlot(message.getSlot()),
            objectRoot(SignType.SYNC_COMMITTEE_MESSAGE, message.getBeaconBlockRoot()));
      }
      case SYNC_COMMITTEE_SELECTION_PROOF -> {
        final SyncAggregatorSelectionData selectionData = body.syncAggregatorSelectionData();
        yield atEpoch(
            epochAtSlot(selectionData.getSlot()),
            objectRoot(
                SignType.SYNC_COMMITTEE_SELECTION_PROOF,
                selectionData.asInternalSyncAggregatorSelectionData().hashTreeRoot()));
      }
      case SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF -> {
        final ContributionAndProof contributionAndProof = body.contributionAndProof();
        yield atEpoch(
            epochAtSlot(contributionAndProof.contribution.slot),
            objectRoot(
                SignType.SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF,
                contributionAndProof.asInternalContributionAndProof(spec).hashTreeRoot()));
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
            epochAtSlot(preferences.getProposalSlot()),
            objectRoot(SignType.PROPOSER_PREFERENCES, preferences.hashTreeRoot()));
      }
      case VOLUNTARY_EXIT -> {
        final tech.pegasys.teku.spec.datastructures.operations.VoluntaryExit exit =
            body.voluntaryExit().asInternalVoluntaryExit();
        yield new Mapped(
            null,
            voluntaryExitForkVersion(body.forkInfo(), exit.getEpoch()),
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
              null,
              body.deposit().getGenesisForkVersion(),
              objectRoot(
                  SignType.DEPOSIT, body.deposit().asInternalDepositMessage().hashTreeRoot()));
      case BUILDER_REQUEST_AUTH ->
          atGenesisForkVersion(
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

  private tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader blockHeader(
      final BlockRequest blockRequest) {
    return switch (blockRequest.getVersion()) {
      case PHASE0, ALTAIR ->
          tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader.fromBlock(
              blockRequest.getBeaconBlock().asInternalBeaconBlock(spec));
      default -> blockRequest.getBeaconBlockHeader().asInternalBeaconBlockHeader();
    };
  }

  private Mapped atEpoch(final UInt64 epoch, final SignPayload payload) {
    return new Mapped(epoch, null, payload);
  }

  private Mapped atGenesisForkVersion(final SignPayload payload) {
    return new Mapped(null, spec.getGenesisSpecConfig().getGenesisForkVersion(), payload);
  }

  /**
   * What is specific to one request type. The fork version is the one at {@code epoch}, or {@code
   * pinnedForkVersion} when there is no epoch.
   */
  private record Mapped(UInt64 epoch, Bytes4 pinnedForkVersion, SignPayload payload) {}

  private Containers.BeaconBlockHeader container(
      final tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader header) {
    return new Containers.BeaconBlockHeader(
        header.getSlot().longValue(),
        header.getProposerIndex().longValue(),
        vector(header.getParentRoot()),
        vector(header.getStateRoot()),
        vector(header.getBodyRoot()));
  }

  private ObjectRoot objectRoot(final SignType type, final Bytes root) {
    return new ObjectRoot(type, vector(root));
  }

  private Containers.Checkpoint checkpoint(
      final tech.pegasys.teku.spec.datastructures.state.Checkpoint checkpoint) {
    return new Containers.Checkpoint(
        checkpoint.getEpoch().longValue(), vector(checkpoint.getRoot()));
  }

  private byte[] vector(final Bytes bytes) {
    return bytes.toArray();
  }

  private UInt64 epochAtSlot(final UInt64 slot) {
    return spec.computeEpochAtSlot(slot);
  }

  private Bytes uint64Root(final UInt64 value) {
    return SszUInt64.of(value).hashTreeRoot();
  }
}
