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

import static com.google.common.base.Preconditions.checkArgument;
import static tech.pegasys.web3signer.core.util.DepositSigningRootUtil.computeDomain;

import tech.pegasys.teku.spec.Spec;
import tech.pegasys.teku.spec.SpecVersion;
import tech.pegasys.teku.spec.constants.Domain;
import tech.pegasys.teku.spec.logic.common.util.SyncCommitteeUtil;
import tech.pegasys.teku.spec.signatures.SigningRootUtil;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.altair.ContributionAndProof;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas.BuilderRequestAuth;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas.ExecutionPayloadBid;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas.ExecutionPayloadEnvelope;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas.PayloadAttestationData;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas.ProposerPreferences;
import tech.pegasys.web3signer.core.util.DepositSigningRootUtil;

import java.util.function.Function;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;

/** The signing root of each request type, as the handler computes it from the request body. */
class Eth2SigningRoots {
  private final Spec eth2Spec;
  private final SigningRootUtil signingRootUtil;
  private final EnclaveSignRequestMapper enclaveSignRequestMapper;

  Eth2SigningRoots(final Spec eth2Spec) {
    this.eth2Spec = eth2Spec;
    this.signingRootUtil = new SigningRootUtil(eth2Spec);
    this.enclaveSignRequestMapper = new EnclaveSignRequestMapper(eth2Spec);
  }

  Bytes compute(final Eth2SigningRequestBody body) {
    return switch (body.type()) {
      case BLOCK -> {
        checkArgument(body.block() != null, "block must be specified");
        yield signingRootUtil.signingRootForSignBlock(
            body.block().asInternalBeaconBlock(eth2Spec), body.forkInfo().asInternalForkInfo());
      }
      case BLOCK_V2 -> {
        checkArgument(body.blockRequest() != null, "beacon_block must be specified");

        yield switch (body.blockRequest().getVersion()) {
          case PHASE0, ALTAIR ->
              signingRootUtil.signingRootForSignBlock(
                  body.blockRequest().getBeaconBlock().asInternalBeaconBlock(eth2Spec),
                  body.forkInfo().asInternalForkInfo());
          default ->
              signingRootUtil.signingRootForSignBlockHeader(
                  body.blockRequest().getBeaconBlockHeader().asInternalBeaconBlockHeader(),
                  body.forkInfo().asInternalForkInfo());
        };
      }
      case ATTESTATION -> {
        checkArgument(body.attestation() != null, "attestation must be specified");
        yield signingRootUtil.signingRootForSignAttestationData(
            body.attestation().asInternalAttestationData(), body.forkInfo().asInternalForkInfo());
      }
      case AGGREGATE_AND_PROOF, AGGREGATE_AND_PROOF_V2 -> {
        checkArgument(body.aggregateAndProofV2() != null, "aggregateAndProof must be specified");
        yield signingRootUtil.signingRootForSignAggregateAndProof(
            body.aggregateAndProofV2().data().asInternalAggregateAndProof(eth2Spec),
            body.forkInfo().asInternalForkInfo());
      }
      case AGGREGATION_SLOT -> {
        checkArgument(body.aggregationSlot() != null, "aggregationSlot must be specified");
        yield signingRootUtil.signingRootForSignAggregationSlot(
            body.aggregationSlot().getSlot(), body.forkInfo().asInternalForkInfo());
      }
      case RANDAO_REVEAL -> {
        checkArgument(body.randaoReveal() != null, "randaoReveal must be specified");
        yield signingRootUtil.signingRootForRandaoReveal(
            body.randaoReveal().getEpoch(), body.forkInfo().asInternalForkInfo());
      }
      case VOLUNTARY_EXIT -> {
        checkArgument(body.voluntaryExit() != null, "voluntaryExit must be specified");
        yield signingRootUtil.signingRootForSignVoluntaryExit(
            body.voluntaryExit().asInternalVoluntaryExit(), body.forkInfo().asInternalForkInfo());
      }
      case DEPOSIT -> {
        checkArgument(body.deposit() != null, "deposit must be specified");
        final Bytes32 depositDomain =
            computeDomain(Domain.DEPOSIT, body.deposit().getGenesisForkVersion(), Bytes32.ZERO);
        yield DepositSigningRootUtil.computeSigningRoot(
            body.deposit().asInternalDepositMessage(), depositDomain);
      }
      case SYNC_COMMITTEE_MESSAGE -> {
        final SyncCommitteeMessage syncCommitteeMessage = body.syncCommitteeMessage();
        checkArgument(syncCommitteeMessage != null, "SyncCommitteeMessage must be specified");
        yield signingRootFromSyncCommitteeUtils(
            syncCommitteeMessage.getSlot(),
            utils ->
                utils.getSyncCommitteeMessageSigningRoot(
                    syncCommitteeMessage.getBeaconBlockRoot(),
                    eth2Spec.computeEpochAtSlot(syncCommitteeMessage.getSlot()),
                    body.forkInfo().asInternalForkInfo()));
      }
      case SYNC_COMMITTEE_SELECTION_PROOF -> {
        final SyncAggregatorSelectionData syncAggregatorSelectionData =
            body.syncAggregatorSelectionData();
        checkArgument(
            syncAggregatorSelectionData != null, "SyncAggregatorSelectionData is required");
        yield signingRootFromSyncCommitteeUtils(
            syncAggregatorSelectionData.getSlot(),
            utils ->
                utils.getSyncAggregatorSelectionDataSigningRoot(
                    enclaveSignRequestMapper.asInternalSyncAggregatorSelectionData(
                        syncAggregatorSelectionData),
                    body.forkInfo().asInternalForkInfo()));
      }
      case SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF -> {
        final ContributionAndProof contributionAndProof = body.contributionAndProof();
        checkArgument(contributionAndProof != null, "ContributionAndProof is required");
        yield signingRootFromSyncCommitteeUtils(
            contributionAndProof.contribution.slot,
            utils ->
                utils.getContributionAndProofSigningRoot(
                    enclaveSignRequestMapper.asInternalContributionAndProof(contributionAndProof),
                    body.forkInfo().asInternalForkInfo()));
      }
      case VALIDATOR_REGISTRATION -> {
        final ValidatorRegistration validatorRegistration = body.validatorRegistration();
        checkArgument(validatorRegistration != null, "ValidatorRegistration is required");
        yield signingRootUtil.signingRootForValidatorRegistration(
            validatorRegistration.asInternalValidatorRegistration());
      }
      case EXECUTION_PAYLOAD_BID -> {
        final VersionedRequest<ExecutionPayloadBid> request = body.executionPayloadBid();
        final SpecVersion specVersion = specVersionFor(request, "execution_payload_bid");
        yield signingRootUtil.signingRootForSignExecutionPayloadBid(
            request.data().asInternalExecutionPayloadBid(specVersion),
            body.forkInfo().asInternalForkInfo());
      }
      case EXECUTION_PAYLOAD_ENVELOPE -> {
        final VersionedRequest<ExecutionPayloadEnvelope> request = body.executionPayloadEnvelope();
        final SpecVersion specVersion = specVersionFor(request, "execution_payload_envelope");
        yield signingRootUtil.signingRootForSignExecutionPayloadEnvelope(
            request.data().asInternalExecutionPayloadEnvelope(specVersion),
            body.forkInfo().asInternalForkInfo());
      }
      case PAYLOAD_ATTESTATION_MESSAGE -> {
        final VersionedRequest<PayloadAttestationData> request = body.payloadAttestationMessage();
        final SpecVersion specVersion = specVersionFor(request, "payload_attestation_message");
        yield signingRootUtil.signingRootForSignPayloadAttestationData(
            request.data().asInternalPayloadAttestationData(specVersion),
            body.forkInfo().asInternalForkInfo());
      }
      case PROPOSER_PREFERENCES -> {
        final VersionedRequest<ProposerPreferences> request = body.proposerPreferences();
        final SpecVersion specVersion = specVersionFor(request, "proposer_preferences");
        yield signingRootUtil.signingRootForSignProposerPreferences(
            request.data().asInternalProposerPreferences(specVersion),
            body.forkInfo().asInternalForkInfo());
      }
      case BUILDER_REQUEST_AUTH -> {
        final VersionedRequest<BuilderRequestAuth> request = body.builderRequestAuth();
        specVersionFor(request, "builder_request_auth");
        yield signingRootUtil.signingRootForSignBuilderRequestAuth(
            request.data().asInternalBuilderRequestAuth());
      }
      default ->
          throw new IllegalStateException("Signing root unimplemented for type " + body.type());
    };
  }

  /**
   * Validates a fork-versioned payload and resolves the {@link SpecVersion} for its declared
   * milestone. Rejects requests whose milestone is not scheduled on the configured network.
   */
  private SpecVersion specVersionFor(final VersionedRequest<?> request, final String field) {
    checkArgument(request != null, "%s is required", field);
    checkArgument(request.version() != null, "%s.version is required", field);
    checkArgument(request.data() != null, "%s.data is required", field);
    final SpecVersion specVersion = eth2Spec.forMilestone(request.version());
    checkArgument(
        specVersion != null,
        "%s.version %s is not scheduled on the configured network",
        field,
        request.version());
    return specVersion;
  }

  private Bytes signingRootFromSyncCommitteeUtils(
      final tech.pegasys.teku.infrastructure.unsigned.UInt64 slot,
      final Function<SyncCommitteeUtil, Bytes> createSigningRoot) {
    return createSigningRoot.apply(eth2Spec.getSyncCommitteeUtilRequired(slot));
  }
}
