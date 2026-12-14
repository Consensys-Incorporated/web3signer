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

import static org.assertj.core.api.Assertions.assertThat;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.AGGREGATE_AND_PROOF;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.AGGREGATE_AND_PROOF_V2;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.AGGREGATION_SLOT;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.ATTESTATION;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.BLOCK;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.BLOCK_V2;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.BUILDER_REQUEST_AUTH;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.DEPOSIT;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.EXECUTION_PAYLOAD_BID;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.EXECUTION_PAYLOAD_ENVELOPE;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.PAYLOAD_ATTESTATION_MESSAGE;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.PROPOSER_PREFERENCES;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.RANDAO_REVEAL;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.SYNC_COMMITTEE_MESSAGE;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.SYNC_COMMITTEE_SELECTION_PROOF;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.VALIDATOR_REGISTRATION;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.VOLUNTARY_EXIT;

import tech.pegasys.teku.infrastructure.bytes.Bytes20;
import tech.pegasys.teku.infrastructure.bytes.Bytes4;
import tech.pegasys.teku.infrastructure.unsigned.UInt64;
import tech.pegasys.teku.spec.Spec;
import tech.pegasys.teku.spec.SpecFactory;
import tech.pegasys.teku.spec.SpecMilestone;
import tech.pegasys.teku.spec.TestSpecFactory;
import tech.pegasys.teku.spec.constants.Domain;
import tech.pegasys.teku.spec.signatures.SigningRootUtil;
import tech.pegasys.teku.spec.util.DataStructureUtil;
import tech.pegasys.web3signer.core.service.http.ArtifactType;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.AggregateAndProof;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.AttestationData;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.BLSPubKey;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.BeaconBlock;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.BeaconBlockHeader;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.Checkpoint;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.Fork;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.KZGCommitment;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.VoluntaryExit;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.altair.BeaconBlockAltair;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.altair.ContributionAndProof;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.electra.ExecutionRequests;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas.BuilderRequestAuth;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas.ExecutionPayloadBid;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas.ExecutionPayloadEnvelope;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas.ExecutionPayloadGloas;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas.PayloadAttestationData;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas.ProposerPreferences;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.phase0.BeaconBlockPhase0;
import tech.pegasys.web3signer.enclave.protocol.SignRequests;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.signing.EnclaveSignRequestMapper;
import tech.pegasys.web3signer.signing.Eth2SigningMessage;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class Eth2SigningInputsMapperTest {
  private static final Bytes PUB_KEY =
      Bytes.fromHexString(
          "0x8f82597c919c056571a05dfe83e6a7d32acf9ad8931be04d11384e95468cd68b40129864ae12745f774654bbac09b057");
  private static final Bytes32 GVR =
      Bytes32.fromHexString("0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673");
  private static final Bytes4 PREVIOUS_VERSION = Bytes4.fromHexString("0x0a0b0c0d");
  private static final Bytes4 CURRENT_VERSION = Bytes4.fromHexString("0x1a1b1c1d");
  private static final UInt64 EPOCH = UInt64.valueOf(5);

  static Stream<Arguments> supportedRequests() {
    final List<Arguments> arguments = new ArrayList<>();
    for (final String network : List.of("minimal", "mainnet")) {
      for (final SpecMilestone milestone :
          List.of(
              SpecMilestone.PHASE0,
              SpecMilestone.ALTAIR,
              SpecMilestone.BELLATRIX,
              SpecMilestone.CAPELLA,
              SpecMilestone.DENEB,
              SpecMilestone.ELECTRA,
              SpecMilestone.FULU,
              SpecMilestone.GLOAS)) {
        final Spec spec =
            network.equals("minimal")
                ? TestSpecFactory.createMinimal(milestone)
                : TestSpecFactory.createMainnet(milestone);
        for (final ArtifactType type : typesAt(milestone)) {
          // the object's epoch is after the fork, at it, then one before it
          for (final UInt64 forkEpoch : List.of(EPOCH.minus(1), EPOCH, EPOCH.plus(1))) {
            arguments.add(
                Arguments.of(
                    Named.of(network + " " + milestone, spec), type, forkEpoch, milestone));
          }
        }
      }
    }
    return arguments.stream();
  }

  @SuppressWarnings("deprecation")
  private static List<ArtifactType> typesAt(final SpecMilestone milestone) {
    final List<ArtifactType> types =
        new ArrayList<>(
            List.of(
                BLOCK_V2,
                ATTESTATION,
                AGGREGATION_SLOT,
                AGGREGATE_AND_PROOF,
                AGGREGATE_AND_PROOF_V2,
                RANDAO_REVEAL,
                VOLUNTARY_EXIT,
                VALIDATOR_REGISTRATION,
                DEPOSIT));
    if (milestone == SpecMilestone.PHASE0) {
      types.add(BLOCK);
    } else {
      types.addAll(
          List.of(
              SYNC_COMMITTEE_MESSAGE,
              SYNC_COMMITTEE_SELECTION_PROOF,
              SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF));
    }
    if (milestone == SpecMilestone.GLOAS) {
      types.addAll(
          List.of(
              PAYLOAD_ATTESTATION_MESSAGE,
              PROPOSER_PREFERENCES,
              BUILDER_REQUEST_AUTH,
              EXECUTION_PAYLOAD_BID,
              EXECUTION_PAYLOAD_ENVELOPE));
    }
    return types;
  }

  @ParameterizedTest(name = "{0} {1} fork epoch {2}")
  @MethodSource("supportedRequests")
  void mappedRequestRootMatchesHandlerRoot(
      final Spec spec,
      final ArtifactType type,
      final UInt64 forkEpoch,
      final SpecMilestone milestone) {
    final Eth2SigningRequestBody body = new Requests(spec, milestone, forkEpoch).create(type);
    final Bytes expectedRoot = new Eth2SigningRoots(spec).compute(body);

    final SignRequest request = enclaveRequest(spec, body, expectedRoot);

    assertThat(Bytes.wrap(request.pubKey())).isEqualTo(PUB_KEY);
    assertThat(Bytes.wrap(request.signingRoot())).isEqualTo(expectedRoot);
    assertThat(Bytes.wrap(SignRequests.computeSigningRoot(request))).isEqualTo(expectedRoot);
  }

  @Test
  void theRequestCarriesTheHandlersSigningRootUnchanged() {
    final Spec spec = TestSpecFactory.createMinimal(SpecMilestone.DENEB);
    final Eth2SigningRequestBody body =
        new Requests(spec, SpecMilestone.DENEB, EPOCH).create(ATTESTATION);
    final Bytes otherRoot = Bytes32.fromHexStringLenient("0x01");

    final SignRequest request = enclaveRequest(spec, body, otherRoot);

    // the enclave checks this root against its own, so the mapper must not fill in its own
    assertThat(Bytes.wrap(request.signingRoot())).isEqualTo(otherRoot);
    assertThat(Bytes.wrap(SignRequests.computeSigningRoot(request))).isNotEqualTo(otherRoot);
  }

  @Test
  void genesisDomainRequestsCarryTheGenesisForkVersionAndAZeroRoot() {
    final Spec spec =
        TestSpecFactory.createMinimalWithCapellaDenebElectraFuluGloasAndHezeForkEpoch(
            UInt64.valueOf(2),
            UInt64.valueOf(3),
            UInt64.valueOf(4),
            UInt64.valueOf(5),
            UInt64.valueOf(6),
            UInt64.valueOf(7));
    final Requests requests = new Requests(spec, SpecMilestone.GLOAS, UInt64.ZERO);
    final byte[] genesisForkVersion =
        spec.getGenesisSpecConfig().getGenesisForkVersion().getWrappedBytes().toArray();
    for (final ArtifactType type : List.of(DEPOSIT, VALIDATOR_REGISTRATION, BUILDER_REQUEST_AUTH)) {
      final Eth2SigningRequestBody body = requests.create(type);
      final SignRequest request =
          enclaveRequest(spec, body, new Eth2SigningRoots(spec).compute(body));

      assertThat(request.forkVersion()).as(type.name()).isEqualTo(genesisForkVersion);
      assertThat(request.genesisValidatorsRoot()).as(type.name()).isEqualTo(new byte[32]);
    }
  }

  @Test
  void depositCarriesItsOwnGenesisForkVersion() {
    final Spec spec = TestSpecFactory.createMinimalPhase0();
    final Bytes4 otherNetwork = Bytes4.fromHexString("0x10000910");
    final tech.pegasys.teku.spec.datastructures.operations.DepositMessage random =
        new DataStructureUtil(spec).randomDepositMessage();
    final Eth2SigningRequestBody body =
        body(
            DEPOSIT,
            null,
            new DepositMessage(
                new BLSPubKey(random.getPubkey()),
                random.getWithdrawalCredentials(),
                random.getAmount(),
                otherNetwork));
    final Bytes expectedRoot = new Eth2SigningRoots(spec).compute(body);

    final SignRequest request = enclaveRequest(spec, body, expectedRoot);

    assertThat(Bytes.wrap(request.forkVersion())).isEqualTo(otherNetwork.getWrappedBytes());
    assertThat(Bytes.wrap(SignRequests.computeSigningRoot(request))).isEqualTo(expectedRoot);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("networksWithForks")
  void attestationForkVersionFollowsTargetEpoch(final Spec spec) {
    // slot's epoch is before the fork, target's is at it, so only the target picks current
    final ForkInfo forkInfo =
        new ForkInfo(new Fork(PREVIOUS_VERSION, CURRENT_VERSION, EPOCH.plus(1)), GVR);
    final DataStructureUtil data = new DataStructureUtil(spec);
    final AttestationData attestation =
        new AttestationData(
            spec.computeStartSlotAtEpoch(EPOCH).plus(1),
            UInt64.ZERO,
            data.randomBytes32(),
            new Checkpoint(EPOCH, data.randomBytes32()),
            new Checkpoint(EPOCH.plus(1), data.randomBytes32()));
    final Bytes expectedRoot =
        new SigningRootUtil(spec)
            .signingRootForSignAttestationData(
                attestation.asInternalAttestationData(), forkInfo.asInternalForkInfo());

    final SignRequest request =
        enclaveRequest(spec, body(ATTESTATION, forkInfo, attestation), expectedRoot);

    assertThat(Bytes.wrap(SignRequests.computeSigningRoot(request))).isEqualTo(expectedRoot);
  }

  static Stream<Arguments> networksWithForks() {
    return Stream.of(
        Arguments.of(
            Named.of(
                "minimal",
                TestSpecFactory.createMinimalWithCapellaDenebElectraFuluGloasAndHezeForkEpoch(
                    UInt64.valueOf(2),
                    UInt64.valueOf(3),
                    UInt64.valueOf(4),
                    UInt64.valueOf(5),
                    UInt64.valueOf(6),
                    UInt64.valueOf(7)))),
        Arguments.of(Named.of("mainnet", SpecFactory.create("mainnet"))));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("networksWithForks")
  void forkVersionMatchesTekuAcrossForks(final Spec spec) {
    final Eth2SigningInputsMapper mapper = new Eth2SigningInputsMapper(spec);
    final List<tech.pegasys.teku.spec.datastructures.state.Fork> forks =
        spec.getForkSchedule().getFullForkList().stream()
            .filter(fork -> !fork.getEpoch().equals(UInt64.MAX_VALUE))
            .toList();
    assertThat(forks.size()).isGreaterThan(5);
    for (final tech.pegasys.teku.spec.datastructures.state.Fork fork : forks) {
      final ForkInfo forkInfo = new ForkInfo(new Fork(fork), GVR);
      final List<UInt64> epochs =
          new ArrayList<>(List.of(UInt64.ZERO, fork.getEpoch(), fork.getEpoch().plus(1)));
      if (fork.getEpoch().isGreaterThan(UInt64.ZERO)) {
        epochs.add(fork.getEpoch().minus(1));
      }
      for (final UInt64 epoch : epochs) {
        assertThat(domain(spec, Domain.BEACON_ATTESTER, mapper.forkVersion(forkInfo, epoch)))
            .describedAs("attester domain at epoch %s for fork %s", epoch, fork)
            .isEqualTo(spec.getDomain(Domain.BEACON_ATTESTER, epoch, fork, GVR));
        assertThat(
                domain(
                    spec, Domain.VOLUNTARY_EXIT, mapper.voluntaryExitForkVersion(forkInfo, epoch)))
            .describedAs("exit domain at epoch %s for fork %s", epoch, fork)
            .isEqualTo(spec.getVoluntaryExitDomain(epoch, fork, GVR));
      }
    }
  }

  /**
   * The request an enclave key signs for {@code body}: the mapped inputs as the enclave gets them.
   */
  private SignRequest enclaveRequest(
      final Spec spec, final Eth2SigningRequestBody body, final Bytes signingRoot) {
    final Eth2SigningInputsMapper mapper = new Eth2SigningInputsMapper(spec);
    return new EnclaveSignRequestMapper()
        .map(PUB_KEY.toArray(), new Eth2SigningMessage(signingRoot, () -> mapper.map(body)));
  }

  private Bytes32 domain(final Spec spec, final Bytes4 domainType, final Bytes4 forkVersion) {
    return spec.getGenesisSpec().miscHelpers().computeDomain(domainType, forkVersion, GVR);
  }

  /** Builds a request body of each type with random content. */
  private static class Requests {
    private final Spec spec;
    private final SpecMilestone milestone;
    private final ForkInfo forkInfo;
    private final DataStructureUtil data;
    private final UInt64 slot;

    Requests(final Spec spec, final SpecMilestone milestone, final UInt64 forkEpoch) {
      this.spec = spec;
      this.milestone = milestone;
      this.forkInfo = new ForkInfo(new Fork(PREVIOUS_VERSION, CURRENT_VERSION, forkEpoch), GVR);
      this.data = new DataStructureUtil(spec);
      this.slot = spec.computeStartSlotAtEpoch(EPOCH).plus(1);
    }

    @SuppressWarnings("deprecation")
    Eth2SigningRequestBody create(final ArtifactType type) {
      return switch (type) {
        case BLOCK -> withFork(type, new BeaconBlockPhase0(data.randomBeaconBlock(slot)));
        case BLOCK_V2 -> {
          final tech.pegasys.teku.spec.datastructures.blocks.BeaconBlock block =
              data.randomBeaconBlock(slot);
          yield switch (milestone) {
            case PHASE0 ->
                withFork(type, new BlockRequest(milestone, new BeaconBlockPhase0(block)));
            case ALTAIR ->
                withFork(type, new BlockRequest(milestone, new BeaconBlockAltair(block)));
            default ->
                withFork(
                    type,
                    new BlockRequest(
                        milestone,
                        new BeaconBlockHeader(
                            tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader
                                .fromBlock(block))));
          };
        }
        case ATTESTATION ->
            withFork(
                type,
                new AttestationData(
                    slot,
                    UInt64.valueOf(3),
                    data.randomBytes32(),
                    new Checkpoint(EPOCH.minus(1), data.randomBytes32()),
                    new Checkpoint(EPOCH, data.randomBytes32())));
        case AGGREGATION_SLOT -> withFork(type, new AggregationSlot(slot));
        case AGGREGATE_AND_PROOF, AGGREGATE_AND_PROOF_V2 ->
            withFork(
                type,
                new AggregateAndProofV2(
                    type == AGGREGATE_AND_PROOF ? null : milestone,
                    new AggregateAndProof(data.randomAggregateAndProof(slot))));
        case RANDAO_REVEAL -> withFork(type, new RandaoReveal(EPOCH));
        case VOLUNTARY_EXIT -> withFork(type, new VoluntaryExit(EPOCH, UInt64.valueOf(7)));
        case DEPOSIT -> {
          final tech.pegasys.teku.spec.datastructures.operations.DepositMessage random =
              data.randomDepositMessage();
          yield body(
              type,
              null,
              new DepositMessage(
                  new BLSPubKey(random.getPubkey()),
                  random.getWithdrawalCredentials(),
                  random.getAmount(),
                  spec.getGenesisSpecConfig().getGenesisForkVersion()));
        }
        case VALIDATOR_REGISTRATION -> {
          final tech.pegasys.teku.spec.datastructures.builder.ValidatorRegistration random =
              data.randomValidatorRegistration();
          yield body(
              type,
              null,
              new ValidatorRegistration(
                  new Bytes20(random.getFeeRecipient().getWrappedBytes()),
                  random.getGasLimit(),
                  random.getTimestamp(),
                  new BLSPubKey(random.getPublicKey())));
        }
        case SYNC_COMMITTEE_MESSAGE ->
            withFork(type, new SyncCommitteeMessage(data.randomBytes32(), slot));
        case SYNC_COMMITTEE_SELECTION_PROOF ->
            withFork(type, new SyncAggregatorSelectionData(slot, UInt64.valueOf(2)));
        case SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF ->
            withFork(
                type,
                new ContributionAndProof(
                    spec.getSyncCommitteeUtilRequired(slot)
                        .createContributionAndProof(
                            UInt64.valueOf(11),
                            data.randomSyncCommitteeContribution(slot),
                            data.randomSignature())));
        case PAYLOAD_ATTESTATION_MESSAGE ->
            withFork(
                type,
                new VersionedRequest<>(
                    milestone,
                    new PayloadAttestationData(data.randomBytes32(), slot, true, false)));
        case PROPOSER_PREFERENCES ->
            withFork(
                type,
                new VersionedRequest<>(
                    milestone,
                    new ProposerPreferences(
                        data.randomBytes32(),
                        slot,
                        data.randomUInt64(),
                        data.randomEth1Address(),
                        data.randomUInt64())));
        case BUILDER_REQUEST_AUTH -> {
          final tech.pegasys.teku.spec.datastructures.builder.versions.gloas.BuilderRequestAuth
              random = data.randomBuilderRequestAuth();
          yield body(
              type,
              null,
              new VersionedRequest<>(
                  milestone,
                  new BuilderRequestAuth(random.getData().getBytes(), random.getSlot())));
        }
        case EXECUTION_PAYLOAD_BID -> {
          // the one-argument overload picks its own slot
          final var random =
              data.randomExecutionPayloadBid(
                  data.randomBytes32(),
                  slot,
                  data.randomUInt64(),
                  data.randomUInt64(),
                  data.randomUInt64());
          yield withFork(
              type,
              new VersionedRequest<>(
                  milestone,
                  new ExecutionPayloadBid(
                      random.getParentBlockHash(),
                      random.getParentBlockRoot(),
                      random.getBlockHash(),
                      random.getPrevRandao(),
                      new Bytes20(random.getFeeRecipient().getWrappedBytes()),
                      random.getGasLimit(),
                      random.getBuilderIndex(),
                      random.getSlot(),
                      random.getValue(),
                      random.getExecutionPayment(),
                      random.getBlobKzgCommitments().stream()
                          .map(c -> new KZGCommitment(c.getKZGCommitment()))
                          .toList(),
                      random.getExecutionRequestsRoot())));
        }
        case EXECUTION_PAYLOAD_ENVELOPE -> {
          final var random = data.randomExecutionPayloadEnvelope(slot);
          yield withFork(
              type,
              new VersionedRequest<>(
                  milestone,
                  new ExecutionPayloadEnvelope(
                      new ExecutionPayloadGloas(random.getPayload()),
                      new ExecutionRequests(random.getExecutionRequests()),
                      random.getBuilderIndex(),
                      random.getBeaconBlockRoot(),
                      random.getParentBeaconBlockRoot())));
        }
        default -> throw new IllegalArgumentException("Unsupported type " + type);
      };
    }

    private Eth2SigningRequestBody withFork(final ArtifactType type, final Object payload) {
      return body(type, forkInfo, payload);
    }
  }

  @SuppressWarnings({"unchecked", "deprecation"})
  private static Eth2SigningRequestBody body(
      final ArtifactType type, final ForkInfo forkInfo, final Object payload) {
    return new Eth2SigningRequestBody(
        type,
        null,
        forkInfo,
        type == BLOCK ? (BeaconBlock) payload : null,
        type == BLOCK_V2 ? (BlockRequest) payload : null,
        type == ATTESTATION ? (AttestationData) payload : null,
        type == AGGREGATION_SLOT ? (AggregationSlot) payload : null,
        type == AGGREGATE_AND_PROOF || type == AGGREGATE_AND_PROOF_V2
            ? (AggregateAndProofV2) payload
            : null,
        type == VOLUNTARY_EXIT ? (VoluntaryExit) payload : null,
        type == RANDAO_REVEAL ? (RandaoReveal) payload : null,
        type == DEPOSIT ? (DepositMessage) payload : null,
        type == SYNC_COMMITTEE_MESSAGE ? (SyncCommitteeMessage) payload : null,
        type == SYNC_COMMITTEE_SELECTION_PROOF ? (SyncAggregatorSelectionData) payload : null,
        type == SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF ? (ContributionAndProof) payload : null,
        type == VALIDATOR_REGISTRATION ? (ValidatorRegistration) payload : null,
        type == EXECUTION_PAYLOAD_BID ? (VersionedRequest<ExecutionPayloadBid>) payload : null,
        type == EXECUTION_PAYLOAD_ENVELOPE
            ? (VersionedRequest<ExecutionPayloadEnvelope>) payload
            : null,
        type == PAYLOAD_ATTESTATION_MESSAGE
            ? (VersionedRequest<PayloadAttestationData>) payload
            : null,
        type == PROPOSER_PREFERENCES ? (VersionedRequest<ProposerPreferences>) payload : null,
        type == BUILDER_REQUEST_AUTH ? (VersionedRequest<BuilderRequestAuth>) payload : null);
  }
}
