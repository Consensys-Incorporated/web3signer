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
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.AGGREGATE_AND_PROOF;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.AGGREGATE_AND_PROOF_V2;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.AGGREGATION_SLOT;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.ATTESTATION;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.BLOCK;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.BLOCK_V2;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.BUILDER_REQUEST_AUTH;
import static tech.pegasys.web3signer.core.service.http.ArtifactType.DEPOSIT;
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
import tech.pegasys.teku.spec.logic.common.util.SyncCommitteeUtil;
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
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.VoluntaryExit;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.altair.BeaconBlockAltair;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.altair.ContributionAndProof;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas.BuilderRequestAuth;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas.PayloadAttestationData;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.gloas.ProposerPreferences;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.phase0.BeaconBlockPhase0;
import tech.pegasys.web3signer.core.util.DepositSigningRootUtil;
import tech.pegasys.web3signer.enclave.protocol.ByteVector;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers;
import tech.pegasys.web3signer.enclave.protocol.KeySettings;
import tech.pegasys.web3signer.enclave.protocol.SignRequests;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

class EnclaveSignRequestMapperTest {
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
              SpecMilestone.DENEB,
              SpecMilestone.GLOAS)) {
        final Spec spec =
            network.equals("minimal")
                ? TestSpecFactory.createMinimal(milestone)
                : TestSpecFactory.createMainnet(milestone);
        for (final ArtifactType type : typesAt(milestone)) {
          // the object's epoch is at the fork, then one before it
          for (final UInt64 forkEpoch : List.of(EPOCH, EPOCH.plus(1))) {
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
          List.of(PAYLOAD_ATTESTATION_MESSAGE, PROPOSER_PREFERENCES, BUILDER_REQUEST_AUTH));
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
    final RequestAndRoot expected = new Requests(spec, milestone, forkEpoch).create(type);
    final KeySettings settings =
        KeySettings.of(
            GVR.toArray(),
            spec.getGenesisSpecConfig().getGenesisForkVersion().getWrappedBytes().toArray(),
            true,
            true,
            null);

    final SignRequest request =
        new EnclaveSignRequestMapper(spec).map(expected.body(), PUB_KEY, expected.root());

    assertThat(Bytes.wrap(request.pubKey().toArray())).isEqualTo(PUB_KEY);
    assertThat(Bytes.wrap(request.signingRoot().toArray())).isEqualTo(expected.root());
    assertThat(Bytes.wrap(SignRequests.computeSigningRoot(request, settings).toArray()))
        .isEqualTo(expected.root());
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
    final KeySettings settings =
        KeySettings.of(
            GVR.toArray(),
            spec.getGenesisSpecConfig().getGenesisForkVersion().getWrappedBytes().toArray(),
            false,
            false,
            null);

    final SignRequest request =
        new EnclaveSignRequestMapper(spec)
            .map(body(ATTESTATION, forkInfo, attestation), PUB_KEY, expectedRoot);

    assertThat(Bytes.wrap(SignRequests.computeSigningRoot(request, settings).toArray()))
        .isEqualTo(expectedRoot);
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
    final EnclaveSignRequestMapper mapper = new EnclaveSignRequestMapper(spec);
    final List<tech.pegasys.teku.spec.datastructures.state.Fork> forks =
        spec.getForkSchedule().getFullForkList().stream()
            .filter(fork -> !fork.getEpoch().equals(UInt64.MAX_VALUE))
            .toList();
    assertThat(forks.size()).isGreaterThan(5);
    for (final tech.pegasys.teku.spec.datastructures.state.Fork fork : forks) {
      final ForkInfo forkInfo = new ForkInfo(new Fork(fork), GVR);
      final List<UInt64> epochs = new ArrayList<>(List.of(UInt64.ZERO, fork.getEpoch()));
      if (fork.getEpoch().isGreaterThan(UInt64.ZERO)) {
        epochs.add(fork.getEpoch().minus(1));
      }
      for (final UInt64 epoch : epochs) {
        assertThat(domain(Domain.BEACON_ATTESTER, mapper.forkVersion(forkInfo, epoch)))
            .describedAs("attester domain at epoch %s for fork %s", epoch, fork)
            .isEqualTo(spec.getDomain(Domain.BEACON_ATTESTER, epoch, fork, GVR));
        assertThat(domain(Domain.VOLUNTARY_EXIT, mapper.voluntaryExitForkVersion(forkInfo, epoch)))
            .describedAs("exit domain at epoch %s for fork %s", epoch, fork)
            .isEqualTo(spec.getVoluntaryExitDomain(epoch, fork, GVR));
      }
    }
  }

  @ParameterizedTest
  @EnumSource(names = {"EXECUTION_PAYLOAD_BID", "EXECUTION_PAYLOAD_ENVELOPE"})
  void builderTypesAreUnsupported(final ArtifactType type) {
    final EnclaveSignRequestMapper mapper =
        new EnclaveSignRequestMapper(TestSpecFactory.createMinimalGloas());
    final Eth2SigningRequestBody body = body(type, null, null);

    assertThatThrownBy(() -> mapper.map(body, PUB_KEY, Bytes32.ZERO))
        .isInstanceOf(UnsupportedOperationException.class)
        .hasMessage("Enclave keys do not sign " + type);
  }

  private static Bytes32 domain(final Bytes4 domainType, final Bytes4 forkVersion) {
    return Bytes32.wrap(
        Eth2Containers.domain(
                ByteVector.of(domainType.getWrappedBytes().toArray()),
                ByteVector.of(forkVersion.getWrappedBytes().toArray()),
                ByteVector.of(GVR.toArray()))
            .toArray());
  }

  private record RequestAndRoot(Eth2SigningRequestBody body, Bytes root) {}

  /** Builds each body and its root with Teku, the way the handler does. */
  private static class Requests {
    private final Spec spec;
    private final SpecMilestone milestone;
    private final ForkInfo forkInfo;
    private final tech.pegasys.teku.spec.datastructures.state.ForkInfo tekuForkInfo;
    private final DataStructureUtil data;
    private final SigningRootUtil signingRootUtil;
    private final UInt64 slot;

    Requests(final Spec spec, final SpecMilestone milestone, final UInt64 forkEpoch) {
      this.spec = spec;
      this.milestone = milestone;
      this.forkInfo = new ForkInfo(new Fork(PREVIOUS_VERSION, CURRENT_VERSION, forkEpoch), GVR);
      this.tekuForkInfo = forkInfo.asInternalForkInfo();
      this.data = new DataStructureUtil(spec);
      this.signingRootUtil = new SigningRootUtil(spec);
      this.slot = spec.computeStartSlotAtEpoch(EPOCH).plus(1);
    }

    @SuppressWarnings("deprecation")
    RequestAndRoot create(final ArtifactType type) {
      return switch (type) {
        case BLOCK -> {
          final BeaconBlock block = new BeaconBlockPhase0(data.randomBeaconBlock(slot));
          yield withRoot(
              type,
              block,
              signingRootUtil.signingRootForSignBlock(
                  block.asInternalBeaconBlock(spec), tekuForkInfo));
        }
        case BLOCK_V2 -> {
          final tech.pegasys.teku.spec.datastructures.blocks.BeaconBlock block =
              data.randomBeaconBlock(slot);
          yield switch (milestone) {
            case PHASE0, ALTAIR -> {
              final BeaconBlock schemaBlock =
                  milestone == SpecMilestone.PHASE0
                      ? new BeaconBlockPhase0(block)
                      : new BeaconBlockAltair(block);
              yield withRoot(
                  type,
                  new BlockRequest(milestone, schemaBlock),
                  signingRootUtil.signingRootForSignBlock(
                      schemaBlock.asInternalBeaconBlock(spec), tekuForkInfo));
            }
            default -> {
              final BeaconBlockHeader header =
                  new BeaconBlockHeader(
                      tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader.fromBlock(
                          block));
              yield withRoot(
                  type,
                  new BlockRequest(milestone, header),
                  signingRootUtil.signingRootForSignBlockHeader(
                      header.asInternalBeaconBlockHeader(), tekuForkInfo));
            }
          };
        }
        case ATTESTATION -> {
          final AttestationData attestation =
              new AttestationData(
                  slot,
                  UInt64.valueOf(3),
                  data.randomBytes32(),
                  new Checkpoint(EPOCH.minus(1), data.randomBytes32()),
                  new Checkpoint(EPOCH, data.randomBytes32()));
          yield withRoot(
              type,
              attestation,
              signingRootUtil.signingRootForSignAttestationData(
                  attestation.asInternalAttestationData(), tekuForkInfo));
        }
        case AGGREGATION_SLOT ->
            withRoot(
                type,
                new AggregationSlot(slot),
                signingRootUtil.signingRootForSignAggregationSlot(slot, tekuForkInfo));
        case AGGREGATE_AND_PROOF, AGGREGATE_AND_PROOF_V2 -> {
          final AggregateAndProof aggregateAndProof =
              new AggregateAndProof(data.randomAggregateAndProof(slot));
          yield withRoot(
              type,
              new AggregateAndProofV2(
                  type == AGGREGATE_AND_PROOF ? null : milestone, aggregateAndProof),
              signingRootUtil.signingRootForSignAggregateAndProof(
                  aggregateAndProof.asInternalAggregateAndProof(spec), tekuForkInfo));
        }
        case RANDAO_REVEAL ->
            withRoot(
                type,
                new RandaoReveal(EPOCH),
                signingRootUtil.signingRootForRandaoReveal(EPOCH, tekuForkInfo));
        case VOLUNTARY_EXIT -> {
          final VoluntaryExit exit = new VoluntaryExit(EPOCH, UInt64.valueOf(7));
          yield withRoot(
              type,
              exit,
              signingRootUtil.signingRootForSignVoluntaryExit(
                  exit.asInternalVoluntaryExit(), tekuForkInfo));
        }
        case DEPOSIT -> {
          final Bytes4 genesisForkVersion = spec.getGenesisSpecConfig().getGenesisForkVersion();
          final tech.pegasys.teku.spec.datastructures.operations.DepositMessage random =
              data.randomDepositMessage();
          final DepositMessage deposit =
              new DepositMessage(
                  new BLSPubKey(random.getPubkey()),
                  random.getWithdrawalCredentials(),
                  random.getAmount(),
                  genesisForkVersion);
          yield new RequestAndRoot(
              body(type, null, deposit),
              DepositSigningRootUtil.computeSigningRoot(
                  deposit.asInternalDepositMessage(),
                  DepositSigningRootUtil.computeDomain(
                      Domain.DEPOSIT, genesisForkVersion, Bytes32.ZERO)));
        }
        case VALIDATOR_REGISTRATION -> {
          final tech.pegasys.teku.spec.datastructures.builder.ValidatorRegistration random =
              data.randomValidatorRegistration();
          final ValidatorRegistration registration =
              new ValidatorRegistration(
                  new Bytes20(random.getFeeRecipient().getWrappedBytes()),
                  random.getGasLimit(),
                  random.getTimestamp(),
                  new BLSPubKey(random.getPublicKey()));
          yield new RequestAndRoot(
              body(type, null, registration),
              signingRootUtil.signingRootForValidatorRegistration(
                  registration.asInternalValidatorRegistration()));
        }
        case SYNC_COMMITTEE_MESSAGE -> {
          final Bytes32 blockRoot = data.randomBytes32();
          yield withRoot(
              type,
              new SyncCommitteeMessage(blockRoot, slot),
              syncCommitteeUtil()
                  .getSyncCommitteeMessageSigningRoot(
                      blockRoot, spec.computeEpochAtSlot(slot), tekuForkInfo));
        }
        case SYNC_COMMITTEE_SELECTION_PROOF -> {
          final UInt64 subcommitteeIndex = UInt64.valueOf(2);
          yield withRoot(
              type,
              new SyncAggregatorSelectionData(slot, subcommitteeIndex),
              syncCommitteeUtil()
                  .getSyncAggregatorSelectionDataSigningRoot(
                      syncCommitteeUtil()
                          .createSyncAggregatorSelectionData(slot, subcommitteeIndex),
                      tekuForkInfo));
        }
        case SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF -> {
          final tech.pegasys.teku.spec.datastructures.operations.versions.altair
                  .ContributionAndProof
              contributionAndProof =
                  syncCommitteeUtil()
                      .createContributionAndProof(
                          UInt64.valueOf(11),
                          data.randomSyncCommitteeContribution(slot),
                          data.randomSignature());
          yield withRoot(
              type,
              new ContributionAndProof(contributionAndProof),
              syncCommitteeUtil()
                  .getContributionAndProofSigningRoot(contributionAndProof, tekuForkInfo));
        }
        case PAYLOAD_ATTESTATION_MESSAGE -> {
          final PayloadAttestationData payloadAttestation =
              new PayloadAttestationData(data.randomBytes32(), slot, true, false);
          yield withRoot(
              type,
              new VersionedRequest<>(milestone, payloadAttestation),
              signingRootUtil.signingRootForSignPayloadAttestationData(
                  payloadAttestation.asInternalPayloadAttestationData(spec.forMilestone(milestone)),
                  tekuForkInfo));
        }
        case PROPOSER_PREFERENCES -> {
          final ProposerPreferences preferences =
              new ProposerPreferences(
                  data.randomBytes32(),
                  slot,
                  data.randomUInt64(),
                  data.randomEth1Address(),
                  data.randomUInt64());
          yield withRoot(
              type,
              new VersionedRequest<>(milestone, preferences),
              signingRootUtil.signingRootForSignProposerPreferences(
                  preferences.asInternalProposerPreferences(spec.forMilestone(milestone)),
                  tekuForkInfo));
        }
        case BUILDER_REQUEST_AUTH -> {
          final tech.pegasys.teku.spec.datastructures.builder.versions.gloas.BuilderRequestAuth
              random = data.randomBuilderRequestAuth();
          final BuilderRequestAuth auth =
              new BuilderRequestAuth(random.getData().getBytes(), random.getSlot());
          yield new RequestAndRoot(
              body(type, null, new VersionedRequest<>(milestone, auth)),
              signingRootUtil.signingRootForSignBuilderRequestAuth(
                  auth.asInternalBuilderRequestAuth()));
        }
        default -> throw new IllegalArgumentException("Unsupported type " + type);
      };
    }

    private SyncCommitteeUtil syncCommitteeUtil() {
      return spec.getSyncCommitteeUtilRequired(slot);
    }

    private RequestAndRoot withRoot(
        final ArtifactType type, final Object payload, final Bytes root) {
      return new RequestAndRoot(body(type, forkInfo, payload), root);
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
        null,
        null,
        type == PAYLOAD_ATTESTATION_MESSAGE
            ? (VersionedRequest<PayloadAttestationData>) payload
            : null,
        type == PROPOSER_PREFERENCES ? (VersionedRequest<ProposerPreferences>) payload : null,
        type == BUILDER_REQUEST_AUTH ? (VersionedRequest<BuilderRequestAuth>) payload : null);
  }
}
