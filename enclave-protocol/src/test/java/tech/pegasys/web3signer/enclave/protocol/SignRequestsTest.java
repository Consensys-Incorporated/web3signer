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
package tech.pegasys.web3signer.enclave.protocol;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.AttestationData;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.BeaconBlockHeader;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.Checkpoint;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.ProposerPreferences;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.ValidatorRegistration;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignAttestation;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignBlock;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignObjectRoot;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignProposerPreferences;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignValidatorRegistration;

import java.io.IOException;
import java.util.List;
import java.util.Random;

import org.junit.jupiter.api.Test;

class SignRequestsTest {
  private final Random random = new Random(11);
  private final KeySettings settings = KeySettings.of(bytes(32), bytes(4), true, true, bytes(20));

  private byte[] bytes(final int size) {
    final byte[] value = new byte[size];
    random.nextBytes(value);
    return value;
  }

  private SignBlock block() {
    return new SignBlock(
        bytes(48),
        bytes(4),
        bytes(32),
        new BeaconBlockHeader(
            random.nextLong(), random.nextLong(), bytes(32), bytes(32), bytes(32)),
        bytes(32));
  }

  private SignAttestation attestation() {
    return new SignAttestation(
        bytes(48),
        bytes(4),
        bytes(32),
        new AttestationData(
            random.nextLong(),
            random.nextLong(),
            bytes(32),
            new Checkpoint(random.nextLong(), bytes(32)),
            new Checkpoint(random.nextLong(), bytes(32))),
        bytes(32));
  }

  private SignValidatorRegistration registration() {
    return new SignValidatorRegistration(
        bytes(48),
        new ValidatorRegistration(bytes(20), random.nextLong(), random.nextLong(), bytes(48)),
        bytes(32));
  }

  private SignProposerPreferences preferences() {
    return new SignProposerPreferences(
        bytes(48),
        bytes(4),
        bytes(32),
        new ProposerPreferences(
            bytes(32), random.nextLong(), random.nextLong(), bytes(20), random.nextLong()),
        bytes(32));
  }

  private SignObjectRoot objectRoot(final SignType type) {
    return new SignObjectRoot(bytes(48), type, bytes(4), bytes(32), bytes(32), bytes(32));
  }

  private List<SignRequest> oneOfEach() {
    return List.of(
        block(), attestation(), registration(), preferences(), objectRoot(SignType.DEPOSIT));
  }

  @Test
  void everyRequestRoundTrips() throws IOException {
    for (final SignRequest request : oneOfEach()) {
      assertThat(SignRequests.decode(request.opcode(), SignRequests.encode(request)))
          .isEqualTo(request);
    }
    for (final SignType type : SignType.values()) {
      final SignObjectRoot request = objectRoot(type);
      assertThat(SignRequests.decode(Protocol.SIGN, SignRequests.encode(request)))
          .isEqualTo(request);
    }
  }

  @Test
  void bodySizesMatchTheLimits() {
    for (final SignRequest request : oneOfEach()) {
      assertThat(SignRequests.encode(request))
          .as(Protocol.opcodeName(request.opcode()))
          .hasSize(Protocol.maxRequestBodySize(request.opcode()));
    }
  }

  @Test
  void bodyOfAnotherSizeIsMalformed() throws IOException {
    final byte[] body = SignRequests.encode(block());
    assertThatThrownBy(() -> SignRequests.decode(Protocol.SIGN_BLOCK, new byte[body.length + 1]))
        .isInstanceOf(IOException.class);
    assertThatThrownBy(
            () -> SignRequests.decode(Protocol.SIGN_BLOCK, java.util.Arrays.copyOf(body, 227)))
        .isInstanceOf(IOException.class);
    assertThatThrownBy(() -> SignRequests.decode(Protocol.STATUS, body))
        .isInstanceOf(IOException.class);
  }

  @Test
  void unknownTypeIsMalformed() {
    final byte[] body = SignRequests.encode(objectRoot(SignType.DEPOSIT));
    for (final int code : new int[] {0, 11}) {
      final byte[] bad = body.clone();
      bad[48] = (byte) code; // the type follows the public key
      assertThatThrownBy(() -> SignRequests.decode(Protocol.SIGN, bad))
          .isInstanceOf(IOException.class);
    }
  }

  @Test
  void genesisDomainIgnoresRequestForkFields() {
    final byte[] objectRoot = bytes(32);
    final byte[] signingRoot = bytes(32);
    for (final SignType type : new SignType[] {SignType.DEPOSIT, SignType.BUILDER_REQUEST_AUTH}) {
      final byte[] random1 =
          SignRequests.computeSigningRoot(
              new SignObjectRoot(bytes(48), type, bytes(4), bytes(32), objectRoot, signingRoot),
              settings);
      final byte[] zeros =
          SignRequests.computeSigningRoot(
              new SignObjectRoot(
                  bytes(48), type, new byte[4], new byte[32], objectRoot, signingRoot),
              settings);
      assertThat(random1).isEqualTo(zeros);
      assertThat(random1)
          .isEqualTo(
              Eth2Containers.signingRoot(
                  objectRoot,
                  Eth2Containers.domain(
                      type.domainType(), settings.genesisForkVersion(), new byte[32])));
    }
  }

  @Test
  void validatorRegistrationUsesApplicationBuilderWithTheGenesisForkVersion() {
    final SignValidatorRegistration request = registration();
    assertThat(SignRequests.computeSigningRoot(request, settings))
        .isEqualTo(
            Eth2Containers.signingRoot(
                request.registration().hashTreeRoot(),
                Eth2Containers.domain(
                    new byte[] {0, 0, 0, 1}, settings.genesisForkVersion(), new byte[32])));
  }

  @Test
  void otherTypesUseTheRequestsForkFields() {
    final SignObjectRoot request = objectRoot(SignType.RANDAO_REVEAL);
    assertThat(SignRequests.computeSigningRoot(request, settings))
        .isEqualTo(
            Eth2Containers.signingRoot(
                request.objectRoot(),
                Eth2Containers.domain(
                    SignType.RANDAO_REVEAL.domainType(),
                    request.forkVersion(),
                    request.genesisValidatorsRoot())));
  }

  @Test
  void recordsCopyAndCompareArraysByContent() throws IOException {
    final byte[] pubKey = bytes(48);
    final SignObjectRoot request =
        new SignObjectRoot(
            pubKey, SignType.RANDAO_REVEAL, bytes(4), bytes(32), bytes(32), bytes(32));
    final byte[] before = request.pubKey();
    pubKey[0]++;
    assertThat(request.pubKey()).isEqualTo(before);
    request.pubKey()[0]++;
    assertThat(request.pubKey()).isEqualTo(before);
    assertThat(request)
        .hasSameHashCodeAs(SignRequests.decode(Protocol.SIGN, SignRequests.encode(request)));
    assertThatThrownBy(
            () ->
                new SignObjectRoot(
                    bytes(47), SignType.RANDAO_REVEAL, bytes(4), bytes(32), bytes(32), bytes(32)))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
