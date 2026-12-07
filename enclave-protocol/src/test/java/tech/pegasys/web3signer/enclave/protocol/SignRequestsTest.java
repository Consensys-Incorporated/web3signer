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
import tech.pegasys.web3signer.enclave.protocol.SignRequests.ObjectRoot;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignPayload;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;

import java.io.IOException;
import java.util.List;
import java.util.Random;

import org.junit.jupiter.api.Test;

class SignRequestsTest {
  private final Random random = new Random(11);
  private final KeySettings settings =
      KeySettings.of(bytes(32).toArray(), bytes(4).toArray(), true, true, bytes(20).toArray());

  private ByteVector bytes(final int size) {
    final byte[] value = new byte[size];
    random.nextBytes(value);
    return ByteVector.of(value);
  }

  private SignRequest request(final SignPayload payload) {
    return new SignRequest(bytes(48), bytes(4), bytes(32), payload, bytes(32));
  }

  private SignRequest block() {
    return request(
        new BeaconBlockHeader(
            random.nextLong(), random.nextLong(), bytes(32), bytes(32), bytes(32)));
  }

  private SignRequest attestation() {
    return request(
        new AttestationData(
            random.nextLong(),
            random.nextLong(),
            bytes(32),
            new Checkpoint(random.nextLong(), bytes(32)),
            new Checkpoint(random.nextLong(), bytes(32))));
  }

  private SignRequest registration() {
    return request(
        new ValidatorRegistration(bytes(20), random.nextLong(), random.nextLong(), bytes(48)));
  }

  private SignRequest preferences() {
    return request(
        new ProposerPreferences(
            bytes(32), random.nextLong(), random.nextLong(), bytes(20), random.nextLong()));
  }

  private SignRequest objectRoot(final SignType type) {
    return request(new ObjectRoot(type, bytes(32)));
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
      final SignRequest request = objectRoot(type);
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
      bad[84] = (byte) code; // the type follows the public key and the fork fields
      assertThatThrownBy(() -> SignRequests.decode(Protocol.SIGN, bad))
          .isInstanceOf(IOException.class);
    }
  }

  @Test
  void genesisDomainIgnoresRequestForkFields() {
    final SignRequest base = objectRoot(SignType.DEPOSIT);
    for (final SignType type : new SignType[] {SignType.DEPOSIT, SignType.BUILDER_REQUEST_AUTH}) {
      final SignPayload payload = new ObjectRoot(type, bytes(32));
      final ByteVector random1 =
          SignRequests.computeSigningRoot(
              new SignRequest(bytes(48), bytes(4), bytes(32), payload, base.signingRoot()),
              settings);
      final ByteVector zeros =
          SignRequests.computeSigningRoot(
              new SignRequest(
                  bytes(48),
                  ByteVector.zeros(4),
                  ByteVector.zeros(32),
                  payload,
                  base.signingRoot()),
              settings);
      assertThat(random1).isEqualTo(zeros);
      assertThat(random1)
          .isEqualTo(
              Eth2Containers.signingRoot(
                  payload.hashTreeRoot(),
                  Eth2Containers.domain(
                      type.domainType(), settings.genesisForkVersion(), ByteVector.zeros(32))));
    }
  }

  @Test
  void validatorRegistrationUsesApplicationBuilderWithTheGenesisForkVersion() {
    final SignRequest request = registration();
    assertThat(SignRequests.computeSigningRoot(request, settings))
        .isEqualTo(
            Eth2Containers.signingRoot(
                request.payload().hashTreeRoot(),
                Eth2Containers.domain(
                    ByteVector.of(new byte[] {0, 0, 0, 1}),
                    settings.genesisForkVersion(),
                    ByteVector.zeros(32))));
  }

  @Test
  void domainTypeFollowsThePayload() {
    assertThat(block().payload().domainType()).isEqualTo(ByteVector.zeros(4));
    assertThat(attestation().payload().domainType())
        .isEqualTo(ByteVector.of(new byte[] {1, 0, 0, 0}));
    assertThat(preferences().payload().domainType())
        .isEqualTo(ByteVector.of(new byte[] {0x0D, 0, 0, 0}));
    assertThat(block().payload().genesisDomain()).isFalse();
    assertThat(preferences().payload().genesisDomain()).isFalse();
    assertThat(registration().payload().genesisDomain()).isTrue();
  }

  @Test
  void otherPayloadsUseTheRequestsForkFields() {
    final SignRequest request = objectRoot(SignType.RANDAO_REVEAL);
    assertThat(SignRequests.computeSigningRoot(request, settings))
        .isEqualTo(
            Eth2Containers.signingRoot(
                request.payload().hashTreeRoot(),
                Eth2Containers.domain(
                    SignType.RANDAO_REVEAL.domainType(),
                    request.forkVersion(),
                    request.genesisValidatorsRoot())));
  }

  @Test
  void sizesAreChecked() {
    assertThatThrownBy(
            () ->
                new SignRequest(
                    bytes(47),
                    bytes(4),
                    bytes(32),
                    new ObjectRoot(SignType.RANDAO_REVEAL, bytes(32)),
                    bytes(32)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("pubKey is 47 bytes, expected 48");
  }
}
