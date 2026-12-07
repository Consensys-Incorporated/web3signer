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
import static tech.pegasys.web3signer.enclave.protocol.TestSignRequests.randomAttestationData;
import static tech.pegasys.web3signer.enclave.protocol.TestSignRequests.randomHeader;
import static tech.pegasys.web3signer.enclave.protocol.TestSignRequests.randomPreferences;
import static tech.pegasys.web3signer.enclave.protocol.TestSignRequests.randomRegistration;
import static tech.pegasys.web3signer.enclave.protocol.TestSignRequests.randomRequest;
import static tech.pegasys.web3signer.enclave.protocol.TestSignRequests.randomVector;

import tech.pegasys.web3signer.enclave.protocol.SignRequests.ObjectRoot;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

import org.junit.jupiter.api.Test;

class SignRequestsTest {
  private final Random random = new Random(11);

  private SignRequest block() {
    return randomRequest(random, randomHeader(random));
  }

  private SignRequest objectRoot(final SignType type) {
    return randomRequest(random, new ObjectRoot(type, randomVector(random, 32)));
  }

  private List<SignRequest> oneOfEach() {
    return List.of(
        block(),
        randomRequest(random, randomAttestationData(random)),
        randomRequest(random, randomRegistration(random, randomVector(random, 48))),
        randomRequest(random, randomPreferences(random)),
        objectRoot(SignType.DEPOSIT));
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
    assertThatThrownBy(() -> SignRequests.decode(Protocol.SIGN_BLOCK, Arrays.copyOf(body, 227)))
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
  void sizesAreChecked() {
    assertThatThrownBy(
            () ->
                new SignRequest(
                    randomVector(random, 47),
                    randomVector(random, 4),
                    randomVector(random, 32),
                    new ObjectRoot(SignType.RANDAO_REVEAL, randomVector(random, 32)),
                    randomVector(random, 32)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("pubKey is 47 bytes, expected 48");
  }
}
