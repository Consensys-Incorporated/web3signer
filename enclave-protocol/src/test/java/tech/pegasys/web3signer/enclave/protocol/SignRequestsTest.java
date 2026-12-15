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

import static java.util.Map.entry;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static tech.pegasys.web3signer.enclave.protocol.TestSignRequests.randomAttestationData;
import static tech.pegasys.web3signer.enclave.protocol.TestSignRequests.randomBytes;
import static tech.pegasys.web3signer.enclave.protocol.TestSignRequests.randomHeader;
import static tech.pegasys.web3signer.enclave.protocol.TestSignRequests.randomRequest;

import tech.pegasys.web3signer.enclave.protocol.Containers.AttestationData;
import tech.pegasys.web3signer.enclave.protocol.Containers.BeaconBlockHeader;
import tech.pegasys.web3signer.enclave.protocol.Containers.Checkpoint;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.ObjectRoot;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Random;

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;

class SignRequestsTest {
  /** The sign type follows the public key and the fork fields. */
  private static final int TYPE_OFFSET =
      Protocol.PUBLIC_KEY_SIZE + Protocol.FORK_VERSION_SIZE + Protocol.ROOT_SIZE;

  private final Random random = new Random(11);

  private SignRequest block() {
    return randomRequest(random, randomHeader(random));
  }

  private SignRequest objectRoot(final SignType type) {
    return randomRequest(random, new ObjectRoot(type, randomBytes(random, 32)));
  }

  private List<SignRequest> oneOfEach() {
    return List.of(
        block(),
        randomRequest(random, randomAttestationData(random)),
        objectRoot(SignType.DEPOSIT));
  }

  @Test
  void everyRequestRoundTrips() throws IOException {
    for (final SignRequest request : oneOfEach()) {
      assertThat(SignRequests.decode(request.opcode(), SignRequests.encode(request)))
          .usingRecursiveComparison()
          .isEqualTo(request);
    }
    for (final SignType type : SignType.values()) {
      final SignRequest request = objectRoot(type);
      assertThat(SignRequests.decode(Protocol.SIGN_OBJECT_ROOT, SignRequests.encode(request)))
          .usingRecursiveComparison()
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
            () -> SignRequests.decode(Protocol.SIGN_BLOCK, Arrays.copyOf(body, body.length - 1)))
        .isInstanceOf(IOException.class);
    assertThatThrownBy(() -> SignRequests.decode(Protocol.STATUS, body))
        .isInstanceOf(IOException.class);
  }

  @Test
  void unknownTypeIsUnsupported() {
    final byte[] body = SignRequests.encode(objectRoot(SignType.DEPOSIT));
    for (final int code : new int[] {0, 14}) {
      final byte[] bad = body.clone();
      bad[TYPE_OFFSET] = (byte) code;
      assertThatThrownBy(() -> SignRequests.decode(Protocol.SIGN_OBJECT_ROOT, bad))
          .isInstanceOf(UnsupportedSignTypeException.class)
          .hasMessage("unsupported sign type " + code);
    }
  }

  @Test
  void bodyOfAnotherSizeIsMalformedEvenWithAnUnknownType() {
    final byte[] body = SignRequests.encode(objectRoot(SignType.DEPOSIT));
    body[TYPE_OFFSET] = 0;
    for (final byte[] bad :
        List.of(Arrays.copyOf(body, body.length + 1), Arrays.copyOf(body, body.length - 1))) {
      assertThatThrownBy(() -> SignRequests.decode(Protocol.SIGN_OBJECT_ROOT, bad))
          .isInstanceOf(IOException.class)
          .isNotInstanceOf(UnsupportedSignTypeException.class);
    }
  }

  @Test
  void everyFieldSizeIsChecked() {
    final byte[] key = new byte[48];
    final byte[] fork = new byte[4];
    final byte[] root = new byte[32];
    final byte[] shortRoot = new byte[31];
    final ObjectRoot payload = new ObjectRoot(SignType.RANDAO_REVEAL, root);
    final Checkpoint checkpoint = new Checkpoint(0, root);
    final List<Map.Entry<String, ThrowingCallable>> refused =
        List.of(
            entry(
                "pubKey is 47 bytes, expected 48",
                () -> new SignRequest(new byte[47], fork, root, payload, root)),
            entry(
                "forkVersion is 3 bytes, expected 4",
                () -> new SignRequest(key, new byte[3], root, payload, root)),
            entry(
                "genesisValidatorsRoot is 31 bytes, expected 32",
                () -> new SignRequest(key, fork, shortRoot, payload, root)),
            entry(
                "signingRoot is 31 bytes, expected 32",
                () -> new SignRequest(key, fork, root, payload, shortRoot)),
            entry(
                "root is 31 bytes, expected 32",
                () -> new ObjectRoot(SignType.RANDAO_REVEAL, shortRoot)),
            entry(
                "parentRoot is 31 bytes, expected 32",
                () -> new BeaconBlockHeader(0, 0, shortRoot, root, root)),
            entry(
                "stateRoot is 31 bytes, expected 32",
                () -> new BeaconBlockHeader(0, 0, root, shortRoot, root)),
            entry(
                "bodyRoot is 31 bytes, expected 32",
                () -> new BeaconBlockHeader(0, 0, root, root, shortRoot)),
            entry(
                "beaconBlockRoot is 31 bytes, expected 32",
                () -> new AttestationData(0, 0, shortRoot, checkpoint, checkpoint)),
            entry("root is 31 bytes, expected 32", () -> new Checkpoint(0, shortRoot)));
    for (final Map.Entry<String, ThrowingCallable> field : refused) {
      assertThatThrownBy(field.getValue())
          .as(field.getKey())
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage(field.getKey());
    }
  }

  @Test
  void missingFieldsAreRefused() {
    final byte[] root = new byte[32];
    final Checkpoint checkpoint = new Checkpoint(0, root);
    assertThatThrownBy(() -> new SignRequest(new byte[48], new byte[4], root, null, root))
        .isInstanceOf(NullPointerException.class)
        .hasMessage("payload");
    final ObjectRoot payload = new ObjectRoot(SignType.RANDAO_REVEAL, root);
    assertThatThrownBy(() -> new SignRequest(null, new byte[4], root, payload, root))
        .isInstanceOf(NullPointerException.class)
        .hasMessage("pubKey");
    assertThatThrownBy(() -> new ObjectRoot(null, root))
        .isInstanceOf(NullPointerException.class)
        .hasMessage("type");
    assertThatThrownBy(() -> new AttestationData(0, 0, root, null, checkpoint))
        .isInstanceOf(NullPointerException.class)
        .hasMessage("source");
    assertThatThrownBy(() -> new AttestationData(0, 0, root, checkpoint, null))
        .isInstanceOf(NullPointerException.class)
        .hasMessage("target");
  }
}
