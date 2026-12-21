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
package tech.pegasys.web3signer.signing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import tech.pegasys.teku.bls.BLS;
import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.teku.infrastructure.bytes.Bytes4;
import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.client.EnclaveException;
import tech.pegasys.web3signer.enclave.client.EnclaveUnavailableException;
import tech.pegasys.web3signer.enclave.protocol.KeySettings;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.signing.config.metadata.SignerOrigin;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.time.Duration;
import java.util.List;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class EnclaveBlsArtifactSignerTest {
  private final BLSKeyPair key = FakeEnclaveSigner.randomKeys(1).get(0);
  private final byte[] publicKey = key.getPublicKey().toBytesCompressed().toArray();
  private final Eth2SigningMessage message = FakeEnclaveSigner.signingMessage();
  private final Bytes root = message.signingRoot();

  @Test
  void signerIsUnavailableOnceTheEnclaveIsStopped() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        EnclaveClient client = client(enclave.address(), 2000)) {
      enclave.load(List.of(key));
      final EnclaveBlsArtifactSigner signer = new EnclaveBlsArtifactSigner(client, publicKey);
      assertThat(signer.sign(message).getSignatureData())
          .isEqualTo(BLS.sign(key.getSecretKey(), root));

      enclave.close();

      assertThatThrownBy(() -> signer.sign(message))
          .isInstanceOf(SignerUnavailableException.class)
          .hasMessageStartingWith("Signer unavailable: ")
          .hasCauseInstanceOf(EnclaveUnavailableException.class);
    }
  }

  @Test
  void signerIsUnavailableWhenTheEnclaveDoesNotAnswer() throws Exception {
    // accepts connections (backlog) but never reads or answers
    try (ServerSocket silent = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        EnclaveClient client =
            client(EnclaveAddress.tcp("127.0.0.1", silent.getLocalPort()), 200)) {
      final EnclaveBlsArtifactSigner signer = new EnclaveBlsArtifactSigner(client, publicKey);

      assertThatThrownBy(() -> signer.sign(message))
          .isInstanceOf(SignerUnavailableException.class)
          .hasMessageStartingWith("Signer unavailable: Enclave signer did not answer within 200 ms")
          .hasCauseInstanceOf(EnclaveUnavailableException.class);
    }
  }

  @Test
  void signerIsUnavailableWhenTheEnclaveDoesNotHoldTheKey() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        EnclaveClient client = client(enclave.address(), 2000)) {
      enclave.load(FakeEnclaveSigner.randomKeys(1));
      final EnclaveBlsArtifactSigner signer = new EnclaveBlsArtifactSigner(client, publicKey);

      assertThatThrownBy(() -> signer.sign(message))
          .isInstanceOf(SignerUnavailableException.class)
          .hasMessageStartingWith(
              "Signer unavailable: Enclave signer refused SIGN_OBJECT_ROOT: RESOURCE_UNAVAILABLE")
          .hasCauseInstanceOf(EnclaveException.class);
    }
  }

  @Test
  void signerIsUnavailableWhenTheEnclaveHoldsNoKeysYet() {
    // an enclave signer restarted but not provisioned yet
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        EnclaveClient client = client(enclave.address(), 2000)) {
      final EnclaveBlsArtifactSigner signer = new EnclaveBlsArtifactSigner(client, publicKey);

      assertThatThrownBy(() -> signer.sign(message))
          .isInstanceOf(SignerUnavailableException.class)
          .hasMessageStartingWith(
              "Signer unavailable: Enclave signer refused SIGN_OBJECT_ROOT: NOT_INITIALIZED")
          .hasCauseInstanceOf(EnclaveException.class);
    }
  }

  // INTERNAL_ERROR too: the enclave signer sends it for a bug, not for an outage
  @ParameterizedTest
  @ValueSource(ints = {Protocol.BAD_REQUEST, Protocol.INTERNAL_ERROR})
  void otherRefusalsAreNotReportedAsUnavailable(final int result) {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        EnclaveClient client = client(enclave.address(), 2000)) {
      enclave.load(List.of(key));
      enclave.refuse(Protocol.SIGN_OBJECT_ROOT, result);
      final EnclaveBlsArtifactSigner signer = new EnclaveBlsArtifactSigner(client, publicKey);

      assertThatThrownBy(() -> signer.sign(message))
          .isExactlyInstanceOf(EnclaveException.class)
          .hasMessageStartingWith(
              "Enclave signer refused SIGN_OBJECT_ROOT: " + Protocol.resultName(result));
    }
  }

  @Test
  void keyIsNotDeletable() {
    try (EnclaveClient client = client(EnclaveAddress.tcp("127.0.0.1", 1), 2000)) {
      assertThat(new EnclaveBlsArtifactSigner(client, publicKey).isDeletable()).isFalse();
    }
  }

  @Test
  void signersAreEqualByKeyOnly() {
    try (EnclaveClient client = client(EnclaveAddress.tcp("127.0.0.1", 1), 2000);
        EnclaveClient otherClient = client(EnclaveAddress.tcp("127.0.0.1", 2), 2000)) {
      final EnclaveBlsArtifactSigner signer = new EnclaveBlsArtifactSigner(client, publicKey);

      final EnclaveBlsArtifactSigner sameKey =
          new EnclaveBlsArtifactSigner(otherClient, publicKey.clone());
      assertThat(sameKey).isEqualTo(signer).hasSameHashCodeAs(signer);

      final byte[] otherKey =
          FakeEnclaveSigner.randomKeys(1).get(0).getPublicKey().toBytesCompressed().toArray();
      assertThat(new EnclaveBlsArtifactSigner(client, otherKey)).isNotEqualTo(signer);

      // a key held in Web3Signer is another signer, whichever side compares
      final BlsArtifactSigner fileSigner = new BlsArtifactSigner(key, SignerOrigin.FILE_KEYSTORE);
      assertThat(signer).isNotEqualTo(fileSigner);
      assertThat(fileSigner).isNotEqualTo(signer);
    }
  }

  @Test
  void rejectsAPublicKeyOfTheWrongSize() {
    try (EnclaveClient client = client(EnclaveAddress.tcp("127.0.0.1", 1), 2000)) {
      assertThatThrownBy(() -> new EnclaveBlsArtifactSigner(client, new byte[47]))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage("BLS public key must be 48 bytes, not 47");
    }
  }

  @ParameterizedTest
  @ValueSource(ints = {0, 1, 32, 33, 100})
  void rawSignIsUnsupportedForEveryMessage(final int size) {
    try (EnclaveClient client = client(EnclaveAddress.tcp("127.0.0.1", 1), 2000)) {
      final EnclaveBlsArtifactSigner signer = new EnclaveBlsArtifactSigner(client, publicKey);

      assertThatThrownBy(() -> signer.sign(Bytes.random(size)))
          .isInstanceOf(UnsupportedOperationException.class)
          .hasMessage("Enclave keys sign typed eth2 signing requests only");
    }
  }

  @Test
  void notAllowedBecomesRefusedWithReason() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        EnclaveClient client = client(enclave.address(), 2000)) {
      enclave.load(List.of(key));
      enclave.refuseNext(Protocol.NOT_ALLOWED, "voluntary exits are not allowed for this key");
      final EnclaveBlsArtifactSigner signer = new EnclaveBlsArtifactSigner(client, publicKey);

      assertThatThrownBy(() -> signer.sign(message))
          .isExactlyInstanceOf(EnclaveSigningRefusedException.class)
          .hasMessageContaining("voluntary exits are not allowed for this key")
          .satisfies(
              e ->
                  assertThat(((EnclaveSigningRefusedException) e).reason())
                      .isEqualTo("voluntary exits are not allowed for this key"));
    }
  }

  @Test
  void mismatchIsAnEnclaveException() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        EnclaveClient client = client(enclave.address(), 2000)) {
      // sealed with a genesis fork version the request's root was not computed for
      enclave.load(
          List.of(key), KeySettings.of(new byte[32], new byte[] {1, 2, 3, 4}, false, true));
      final EnclaveBlsArtifactSigner signer = new EnclaveBlsArtifactSigner(client, publicKey);
      final Eth2SigningMessage otherRoot =
          new Eth2SigningMessage(Bytes.random(32), message::inputs);

      assertThatThrownBy(() -> signer.sign(otherRoot))
          .isExactlyInstanceOf(EnclaveException.class)
          .satisfies(
              e ->
                  assertThat(((EnclaveException) e).result())
                      .isEqualTo(Protocol.SIGNING_ROOT_MISMATCH))
          .hasMessageContaining("the signing root differs from the one the enclave computed");
    }
  }

  @Test
  void refusesADomainTheEnclaveDoesNotSign() {
    try (EnclaveClient client = client(EnclaveAddress.tcp("127.0.0.1", 1), 2000)) {
      final EnclaveBlsArtifactSigner signer = new EnclaveBlsArtifactSigner(client, publicKey);
      final Eth2SigningInputs blsToExecutionChange =
          new Eth2SigningInputs(
              Bytes4.fromHexString("0x00000000"),
              Bytes32.ZERO,
              new Eth2SigningInputs.DomainObjectRoot(
                  Bytes4.fromHexString("0x0a000000"), Bytes32.ZERO));

      assertThatThrownBy(
              () -> signer.sign(new Eth2SigningMessage(root, () -> blsToExecutionChange)))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage("No sign type for domain type 0x0a000000");
    }
  }

  private static EnclaveClient client(final EnclaveAddress address, final int timeoutMillis) {
    return EnclaveClient.create(
        address, new EnclaveClient.Options(1, Duration.ofMillis(timeoutMillis)));
  }
}
