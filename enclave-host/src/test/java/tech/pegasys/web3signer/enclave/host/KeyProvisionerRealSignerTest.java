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
package tech.pegasys.web3signer.enclave.host;

import static org.assertj.core.api.Assertions.assertThat;

import tech.pegasys.teku.bls.BLS;
import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.teku.bls.BLSSignature;
import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.protocol.Messages.KeyLoadCounts;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.TestSignRequests;
import tech.pegasys.web3signer.enclave.signer.InProcessEnclaveSigner;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * {@link KeyProvisioner} against the real enclave signer, in this JVM on the dev platform, rather
 * than against the host's {@link FakeEnclaveSigner}: the two sides of the protocol together.
 */
class KeyProvisionerRealSignerTest {
  private static final TestChannelPki PKI = TestChannelPki.shared();
  // the dev broker has no key policy to check
  private static final KeyProvisioner.Options OPTIONS =
      new KeyProvisioner.Options(Duration.ofSeconds(5), Duration.ofSeconds(60), false, null);

  private final InProcessEnclaveSigner signer = new InProcessEnclaveSigner();
  private final EnclaveClient client =
      EnclaveClient.create(
          signer.address(), PKI.clientContext(PKI.client()), EnclaveClient.Options.DEFAULT);
  private final DevKeyReleaseBroker dev = new DevKeyReleaseBroker(randomMasterKey());

  @AfterEach
  void stop() {
    dev.close();
    client.close();
    signer.close();
  }

  private static byte[] randomMasterKey() {
    final byte[] key = new byte[32];
    new SecureRandom().nextBytes(key);
    return key;
  }

  private KeyProvisioner.Result provision(final List<BLSKeyPair> keys) {
    return new KeyProvisioner(dev, client, OPTIONS)
        .provision(new KeySealer(dev).seal(keys, PKI.ca()));
  }

  /** The signer signs with {@code key}: a valid BLS signature over the request's signing root. */
  private void assertSignsWith(final BLSKeyPair key) {
    final SignRequest request =
        TestSignRequests.any(key.getPublicKey().toBytesCompressed().toArrayUnsafe());
    final BLSSignature signature =
        BLSSignature.fromBytesCompressed(Bytes.wrap(client.sign(request)));
    assertThat(BLS.verify(key.getPublicKey(), Bytes.wrap(request.signingRoot()), signature))
        .isTrue();
  }

  @Test
  void provisionsTheRealSignerWhichThenSignsWithTheKeys() {
    // more than one LOAD_KEYS takes
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(Protocol.MAX_LOAD_KEYS + 1);

    final KeyProvisioner.Result result = provision(keys);

    assertThat(result.counts()).isEqualTo(new KeyLoadCounts(keys.size(), 0, 0));
    assertThat(result.enclaveKeyCount()).hasValue(keys.size());
    assertThat(result.enclavePublicKey()).isEqualTo(signer.context().channel().publicKeySpki());
    assertSignsWith(keys.get(0));
    assertSignsWith(keys.get(keys.size() - 1));
  }

  @Test
  void provisionsTheRealSignerAgainWhileItHoldsKeys() {
    final List<BLSKeyPair> first = FakeEnclaveSigner.randomKeys(2);
    provision(first);
    final List<BLSKeyPair> all = new ArrayList<>(first);
    final BLSKeyPair added = FakeEnclaveSigner.randomKeys(1).get(0);
    all.add(added);

    final KeyProvisioner.Result again = provision(all);

    assertThat(again.counts()).isEqualTo(new KeyLoadCounts(1, 2, 0));
    assertThat(again.enclaveKeyCount()).hasValue(3);
    assertSignsWith(first.get(0));
    assertSignsWith(added);
  }
}
