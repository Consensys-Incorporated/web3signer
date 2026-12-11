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
package tech.pegasys.web3signer.core.service.http.handlers.commitboost;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.core.service.http.handlers.commitboost.json.CommitBoostSignRequestType;
import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.signing.ArtifactSignerProvider;
import tech.pegasys.web3signer.signing.BlsArtifactSigner;
import tech.pegasys.web3signer.signing.EnclaveBlsArtifactSigner;
import tech.pegasys.web3signer.signing.config.metadata.SignerOrigin;

import java.security.SecureRandom;
import java.util.Optional;
import java.util.Set;

import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;

class CommitBoostSignerProviderTest {
  private final EnclaveClient enclaveClient = mock(EnclaveClient.class);
  private final BlsArtifactSigner fileSigner =
      new BlsArtifactSigner(BLSKeyPair.random(new SecureRandom()), SignerOrigin.FILE_KEYSTORE);
  private final EnclaveBlsArtifactSigner enclaveSigner =
      new EnclaveBlsArtifactSigner(
          enclaveClient,
          BLSKeyPair.random(new SecureRandom()).getPublicKey().toBytesCompressed().toArray());
  private final ArtifactSignerProvider signerProvider = mock(ArtifactSignerProvider.class);
  private final CommitBoostSignerProvider commitBoostSignerProvider =
      new CommitBoostSignerProvider(signerProvider);

  CommitBoostSignerProviderTest() {
    when(signerProvider.availableIdentifiers())
        .thenReturn(Set.of(fileSigner.getIdentifier(), enclaveSigner.getIdentifier()));
    when(signerProvider.getSigner(fileSigner.getIdentifier())).thenReturn(Optional.of(fileSigner));
    when(signerProvider.getSigner(enclaveSigner.getIdentifier()))
        .thenReturn(Optional.of(enclaveSigner));
  }

  @Test
  void enclaveKeysAreLeftOut() {
    assertThat(commitBoostSignerProvider.consensusIdentifiers())
        .containsExactly(fileSigner.getIdentifier());
    assertThat(
            commitBoostSignerProvider.isSignerAvailable(
                enclaveSigner.getIdentifier(), CommitBoostSignRequestType.CONSENSUS))
        .isFalse();
    assertThat(
            commitBoostSignerProvider.sign(
                enclaveSigner.getIdentifier(), CommitBoostSignRequestType.CONSENSUS, Bytes32.ZERO))
        .isEmpty();
    verifyNoInteractions(enclaveClient);
  }

  @Test
  void otherKeysAreOffered() {
    assertThat(
            commitBoostSignerProvider.isSignerAvailable(
                fileSigner.getIdentifier(), CommitBoostSignRequestType.CONSENSUS))
        .isTrue();
    assertThat(
            commitBoostSignerProvider.sign(
                fileSigner.getIdentifier(), CommitBoostSignRequestType.CONSENSUS, Bytes32.ZERO))
        .contains(fileSigner.sign(Bytes32.ZERO).asHex());
  }
}
