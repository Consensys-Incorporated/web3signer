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
package tech.pegasys.web3signer.core.service.http.handlers.signing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import tech.pegasys.teku.bls.BLSSignature;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.signing.ArtifactSigner;
import tech.pegasys.web3signer.signing.ArtifactSignerProvider;
import tech.pegasys.web3signer.signing.BlsArtifactSignature;
import tech.pegasys.web3signer.signing.EnclaveBlsArtifactSigner;
import tech.pegasys.web3signer.signing.FakeEnclaveSigner;

import java.util.Optional;
import java.util.function.Function;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;

class SignerForIdentifierTest {
  private static final Bytes PUBLIC_KEY =
      Bytes.fromHexString(
          "0x8f82597c919c056571a05dfe83e6a7d32acf9ad8931be04d11384e95468cd68b40129864ae12745f774654bbac09b057");
  private static final String IDENTIFIER = PUBLIC_KEY.toHexString();
  private static final Bytes32 SIGNING_ROOT = Bytes32.fromHexStringLenient("0x1234");
  private static final BlsArtifactSignature SIGNATURE =
      new BlsArtifactSignature(BLSSignature.empty());

  private final ArtifactSignerProvider signerProvider = mock(ArtifactSignerProvider.class);
  private final SignerForIdentifier signerForIdentifier = new SignerForIdentifier(signerProvider);

  @Test
  void enclaveSignerUsesTheTypedRequest() {
    final EnclaveBlsArtifactSigner signer = mock(EnclaveBlsArtifactSigner.class);
    final SignRequest request = FakeEnclaveSigner.signRequest(PUBLIC_KEY.toArray());
    final Function<byte[], SignRequest> enclaveRequest = signerKey -> request;
    when(signerProvider.getSigner(IDENTIFIER)).thenReturn(Optional.of(signer));
    when(signer.sign(enclaveRequest)).thenReturn(SIGNATURE);

    assertThat(signerForIdentifier.signEth2(IDENTIFIER, SIGNING_ROOT, enclaveRequest))
        .contains(SIGNATURE.asHex());
    verify(signer, never()).sign(any(Bytes.class));
  }

  @Test
  @SuppressWarnings("unchecked")
  void otherSignersNeverBuildTheTypedRequest() {
    final ArtifactSigner signer = mock(ArtifactSigner.class);
    final Function<byte[], SignRequest> enclaveRequest = mock(Function.class);
    when(signerProvider.getSigner(IDENTIFIER)).thenReturn(Optional.of(signer));
    doReturn(SIGNATURE).when(signer).sign(SIGNING_ROOT);

    assertThat(signerForIdentifier.signEth2(IDENTIFIER, SIGNING_ROOT, enclaveRequest))
        .contains(SIGNATURE.asHex());
    verifyNoInteractions(enclaveRequest);
  }

  @Test
  @SuppressWarnings("unchecked")
  void missingSignerNeverBuildsTheTypedRequest() {
    final Function<byte[], SignRequest> enclaveRequest = mock(Function.class);
    when(signerProvider.getSigner(IDENTIFIER)).thenReturn(Optional.empty());

    assertThat(signerForIdentifier.signEth2(IDENTIFIER, SIGNING_ROOT, enclaveRequest)).isEmpty();
    verifyNoInteractions(enclaveRequest);
  }
}
