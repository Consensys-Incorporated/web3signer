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
package tech.pegasys.web3signer.core.service.http.handlers.keymanager.list;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.RETURNS_SELF;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import tech.pegasys.web3signer.BLSTestUtil;
import tech.pegasys.web3signer.core.service.http.SigningObjectMapperFactory;
import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;
import tech.pegasys.web3signer.signing.ArtifactSigner;
import tech.pegasys.web3signer.signing.ArtifactSignerProvider;
import tech.pegasys.web3signer.signing.BlsArtifactSigner;
import tech.pegasys.web3signer.signing.EnclaveBlsArtifactSigner;
import tech.pegasys.web3signer.signing.KeyType;
import tech.pegasys.web3signer.signing.config.metadata.SignerOrigin;

import java.util.Map;
import java.util.Optional;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.vertx.core.http.HttpServerResponse;
import io.vertx.ext.web.RoutingContext;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

class ListKeystoresHandlerTest {
  private static final ObjectMapper OBJECT_MAPPER = SigningObjectMapperFactory.createObjectMapper();
  private static final String DERIVATION_PATH = "m/12381/3600/0/0/0";

  @Test
  void listsEnclaveKeysAsReadOnlyAlongsideTheOtherBlsKeys() throws Exception {
    // never connects: listing does not reach the enclave signer
    try (EnclaveClient client =
        EnclaveClient.create(
            EnclaveAddress.tcp("127.0.0.1", 1),
            TestChannelPki.shared().anonymousContext(),
            EnclaveClient.Options.DEFAULT)) {
      final ArtifactSigner fileSigner =
          new BlsArtifactSigner(
              BLSTestUtil.randomKeyPair(1), SignerOrigin.FILE_KEYSTORE, DERIVATION_PATH);
      final ArtifactSigner awsSigner =
          new BlsArtifactSigner(BLSTestUtil.randomKeyPair(2), SignerOrigin.AWS);
      final ArtifactSigner enclaveSigner =
          new EnclaveBlsArtifactSigner(
              client, BLSTestUtil.randomKeyPair(3).getPublicKey().toBytesCompressed().toArray());
      final ArtifactSigner secpSigner = mock(ArtifactSigner.class);
      when(secpSigner.getKeyType()).thenReturn(KeyType.SECP256K1);

      final ListKeystoresResponse response =
          list(
              Map.of(
                  fileSigner.getIdentifier(),
                  fileSigner,
                  awsSigner.getIdentifier(),
                  awsSigner,
                  enclaveSigner.getIdentifier(),
                  enclaveSigner,
                  "0x01",
                  secpSigner));

      assertThat(response.getData())
          .extracting(
              KeystoreInfo::getValidatingPubkey,
              KeystoreInfo::getDerivationPath,
              KeystoreInfo::isReadOnly)
          .containsExactlyInAnyOrder(
              tuple(fileSigner.getIdentifier(), DERIVATION_PATH, false),
              tuple(awsSigner.getIdentifier(), null, true),
              tuple(enclaveSigner.getIdentifier(), null, true));
    }
  }

  private static ListKeystoresResponse list(final Map<String, ArtifactSigner> signers)
      throws Exception {
    final ArtifactSignerProvider provider = mock(ArtifactSignerProvider.class);
    when(provider.availableIdentifiers()).thenReturn(signers.keySet());
    when(provider.getSigner(anyString()))
        .thenAnswer(invocation -> Optional.ofNullable(signers.get(invocation.getArgument(0))));
    final RoutingContext context = mock(RoutingContext.class);
    final HttpServerResponse response = mock(HttpServerResponse.class, RETURNS_SELF);
    when(context.response()).thenReturn(response);

    new ListKeystoresHandler(provider, OBJECT_MAPPER).handle(context);

    verify(response).setStatusCode(ListKeystoresHandler.SUCCESS);
    final ArgumentCaptor<String> body = ArgumentCaptor.forClass(String.class);
    verify(response).end(body.capture());
    return OBJECT_MAPPER.readValue(body.getValue(), ListKeystoresResponse.class);
  }
}
