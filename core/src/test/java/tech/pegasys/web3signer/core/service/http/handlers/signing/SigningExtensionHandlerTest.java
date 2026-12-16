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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static tech.pegasys.web3signer.core.service.http.handlers.ContentTypes.JSON_UTF_8;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.core.service.http.handlers.ErrorResponseException;
import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.signing.ArtifactSignerProvider;
import tech.pegasys.web3signer.signing.BlsArtifactSigner;
import tech.pegasys.web3signer.signing.EnclaveBlsArtifactSigner;
import tech.pegasys.web3signer.signing.config.metadata.SignerOrigin;

import java.security.SecureRandom;
import java.util.Optional;

import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.RoutingContext;
import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

class SigningExtensionHandlerTest {
  private static final String PAYLOAD =
      "{\"type\":\"PROOF_OF_VALIDATION\",\"platform\":\"AT\",\"timestamp\":\"1\"}";

  private final EnclaveClient enclaveClient = mock(EnclaveClient.class);
  private final BlsArtifactSigner fileSigner =
      new BlsArtifactSigner(BLSKeyPair.random(new SecureRandom()), SignerOrigin.FILE_KEYSTORE);
  private final EnclaveBlsArtifactSigner enclaveSigner =
      new EnclaveBlsArtifactSigner(
          enclaveClient,
          BLSKeyPair.random(new SecureRandom()).getPublicKey().toBytesCompressed().toArray());
  private final ArtifactSignerProvider signerProvider = mock(ArtifactSignerProvider.class);
  private final SigningExtensionHandler handler = new SigningExtensionHandler(signerProvider);

  SigningExtensionHandlerTest() {
    when(signerProvider.getSigner(fileSigner.getIdentifier())).thenReturn(Optional.of(fileSigner));
    when(signerProvider.getSigner(enclaveSigner.getIdentifier()))
        .thenReturn(Optional.of(enclaveSigner));
  }

  @Test
  void aFileKeySignsThePayload() {
    final RoutingContext context = request(fileSigner.getIdentifier());

    handler.handle(context);

    final Bytes payload = Bytes.wrap(PAYLOAD.getBytes(UTF_8));
    final ArgumentCaptor<String> body = ArgumentCaptor.forClass(String.class);
    verify(context.response()).putHeader("Content-Type", JSON_UTF_8);
    verify(context.response()).end(body.capture());
    final JsonObject response = new JsonObject(body.getValue());
    assertThat(response.getString("payload")).isEqualTo(payload.toBase64String());
    assertThat(response.getString("signature")).isEqualTo(fileSigner.sign(payload).asHex());
    verify(context, never()).fail(anyInt(), any());
  }

  @Test
  void anEnclaveKeyIsRefusedWithTheReason() {
    final RoutingContext context = request(enclaveSigner.getIdentifier());

    handler.handle(context);

    final ArgumentCaptor<ErrorResponseException> failure =
        ArgumentCaptor.forClass(ErrorResponseException.class);
    verify(context).fail(eq(400), failure.capture());
    assertThat(failure.getValue()).hasMessageContaining("typed eth2 signing requests only");
    verifyNoInteractions(enclaveClient);
  }

  @Test
  void anUnknownKeyIsNotFound() {
    final RoutingContext context = request("0x1234");

    handler.handle(context);

    final ArgumentCaptor<ErrorResponseException> failure =
        ArgumentCaptor.forClass(ErrorResponseException.class);
    verify(context).fail(eq(404), failure.capture());
    assertThat(failure.getValue()).hasMessage("Identifier not found.");
  }

  private RoutingContext request(final String identifier) {
    final RoutingContext context = mock(RoutingContext.class, RETURNS_DEEP_STUBS);
    when(context.pathParam("identifier")).thenReturn(identifier);
    when(context.body().asString()).thenReturn(PAYLOAD);
    return context;
  }
}
