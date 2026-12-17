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
package tech.pegasys.web3signer.core.service.http.handlers.keymanager.imports;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.RETURNS_SELF;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.BLSTestUtil;
import tech.pegasys.web3signer.bls.keystore.KeyStore;
import tech.pegasys.web3signer.bls.keystore.KeyStoreLoader;
import tech.pegasys.web3signer.bls.keystore.model.CipherFunction;
import tech.pegasys.web3signer.bls.keystore.model.CipherParam;
import tech.pegasys.web3signer.bls.keystore.model.CipherSpec;
import tech.pegasys.web3signer.bls.keystore.model.Pbkdf2Param;
import tech.pegasys.web3signer.bls.keystore.model.Pbkdf2PseudoRandomFunction;
import tech.pegasys.web3signer.core.service.http.SigningObjectMapperFactory;
import tech.pegasys.web3signer.signing.ArtifactSignerProvider;
import tech.pegasys.web3signer.signing.BlsArtifactSigner;
import tech.pegasys.web3signer.signing.KeystoreFileRecord;
import tech.pegasys.web3signer.signing.ValidatorManager;

import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.vertx.core.http.HttpServerResponse;
import io.vertx.ext.web.RequestBody;
import io.vertx.ext.web.RoutingContext;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;

class ImportKeystoresHandlerTest {
  private static final ObjectMapper OBJECT_MAPPER = SigningObjectMapperFactory.createObjectMapper();
  private static final String PASSWORD = "password";

  @TempDir Path keystorePath;

  @Test
  void secondKeystoreOfTheSameKeyInOneRequestIsDuplicate() throws Exception {
    final BLSKeyPair keyA = BLSTestUtil.randomKeyPair(1);
    final BLSKeyPair keyB = BLSTestUtil.randomKeyPair(2);
    final ValidatorManager validatorManager = mock(ValidatorManager.class);

    final ImportKeystoresResponse response =
        importKeystores(validatorManager, List.of(keystore(keyA), keystore(keyB), keystore(keyB)));

    assertThat(response.getData())
        .extracting(ImportKeystoreResult::getStatus)
        .containsExactly(
            ImportKeystoreStatus.IMPORTED,
            ImportKeystoreStatus.IMPORTED,
            ImportKeystoreStatus.DUPLICATE);
    verify(validatorManager, times(2))
        .addValidator(any(BlsArtifactSigner.class), any(KeystoreFileRecord.class));
  }

  private ImportKeystoresResponse importKeystores(
      final ValidatorManager validatorManager, final List<String> keystores) throws Exception {
    final ArtifactSignerProvider provider = mock(ArtifactSignerProvider.class);
    when(provider.availableIdentifiers()).thenReturn(Set.of());
    final RequestBody requestBody = mock(RequestBody.class);
    when(requestBody.asString())
        .thenReturn(
            OBJECT_MAPPER.writeValueAsString(
                new ImportKeystoresRequestBody(
                    keystores, keystores.stream().map(keystore -> PASSWORD).toList(), null)));
    final RoutingContext context = mock(RoutingContext.class);
    when(context.body()).thenReturn(requestBody);
    final HttpServerResponse response = mock(HttpServerResponse.class, RETURNS_SELF);
    when(context.response()).thenReturn(response);

    new ImportKeystoresHandler(
            OBJECT_MAPPER, keystorePath, Optional.empty(), provider, validatorManager)
        .handle(context);

    verify(response).setStatusCode(ImportKeystoresHandler.SUCCESS);
    final ArgumentCaptor<String> body = ArgumentCaptor.forClass(String.class);
    verify(response).end(body.capture());
    return OBJECT_MAPPER.readValue(body.getValue(), ImportKeystoresResponse.class);
  }

  private static String keystore(final BLSKeyPair keyPair) {
    final Pbkdf2Param kdfParam =
        new Pbkdf2Param(32, 2, Pbkdf2PseudoRandomFunction.HMAC_SHA256, Bytes32.random());
    final CipherSpec cipher =
        new CipherSpec(CipherFunction.AES_128_CTR, new CipherParam(Bytes.random(16)));
    return KeyStoreLoader.toJson(KeyStore.encrypt(keyPair, PASSWORD, "", kdfParam, cipher));
  }
}
