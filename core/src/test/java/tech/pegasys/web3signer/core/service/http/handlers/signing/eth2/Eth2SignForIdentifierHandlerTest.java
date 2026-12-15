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
package tech.pegasys.web3signer.core.service.http.handlers.signing.eth2;

import static io.vertx.core.http.HttpHeaders.CONTENT_TYPE;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static tech.pegasys.web3signer.core.service.http.handlers.ContentTypes.TEXT_PLAIN_UTF_8;
import static tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.Eth2SignForIdentifierHandler.NOT_FOUND;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.teku.spec.Spec;
import tech.pegasys.teku.spec.TestSpecFactory;
import tech.pegasys.web3signer.core.metrics.SlashingProtectionMetrics;
import tech.pegasys.web3signer.core.service.http.SigningObjectMapperFactory;
import tech.pegasys.web3signer.core.service.http.metrics.HttpApiMetrics;
import tech.pegasys.web3signer.signing.ArtifactSigner;
import tech.pegasys.web3signer.signing.ArtifactSignerProvider;
import tech.pegasys.web3signer.signing.BlsArtifactSigner;
import tech.pegasys.web3signer.signing.KeyType;
import tech.pegasys.web3signer.signing.config.metadata.SignerOrigin;

import java.security.SecureRandom;
import java.util.List;
import java.util.Optional;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.vertx.ext.web.RoutingContext;
import org.apache.tuweni.bytes.Bytes;
import org.hyperledger.besu.metrics.noop.NoOpMetricsSystem;
import org.junit.jupiter.api.Test;

class Eth2SignForIdentifierHandlerTest {
  private static final String RANDAO_REVEAL =
      """
      {"type":"RANDAO_REVEAL",
       "fork_info":{
         "fork":{"previous_version":"0x00000001","current_version":"0x00000001","epoch":"1"},
         "genesis_validators_root":"0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673"},
       "randao_reveal":{"epoch":"3"}}
      """;

  private final Spec spec = TestSpecFactory.createMinimalPhase0();
  private final ObjectMapper objectMapper = SigningObjectMapperFactory.createObjectMapper();

  @Test
  void aFileKeySignsTheSigningRootWithoutBuildingTheSigningInputs() throws Exception {
    final BlsArtifactSigner signer =
        new BlsArtifactSigner(BLSKeyPair.random(new SecureRandom()), SignerOrigin.FILE_KEYSTORE);
    final ArtifactSignerProvider provider = mock(ArtifactSignerProvider.class);
    when(provider.getSigner(signer.getIdentifier())).thenReturn(Optional.of(signer));
    final Eth2SigningRoots signingRoots = new Eth2SigningRoots(spec);
    final Eth2SigningInputsMapper signingInputsMapper = mock(Eth2SigningInputsMapper.class);
    final RoutingContext context = mock(RoutingContext.class, RETURNS_DEEP_STUBS);
    when(context.pathParam("identifier")).thenReturn(signer.getIdentifier());
    when(context.body().asString()).thenReturn(RANDAO_REVEAL);
    when(context.parsedHeaders().accept()).thenReturn(List.of());

    new Eth2SignForIdentifierHandler(
            provider,
            new HttpApiMetrics(new NoOpMetricsSystem(), KeyType.BLS, provider),
            new SlashingProtectionMetrics(new NoOpMetricsSystem()),
            Optional.empty(),
            objectMapper,
            signingRoots,
            signingInputsMapper)
        .handle(context);

    final Bytes signingRoot =
        signingRoots.compute(objectMapper.readValue(RANDAO_REVEAL, Eth2SigningRequestBody.class));
    verify(context.response().putHeader(CONTENT_TYPE, (CharSequence) TEXT_PLAIN_UTF_8))
        .end(signer.sign(signingRoot).asHex());
    verifyNoInteractions(signingInputsMapper);
  }

  @Test
  void aKeyThatDoesNotSignEth2MessagesIsNotFound() {
    final String identifier = "0x" + "ab".repeat(48);
    final ArtifactSigner signer = mock(ArtifactSigner.class);
    final ArtifactSignerProvider provider = mock(ArtifactSignerProvider.class);
    when(provider.getSigner(identifier)).thenReturn(Optional.of(signer));
    final RoutingContext context = mock(RoutingContext.class, RETURNS_DEEP_STUBS);
    when(context.pathParam("identifier")).thenReturn(identifier);
    when(context.body().asString()).thenReturn(RANDAO_REVEAL);

    new Eth2SignForIdentifierHandler(
            provider,
            new HttpApiMetrics(new NoOpMetricsSystem(), KeyType.BLS, provider),
            new SlashingProtectionMetrics(new NoOpMetricsSystem()),
            Optional.empty(),
            objectMapper,
            new Eth2SigningRoots(spec),
            mock(Eth2SigningInputsMapper.class))
        .handle(context);

    verify(context).fail(NOT_FOUND);
    verifyNoInteractions(signer);
  }
}
