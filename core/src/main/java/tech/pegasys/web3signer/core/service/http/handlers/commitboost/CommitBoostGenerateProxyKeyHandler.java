/*
 * Copyright 2024 ConsenSys AG.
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

import static io.vertx.core.http.HttpHeaders.CONTENT_TYPE;
import static java.net.HttpURLConnection.HTTP_BAD_REQUEST;
import static java.net.HttpURLConnection.HTTP_INTERNAL_ERROR;
import static java.net.HttpURLConnection.HTTP_NOT_FOUND;
import static tech.pegasys.web3signer.core.service.http.handlers.ContentTypes.JSON_UTF_8;
import static tech.pegasys.web3signer.signing.util.IdentifierUtils.normaliseIdentifier;

import tech.pegasys.teku.spec.Spec;
import tech.pegasys.web3signer.core.service.http.SigningObjectMapperFactory;
import tech.pegasys.web3signer.core.service.http.handlers.ErrorResponseException;
import tech.pegasys.web3signer.core.service.http.handlers.commitboost.ProxyKeysGenerator.ProxyKey;
import tech.pegasys.web3signer.core.service.http.handlers.commitboost.json.CommitBoostSignRequestType;
import tech.pegasys.web3signer.core.service.http.handlers.commitboost.json.GenerateProxyKeyBody;
import tech.pegasys.web3signer.core.service.http.handlers.commitboost.json.ProxyDelegation;
import tech.pegasys.web3signer.core.service.http.handlers.commitboost.json.SignedProxyDelegation;
import tech.pegasys.web3signer.signing.ArtifactSigner;
import tech.pegasys.web3signer.signing.ArtifactSignerProvider;
import tech.pegasys.web3signer.signing.SignerUnavailableException;
import tech.pegasys.web3signer.signing.config.KeystoresParameters;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.vertx.core.Handler;
import io.vertx.ext.web.RoutingContext;
import org.apache.tuweni.bytes.Bytes32;
import org.hyperledger.besu.plugin.services.metrics.Counter;

public class CommitBoostGenerateProxyKeyHandler implements Handler<RoutingContext> {
  private static final ObjectMapper JSON_MAPPER = SigningObjectMapperFactory.createObjectMapper();

  private final CommitBoostSignerProvider commitBoostSignerProvider;
  private final ProxyKeysGenerator proxyKeyGenerator;
  private final SigningRootGenerator signingRootGenerator;
  private final Counter signerUnavailableCounter;

  public CommitBoostGenerateProxyKeyHandler(
      final ArtifactSignerProvider artifactSignerProvider,
      final KeystoresParameters commitBoostParameters,
      final Spec eth2Spec,
      final Counter signerUnavailableCounter) {
    commitBoostSignerProvider = new CommitBoostSignerProvider(artifactSignerProvider);
    proxyKeyGenerator = new ProxyKeysGenerator(commitBoostParameters);
    signingRootGenerator = new SigningRootGenerator(eth2Spec);
    this.signerUnavailableCounter = signerUnavailableCounter;
  }

  @Override
  public void handle(final RoutingContext context) {
    final String body = context.body().asString();

    // read and validate incoming json body
    final GenerateProxyKeyBody proxyKeyBody;
    try {
      proxyKeyBody = JSON_MAPPER.readValue(body, GenerateProxyKeyBody.class);
    } catch (final JsonProcessingException | IllegalArgumentException e) {
      context.fail(HTTP_BAD_REQUEST);
      return;
    }

    // Check for identifier, if not exist, fail with 404
    final String consensusPubKey = normaliseIdentifier(proxyKeyBody.blsPublicKey());
    final boolean signerAvailable =
        commitBoostSignerProvider.isSignerAvailable(
            consensusPubKey, CommitBoostSignRequestType.CONSENSUS);
    if (!signerAvailable) {
      context.fail(HTTP_NOT_FOUND, new ErrorResponseException("Unknown pubkey"));
      return;
    }

    try {
      final ProxyKey proxyKey =
          switch (proxyKeyBody.scheme()) {
            case BLS -> proxyKeyGenerator.generateBLSProxyKey();
            case ECDSA -> proxyKeyGenerator.generateECProxyKey();
          };
      final ArtifactSigner proxyArtifactSigner = proxyKey.signer();

      final ProxyDelegation proxyDelegation =
          new ProxyDelegation(consensusPubKey, proxyArtifactSigner.getIdentifier());
      final Bytes32 signingRoot =
          signingRootGenerator.computeSigningRoot(
              proxyDelegation.toMerkleizable(proxyKeyBody.scheme()).hashTreeRoot());
      final Optional<String> optionalSig;
      try {
        optionalSig =
            commitBoostSignerProvider.sign(
                consensusPubKey, CommitBoostSignRequestType.CONSENSUS, signingRoot);
      } catch (final UnsupportedOperationException e) {
        // enclave keys sign typed eth2 requests only
        context.fail(HTTP_BAD_REQUEST, new ErrorResponseException(e.getMessage()));
        return;
      }
      if (optionalSig.isEmpty()) {
        context.fail(HTTP_NOT_FOUND, new ErrorResponseException("Unknown pubkey"));
        return;
      }

      final String jsonEncoded =
          JSON_MAPPER.writeValueAsString(
              new SignedProxyDelegation(proxyDelegation, optionalSig.get()));

      // kept only once the delegation is signed, so a failed signing leaves no proxy key behind
      final Path keystoreFile = proxyKey.save(consensusPubKey);
      try {
        commitBoostSignerProvider.addProxySigner(proxyArtifactSigner, consensusPubKey);
      } catch (final RuntimeException e) {
        // only once the provider is closed, at shutdown: the next start must not load the key
        try {
          Files.deleteIfExists(keystoreFile);
        } catch (final IOException | RuntimeException deleteFailure) {
          e.addSuppressed(deleteFailure);
        }
        throw e;
      }

      context.response().putHeader(CONTENT_TYPE, JSON_UTF_8).end(jsonEncoded);
    } catch (final SignerUnavailableException e) {
      signerUnavailableCounter.inc();
      context.fail(e);
    } catch (final Exception e) {
      context.fail(HTTP_INTERNAL_ERROR, new ErrorResponseException("Internal Error", e));
    }
  }
}
