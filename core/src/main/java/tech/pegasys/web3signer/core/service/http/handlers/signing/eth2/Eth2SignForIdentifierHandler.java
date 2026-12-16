/*
 * Copyright 2020 ConsenSys AG.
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

import static com.google.common.base.Preconditions.checkArgument;
import static io.vertx.core.http.HttpHeaders.CONTENT_TYPE;
import static tech.pegasys.web3signer.core.service.http.handlers.ContentTypes.JSON_UTF_8;
import static tech.pegasys.web3signer.core.service.http.handlers.ContentTypes.TEXT_PLAIN_UTF_8;
import static tech.pegasys.web3signer.signing.util.IdentifierUtils.normaliseIdentifier;

import tech.pegasys.teku.spec.Spec;
import tech.pegasys.web3signer.core.metrics.SlashingProtectionMetrics;
import tech.pegasys.web3signer.core.service.http.ArtifactType;
import tech.pegasys.web3signer.core.service.http.handlers.ErrorResponseException;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.schema.AttestationData;
import tech.pegasys.web3signer.core.service.http.metrics.HttpApiMetrics;
import tech.pegasys.web3signer.signing.ArtifactSignerProvider;
import tech.pegasys.web3signer.signing.EnclaveSigningRefusedException;
import tech.pegasys.web3signer.signing.Eth2ArtifactSigner;
import tech.pegasys.web3signer.signing.Eth2SigningMessage;
import tech.pegasys.web3signer.signing.SignerUnavailableException;
import tech.pegasys.web3signer.slashingprotection.SlashingProtection;

import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.vertx.core.Handler;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.MIMEHeader;
import io.vertx.ext.web.RequestBody;
import io.vertx.ext.web.RoutingContext;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.units.bigints.UInt64;
import org.hyperledger.besu.plugin.services.metrics.OperationTimer.TimingContext;

public class Eth2SignForIdentifierHandler implements Handler<RoutingContext> {

  private static final Logger LOG = LogManager.getLogger();
  private final ArtifactSignerProvider signerProvider;
  private final HttpApiMetrics httpMetrics;
  private final SlashingProtectionMetrics slashingMetrics;
  private final Optional<SlashingProtection> slashingProtection;
  private final ObjectMapper objectMapper;
  private final Eth2SigningRoots signingRoots;
  private final Eth2SigningInputsMapper signingInputsMapper;

  public static final int NOT_FOUND = 404;
  public static final int BAD_REQUEST = 400;
  public static final int FORBIDDEN = 403;
  public static final int SLASHING_PROTECTION_ENFORCED = 412;

  public Eth2SignForIdentifierHandler(
      final ArtifactSignerProvider signerProvider,
      final HttpApiMetrics httpMetrics,
      final SlashingProtectionMetrics slashingMetrics,
      final Optional<SlashingProtection> slashingProtection,
      final ObjectMapper objectMapper,
      final Spec eth2Spec) {
    this(
        signerProvider,
        httpMetrics,
        slashingMetrics,
        slashingProtection,
        objectMapper,
        new Eth2SigningRoots(eth2Spec),
        new Eth2SigningInputsMapper(eth2Spec));
  }

  Eth2SignForIdentifierHandler(
      final ArtifactSignerProvider signerProvider,
      final HttpApiMetrics httpMetrics,
      final SlashingProtectionMetrics slashingMetrics,
      final Optional<SlashingProtection> slashingProtection,
      final ObjectMapper objectMapper,
      final Eth2SigningRoots signingRoots,
      final Eth2SigningInputsMapper signingInputsMapper) {
    this.signerProvider = signerProvider;
    this.httpMetrics = httpMetrics;
    this.slashingMetrics = slashingMetrics;
    this.slashingProtection = slashingProtection;
    this.objectMapper = objectMapper;
    this.signingRoots = signingRoots;
    this.signingInputsMapper = signingInputsMapper;
  }

  @Override
  public void handle(final RoutingContext routingContext) {
    try (final TimingContext ignored = httpMetrics.getSigningTimer().startTimer()) {
      LOG.trace("{} || {}", routingContext.normalizedPath(), routingContext.body().asString());
      final String identifier = routingContext.pathParam("identifier");
      final Eth2SigningRequestBody eth2SigningRequestBody;
      final Bytes signingRoot;
      try {
        eth2SigningRequestBody = getSigningRequest(routingContext.body());
        signingRoot = signingRoots.compute(eth2SigningRequestBody);
        if (eth2SigningRequestBody.signingRoot() != null) {
          checkArgument(
              eth2SigningRequestBody.signingRoot().equals(signingRoot),
              "Signing root %s must match signing computed signing root %s from data",
              eth2SigningRequestBody.signingRoot(),
              signingRoot);
        }
      } catch (final IllegalArgumentException | JsonProcessingException e) {
        handleInvalidRequest(routingContext, e);
        return;
      }

      final String normalisedIdentifier = normaliseIdentifier(identifier);
      // the inputs are built only for a signer that asks for them
      final Eth2SigningMessage message =
          new Eth2SigningMessage(
              signingRoot, () -> signingInputsMapper.map(eth2SigningRequestBody));
      if (slashingProtection.isPresent()) {
        handleSigning(
            routingContext,
            eth2SigningRequestBody.type(),
            message,
            normalisedIdentifier,
            signature ->
                signWithSlashingProtection(
                    routingContext, identifier, eth2SigningRequestBody, signingRoot, signature));
      } else {
        handleSigning(
            routingContext,
            eth2SigningRequestBody.type(),
            message,
            normalisedIdentifier,
            signature -> respondWithSignature(routingContext, signature));
      }
    }
  }

  private void handleSigning(
      final RoutingContext routingContext,
      final ArtifactType type,
      final Eth2SigningMessage message,
      final String normalisedIdentifier,
      final Consumer<String> signatureConsumer) {
    final Optional<String> signature;
    try {
      signature =
          signerProvider
              .getSigner(normalisedIdentifier)
              .filter(Eth2ArtifactSigner.class::isInstance)
              .map(signer -> ((Eth2ArtifactSigner) signer).sign(message).asHex());
    } catch (final SignerUnavailableException e) {
      httpMetrics.getSignerUnavailableCounter().inc();
      throw e;
    } catch (final EnclaveSigningRefusedException e) {
      LOG.warn("Enclave signer refused {} for {}: {}", type, normalisedIdentifier, e.reason());
      routingContext.fail(
          FORBIDDEN, new ErrorResponseException("Enclave signer refused: " + e.reason(), e));
      return;
    }
    signature.ifPresentOrElse(
        signatureConsumer,
        () -> {
          httpMetrics.getMissingSignerCounter().inc();
          routingContext.fail(NOT_FOUND);
        });
  }

  private void signWithSlashingProtection(
      final RoutingContext routingContext,
      final String identifier,
      final Eth2SigningRequestBody eth2SigningRequestBody,
      final Bytes signingRoot,
      final String signature) {
    try {
      if (maySign(Bytes.fromHexString(identifier), signingRoot, eth2SigningRequestBody)) {
        slashingMetrics.incrementSigningsPermitted();
        respondWithSignature(routingContext, signature);
      } else {
        slashingMetrics.incrementSigningsPrevented();
        LOG.debug("Signing not allowed due to slashing protection rules failing");
        routingContext.fail(SLASHING_PROTECTION_ENFORCED);
      }
    } catch (final IllegalArgumentException e) {
      handleInvalidRequest(routingContext, e);
    }
  }

  private void handleInvalidRequest(final RoutingContext routingContext, final Exception e) {
    httpMetrics.getMalformedRequestCounter().inc();
    LOG.debug("Invalid signing request - " + routingContext.body().asString(), e);
    routingContext.fail(BAD_REQUEST);
  }

  private boolean maySign(
      final Bytes publicKey,
      final Bytes signingRoot,
      final Eth2SigningRequestBody eth2SigningRequestBody) {
    final ForkInfo forkInfo = eth2SigningRequestBody.forkInfo();
    switch (eth2SigningRequestBody.type()) {
      case BLOCK, BLOCK_V2 -> {
        try (final TimingContext ignored =
            slashingMetrics.getDatabaseTimer().labels("block").startTimer()) {
          return maySignBlock(
              publicKey, signingRoot, getBlockSlot(eth2SigningRequestBody), forkInfo);
        }
      }
      case ATTESTATION -> {
        final AttestationData attestation = eth2SigningRequestBody.attestation();
        try (final TimingContext ignored =
            slashingMetrics.getDatabaseTimer().labels("attestation").startTimer()) {
          return slashingProtection
              .get()
              .maySignAttestation(
                  publicKey,
                  signingRoot,
                  toUInt64(attestation.source.epoch),
                  toUInt64(attestation.target.epoch),
                  forkInfo.getGenesisValidatorsRoot());
        }
      }
      default -> {
        return true;
      }
    }
  }

  private UInt64 getBlockSlot(final Eth2SigningRequestBody eth2SigningRequestBody) {
    final UInt64 blockSlot;
    if (eth2SigningRequestBody.type() == ArtifactType.BLOCK) {
      blockSlot = UInt64.valueOf(eth2SigningRequestBody.block().slot.bigIntegerValue());
    } else {
      final BlockRequest blockRequest = eth2SigningRequestBody.blockRequest();
      blockSlot =
          switch (blockRequest.getVersion()) {
            case PHASE0, ALTAIR ->
                UInt64.valueOf(blockRequest.getBeaconBlock().slot.bigIntegerValue());
            default -> UInt64.valueOf(blockRequest.getBeaconBlockHeader().slot.bigIntegerValue());
          };
    }

    return blockSlot;
  }

  private boolean maySignBlock(
      final Bytes publicKey,
      final Bytes signingRoot,
      final UInt64 blockSlot,
      final ForkInfo forkInfo) {
    return slashingProtection
        .get()
        .maySignBlock(publicKey, signingRoot, blockSlot, forkInfo.getGenesisValidatorsRoot());
  }

  private UInt64 toUInt64(final tech.pegasys.teku.infrastructure.unsigned.UInt64 uInt64) {
    return UInt64.valueOf(uInt64.bigIntegerValue());
  }

  private void respondWithSignature(final RoutingContext routingContext, final String signature) {
    final String acceptableContentType =
        getAcceptableContentType(routingContext.parsedHeaders().accept());
    LOG.trace("Acceptable Content Type {}", acceptableContentType);
    final String body =
        acceptableContentType.equals(JSON_UTF_8)
            ? new JsonObject().put("signature", signature).encode()
            : signature;
    routingContext.response().putHeader(CONTENT_TYPE, acceptableContentType).end(body);
  }

  private Eth2SigningRequestBody getSigningRequest(final RequestBody requestBody)
      throws JsonProcessingException {
    final String body = requestBody.asString();
    return objectMapper.readValue(body, Eth2SigningRequestBody.class);
  }

  private String getAcceptableContentType(final List<MIMEHeader> mimeHeaders) {
    return mimeHeaders.stream()
        .filter(this::isJsonCompatibleHeader)
        .findAny()
        .map(mimeHeader -> JSON_UTF_8)
        .orElse(TEXT_PLAIN_UTF_8);
  }

  private boolean isJsonCompatibleHeader(final MIMEHeader mimeHeader) {
    final String mimeType =
        mimeHeader.value(); // Must use value() rather than component() to ensure header is parsed
    return "application/json".equalsIgnoreCase(mimeType) || "*/*".equalsIgnoreCase(mimeType);
  }
}
