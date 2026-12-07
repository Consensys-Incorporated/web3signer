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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.teku.networks.Eth2NetworkConfiguration;
import tech.pegasys.teku.spec.Spec;
import tech.pegasys.teku.spec.networks.Eth2Network;
import tech.pegasys.web3signer.core.service.http.handlers.ErrorResponseException;
import tech.pegasys.web3signer.signing.ArtifactSignerProvider;
import tech.pegasys.web3signer.signing.BlsArtifactSigner;
import tech.pegasys.web3signer.signing.config.TestCommitBoostParameters;
import tech.pegasys.web3signer.signing.config.metadata.SignerOrigin;

import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.RejectedExecutionException;
import java.util.stream.Stream;

import io.vertx.ext.web.RoutingContext;
import org.hyperledger.besu.metrics.noop.NoOpMetricsSystem;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;

class CommitBoostGenerateProxyKeyHandlerTest {
  private final Spec spec =
      Eth2NetworkConfiguration.builder()
          .applyNetworkDefaults(Eth2Network.MAINNET)
          .build()
          .getSpec();

  @Test
  void aProxyKeyThatCannotBeAddedLeavesNoKeystoreBehind(
      @TempDir final Path keystores, @TempDir final Path passwords) throws Exception {
    final BlsArtifactSigner consensus =
        new BlsArtifactSigner(BLSKeyPair.random(new SecureRandom()), SignerOrigin.FILE_KEYSTORE);
    final ArtifactSignerProvider provider = mock(ArtifactSignerProvider.class);
    when(provider.availableIdentifiers()).thenReturn(Set.of(consensus.getIdentifier()));
    when(provider.getSigner(consensus.getIdentifier())).thenReturn(Optional.of(consensus));
    when(provider.addProxySigner(any(), any())).thenThrow(new RejectedExecutionException());
    final RoutingContext context = mock(RoutingContext.class, RETURNS_DEEP_STUBS);
    when(context.body().asString())
        .thenReturn("{\"pubkey\":\"" + consensus.getIdentifier() + "\",\"scheme\":\"ECDSA\"}");

    new CommitBoostGenerateProxyKeyHandler(
            provider,
            new TestCommitBoostParameters(keystores, passwords),
            spec,
            NoOpMetricsSystem.NO_OP_COUNTER)
        .handle(context);

    verify(context).fail(eq(500), any(ErrorResponseException.class));
    try (Stream<Path> files = Files.walk(keystores)) {
      assertThat(files.filter(Files::isRegularFile)).isEmpty();
    }
  }

  @Test
  void aKeyThatCannotSignTheDelegationIsRefusedWith400AndLeavesNoKeystoreBehind(
      @TempDir final Path keystores, @TempDir final Path passwords) throws Exception {
    final BlsArtifactSigner consensus = mock(BlsArtifactSigner.class);
    final String identifier = "0x" + "ab".repeat(48);
    when(consensus.getIdentifier()).thenReturn(identifier);
    when(consensus.sign(any(org.apache.tuweni.bytes.Bytes.class)))
        .thenThrow(new UnsupportedOperationException("not signed here"));
    final ArtifactSignerProvider provider = mock(ArtifactSignerProvider.class);
    when(provider.availableIdentifiers()).thenReturn(Set.of(identifier));
    when(provider.getSigner(identifier)).thenReturn(Optional.of(consensus));
    final RoutingContext context = mock(RoutingContext.class, RETURNS_DEEP_STUBS);
    when(context.body().asString())
        .thenReturn("{\"pubkey\":\"" + identifier + "\",\"scheme\":\"ECDSA\"}");

    new CommitBoostGenerateProxyKeyHandler(
            provider,
            new TestCommitBoostParameters(keystores, passwords),
            spec,
            NoOpMetricsSystem.NO_OP_COUNTER)
        .handle(context);

    verify(context).fail(eq(400), any(ErrorResponseException.class));
    try (Stream<Path> files = Files.walk(keystores)) {
      assertThat(files.filter(Files::isRegularFile)).isEmpty();
    }
  }

  @Test
  void aKeystoreThatCannotBeDeletedIsReportedWithTheFailure(
      @TempDir final Path keystores, @TempDir final Path passwords) throws Exception {
    final BlsArtifactSigner consensus =
        new BlsArtifactSigner(BLSKeyPair.random(new SecureRandom()), SignerOrigin.FILE_KEYSTORE);
    final ArtifactSignerProvider provider = mock(ArtifactSignerProvider.class);
    when(provider.availableIdentifiers()).thenReturn(Set.of(consensus.getIdentifier()));
    when(provider.getSigner(consensus.getIdentifier())).thenReturn(Optional.of(consensus));
    final Path keystoreDir = keystores.resolve(consensus.getIdentifier()).resolve("SECP256K1");
    when(provider.addProxySigner(any(), any()))
        .thenAnswer(
            invocation -> {
              Files.setPosixFilePermissions(
                  keystoreDir, PosixFilePermissions.fromString("r-x------"));
              throw new RejectedExecutionException();
            });
    final RoutingContext context = mock(RoutingContext.class, RETURNS_DEEP_STUBS);
    when(context.body().asString())
        .thenReturn("{\"pubkey\":\"" + consensus.getIdentifier() + "\",\"scheme\":\"ECDSA\"}");

    try {
      new CommitBoostGenerateProxyKeyHandler(
              provider,
              new TestCommitBoostParameters(keystores, passwords),
              spec,
              NoOpMetricsSystem.NO_OP_COUNTER)
          .handle(context);
    } finally {
      Files.setPosixFilePermissions(keystoreDir, PosixFilePermissions.fromString("rwx------"));
    }

    final ArgumentCaptor<ErrorResponseException> failure =
        ArgumentCaptor.forClass(ErrorResponseException.class);
    verify(context).fail(eq(500), failure.capture());
    assertThat(failure.getValue().getCause())
        .isInstanceOf(RejectedExecutionException.class)
        .satisfies(
            e ->
                assertThat(e.getSuppressed())
                    .singleElement()
                    .isInstanceOf(AccessDeniedException.class));
  }
}
