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
package tech.pegasys.web3signer.signing.bulkloading;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import tech.pegasys.teku.bls.BLS;
import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.protocol.UnsupportedProtocolVersionException;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki.ClientFiles;
import tech.pegasys.web3signer.keystorage.common.MappedResults;
import tech.pegasys.web3signer.signing.ArtifactSignature;
import tech.pegasys.web3signer.signing.ArtifactSigner;
import tech.pegasys.web3signer.signing.BlsArtifactSignature;
import tech.pegasys.web3signer.signing.EnclaveBlsArtifactSigner;
import tech.pegasys.web3signer.signing.Eth2ArtifactSigner;
import tech.pegasys.web3signer.signing.Eth2SigningMessage;
import tech.pegasys.web3signer.signing.FakeEnclaveSigner;
import tech.pegasys.web3signer.signing.KeyType;
import tech.pegasys.web3signer.signing.SignerUnavailableException;
import tech.pegasys.web3signer.signing.TestEnclaveSignerParameters;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader.EnclaveSignerStatus;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader.LoadedSigners;
import tech.pegasys.web3signer.signing.config.EnclaveSignerParameters;
import tech.pegasys.web3signer.signing.config.PinnedEnclaveKey;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import de.neuland.assertj.logging.ExpectedLogging;
import de.neuland.assertj.logging.ExpectedLoggingAssertions;
import de.neuland.assertj.logging.LogEvent;
import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

class BlsEnclaveBulkLoaderTest {
  private BlsArtifactSignature signRequestThrough(final ArtifactSigner signer) {
    return ((Eth2ArtifactSigner) signer).sign(FakeEnclaveSigner.signingMessage());
  }

  @RegisterExtension
  private final ExpectedLogging logging = ExpectedLogging.forSource(BlsEnclaveBulkLoader.class);

  @Test
  void loadsOneSignerPerEnclaveKeyAndSignsThroughTheEnclave() {
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(3);
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader = loader(enclave)) {
      enclave.load(keys);

      final MappedResults<ArtifactSigner> result = loader.load();
      assertThat(result.getErrorCount()).isZero();
      assertThat(result.getValues())
          .hasSize(3)
          .allMatch(EnclaveBlsArtifactSigner.class::isInstance);

      final Map<String, ArtifactSigner> byIdentifier =
          result.getValues().stream()
              .collect(Collectors.toMap(ArtifactSigner::getIdentifier, Function.identity()));
      for (final BLSKeyPair key : keys) {
        final ArtifactSigner signer = byIdentifier.get(key.getPublicKey().toString());
        assertThat(signer).isNotNull();
        assertThat(signer.getKeyType()).isEqualTo(KeyType.BLS);
        final Eth2SigningMessage message = FakeEnclaveSigner.signingMessage();
        final Bytes root = message.signingRoot();
        final BlsArtifactSignature signature = ((Eth2ArtifactSigner) signer).sign(message);
        assertThat(signature.getSignatureData()).isEqualTo(BLS.sign(key.getSecretKey(), root));
        assertThat(signature.asHex())
            .isEqualTo(BLS.sign(key.getSecretKey(), root).toBytesCompressed().toHexString());
      }

      // a reload sees keys added since, through the same client
      enclave.load(FakeEnclaveSigner.randomKeys(2));
      assertThat(loader.load().getValues()).hasSize(5);
    }
  }

  @Test
  void keepsTheLastLoadedSignersWithAnErrorWhenTheEnclaveIsStopped() {
    final FakeEnclaveSigner enclave = new FakeEnclaveSigner();
    try (BlsEnclaveBulkLoader loader = loader(enclave)) {
      enclave.load(FakeEnclaveSigner.randomKeys(2));
      final MappedResults<ArtifactSigner> loaded = loader.load();
      assertThat(loaded.getErrorCount()).isZero();
      assertThat(loaded.getValues()).hasSize(2);

      enclave.close();

      final MappedResults<ArtifactSigner> reloaded = loader.load();
      assertThat(reloaded.getErrorCount()).isEqualTo(1);
      assertThat(reloaded.getValues()).containsExactlyElementsOf(loaded.getValues());
      // an outage needs no stack trace
      ExpectedLoggingAssertions.assertThat(logging)
          .hasNoErrorMessage()
          .warningMessages()
          .allSatisfy(event -> assertThat(event.getThrowable()).isNull())
          .extracting(LogEvent::getMessage)
          .satisfiesExactly(
              message ->
                  assertThat(message)
                      .startsWith(
                          "Unable to load keys from the enclave signer: "
                              + "Enclave signer unavailable: "),
              message ->
                  assertThat(message)
                      .isEqualTo("Keeping 2 enclave signer keys from the last successful load"));
    } finally {
      enclave.close();
    }
  }

  @Test
  void keepsTheLastLoadedSignersWithAnErrorWhenTheEnclaveRefusesToListKeys() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader = loader(enclave)) {
      enclave.load(FakeEnclaveSigner.randomKeys(2));
      final MappedResults<ArtifactSigner> loaded = loader.load();
      assertThat(loaded.getErrorCount()).isZero();

      enclave.refuse(Protocol.GET_PUBLIC_KEYS, Protocol.INTERNAL_ERROR);

      final MappedResults<ArtifactSigner> reloaded = loader.load();
      assertThat(reloaded.getErrorCount()).isEqualTo(1);
      assertThat(reloaded.getValues()).containsExactlyElementsOf(loaded.getValues());
    }
  }

  @Test
  void logsARefusalWithItsReasonAndNoStackTrace() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader = loader(enclave)) {
      enclave.load(FakeEnclaveSigner.randomKeys(2));
      enclave.refuse(Protocol.GET_PUBLIC_KEYS, Protocol.INTERNAL_ERROR);

      assertThat(loader.load().getErrorCount()).isEqualTo(1);

      ExpectedLoggingAssertions.assertThat(logging)
          .errorMessages()
          .singleElement()
          .satisfies(
              event -> {
                assertThat(event.getMessage())
                    .isEqualTo(
                        "Unable to load keys from the enclave signer: Enclave signer refused"
                            + " GET_PUBLIC_KEYS: INTERNAL_ERROR (refused by the fake)");
                assertThat(event.getThrowable()).isNull();
              });
    }
  }

  @Test
  void keepsTheLastLoadedSignersWithAnErrorWhenTheEnclaveSpeaksAnotherProtocolVersion() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader = loader(enclave)) {
      enclave.load(FakeEnclaveSigner.randomKeys(2));
      final MappedResults<ArtifactSigner> loaded = loader.load();
      assertThat(loaded.getErrorCount()).isZero();

      enclave.speakProtocolVersion(Protocol.VERSION + 1);

      final MappedResults<ArtifactSigner> reloaded = loader.load();
      assertThat(reloaded.getErrorCount()).isEqualTo(1);
      assertThat(reloaded.getValues()).containsExactlyElementsOf(loaded.getValues());
      // anything other than an outage is logged with its stack trace
      ExpectedLoggingAssertions.assertThat(logging)
          .errorMessages()
          .singleElement()
          .satisfies(
              event -> {
                assertThat(event.getMessage())
                    .isEqualTo("Unable to load keys from the enclave signer");
                assertThat(event.getThrowable())
                    .isInstanceOf(UnsupportedProtocolVersionException.class);
              });
    }
  }

  @Test
  void replacesTheKeptSignersOnceARestartedEnclaveIsProvisionedAgain() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader = loader(enclave)) {
      enclave.load(FakeEnclaveSigner.randomKeys(2));
      final MappedResults<ArtifactSigner> loaded = loader.load();
      assertThat(loaded.getErrorCount()).isZero();

      enclave.restart();

      final MappedResults<ArtifactSigner> unprovisioned = loader.load();
      assertThat(unprovisioned.getErrorCount()).isEqualTo(1);
      assertThat(unprovisioned.getValues()).containsExactlyElementsOf(loaded.getValues());
      assertThatThrownBy(() -> signRequestThrough(loaded.getValues().iterator().next()))
          .isInstanceOf(SignerUnavailableException.class);

      final List<BLSKeyPair> newKeys = FakeEnclaveSigner.randomKeys(3);
      enclave.load(newKeys);

      final MappedResults<ArtifactSigner> reprovisioned = loader.load();
      assertThat(reprovisioned.getErrorCount()).isZero();
      assertThat(reprovisioned.getValues())
          .extracting(ArtifactSigner::getIdentifier)
          .containsExactlyInAnyOrderElementsOf(
              newKeys.stream().map(key -> key.getPublicKey().toString()).toList());

      // a later outage keeps the new signers, not the first ones
      enclave.restart();
      assertThat(loader.load().getValues()).containsExactlyElementsOf(reprovisioned.getValues());
    }
  }

  @Test
  void returnsAnErrorResultWhenTheEnclaveHoldsNoKeysYet() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader = loader(enclave)) {
      final MappedResults<ArtifactSigner> result = loader.load();
      assertThat(result.getErrorCount()).isEqualTo(1);
      assertThat(result.getValues()).isEmpty();
      // not provisioned yet counts as an outage, and there are no keys to keep
      ExpectedLoggingAssertions.assertThat(logging)
          .hasNoErrorMessage()
          .warningMessages()
          .extracting(LogEvent::getMessage)
          .satisfiesExactly(
              message ->
                  assertThat(message)
                      .startsWith(
                          "Unable to load keys from the enclave signer: "
                              + "Enclave signer refused GET_PUBLIC_KEYS: NOT_INITIALIZED"));
    }
  }

  @Test
  void loadsNothingBeforeWeb3SignerHasProvisionedTheEnclaveAndWarnsOfNothing() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader =
            new BlsEnclaveBulkLoader(
                new TestEnclaveSignerParameters(enclave.address().toString()),
                new PinnedEnclaveKey())) {
      enclave.load(FakeEnclaveSigner.randomKeys(2));

      final MappedResults<ArtifactSigner> result = loader.load();

      // at every start, before the supervisor's first provisioning: not an outage to warn of, but
      // no key is loaded either, so the key source does not look healthy if provisioning never
      // comes
      assertThat(result.getErrorCount()).isEqualTo(1);
      assertThat(result.getValues()).isEmpty();
      assertThat(enclave.requests(Protocol.STATUS)).isZero();
      assertThat(enclave.requests(Protocol.GET_PUBLIC_KEYS)).isZero();
      ExpectedLoggingAssertions.assertThat(logging).hasNoErrorMessage().hasNoWarningMessage();
    }
  }

  @Test
  void loadsTheKeysOnceTheEnclaveIsProvisioned() {
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(2);
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader = loader(enclave)) {
      assertThat(loader.load().getErrorCount()).isEqualTo(1);

      enclave.load(keys);

      final MappedResults<ArtifactSigner> result = loader.load();
      assertThat(result.getErrorCount()).isZero();
      assertThat(result.getValues())
          .extracting(ArtifactSigner::getIdentifier)
          .containsExactlyInAnyOrderElementsOf(
              keys.stream().map(key -> key.getPublicKey().toString()).toList());
    }
  }

  @Test
  void signersAreUnavailableOnceTheLoaderIsClosed() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner()) {
      enclave.load(FakeEnclaveSigner.randomKeys(1));
      final BlsEnclaveBulkLoader loader = loader(enclave);
      final MappedResults<ArtifactSigner> loaded = loader.load();
      final ArtifactSigner signer = loaded.getValues().iterator().next();

      loader.close();

      assertThatThrownBy(() -> signRequestThrough(signer))
          .isInstanceOf(SignerUnavailableException.class);
      final MappedResults<ArtifactSigner> reloaded = loader.load();
      assertThat(reloaded.getErrorCount()).isEqualTo(1);
      assertThat(reloaded.getValues()).containsExactlyElementsOf(loaded.getValues());
      assertThatThrownBy(loader::status)
          .isInstanceOf(SignerUnavailableException.class)
          .hasMessage("Signer unavailable: Enclave client is closed");
    }
  }

  @Test
  void statusReportsTheKeysAndBootId() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader = loader(enclave)) {
      assertThat(loader.status())
          .isEqualTo(new EnclaveSignerStatus(0, enclave.bootId(), LoadedSigners.NOT_LOADED));

      enclave.load(FakeEnclaveSigner.randomKeys(3));

      assertThat(loader.status())
          .isEqualTo(new EnclaveSignerStatus(3, enclave.bootId(), LoadedSigners.NOT_LOADED));
    }
  }

  @Test
  void statusReportsKeysAddedToTheSameBootUntilTheNextLoad() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader = loader(enclave)) {
      enclave.load(FakeEnclaveSigner.randomKeys(2));
      loader.load();
      assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.CURRENT);

      enclave.load(FakeEnclaveSigner.randomKeys(1));
      assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.KEYS_ADDED);

      loader.load();
      assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.CURRENT);
    }
  }

  @Test
  void statusReportsARestartUntilTheNextSuccessfulLoad() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader = loader(enclave)) {
      enclave.load(FakeEnclaveSigner.randomKeys(2));
      loader.load();

      enclave.restart();
      assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.RESTARTED);
      // not provisioned yet: the failed load keeps the old signers, which are still stale
      assertThat(loader.load().getErrorCount()).isEqualTo(1);
      assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.RESTARTED);

      // as many keys as before, but other ones: the key count alone would call this current
      enclave.load(FakeEnclaveSigner.randomKeys(2));
      assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.RESTARTED);

      loader.load();
      assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.CURRENT);
    }
  }

  @Test
  void statusReportsARestartDuringALoad() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader = loader(enclave)) {
      enclave.load(FakeEnclaveSigner.randomKeys(2));
      // the load is told the boot id, then lists the keys of the next boot
      final List<BLSKeyPair> newKeys = FakeEnclaveSigner.randomKeys(2);
      enclave.afterNextStatusAnswer(() -> enclave.restart(newKeys));

      final MappedResults<ArtifactSigner> result = loader.load();
      assertThat(result.getErrorCount()).isZero();
      assertThat(result.getValues())
          .extracting(ArtifactSigner::getIdentifier)
          .containsExactlyInAnyOrderElementsOf(
              newKeys.stream().map(key -> key.getPublicKey().toString()).toList());

      // signers of the new boot, recorded under the old one: at worst a needless reload
      assertThat(loader.status())
          .isEqualTo(new EnclaveSignerStatus(2, enclave.bootId(), LoadedSigners.RESTARTED));
    }
  }

  @Test
  void aReloadDuringStatusIsNotReportedAsARestart() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader = loader(enclave)) {
      enclave.load(FakeEnclaveSigner.randomKeys(2));
      loader.load();

      // the enclave has answered with 2 keys when a third is added and loaded
      final AtomicReference<MappedResults<ArtifactSigner>> reload = new AtomicReference<>();
      enclave.beforeNextStatusAnswer(
          () -> {
            enclave.load(FakeEnclaveSigner.randomKeys(1));
            reload.set(loader.load());
          });

      assertThat(loader.status())
          .isEqualTo(new EnclaveSignerStatus(2, enclave.bootId(), LoadedSigners.CURRENT));
      assertThat(reload.get().getValues()).hasSize(3);
    }
  }

  @Test
  void statusIsUnavailableOnceTheEnclaveIsStopped() {
    final FakeEnclaveSigner enclave = new FakeEnclaveSigner();
    try (BlsEnclaveBulkLoader loader = loader(enclave)) {
      loader.status();

      enclave.close();

      assertThatThrownBy(loader::status)
          .isInstanceOf(SignerUnavailableException.class)
          .hasMessageStartingWith("Signer unavailable: ");
    } finally {
      enclave.close();
    }
  }

  @Test
  void statusIsUnavailableWhenTheEnclaveSpeaksAnotherProtocolVersion() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader = loader(enclave)) {
      enclave.speakProtocolVersion(Protocol.VERSION + 1);

      assertThatThrownBy(loader::status)
          .isInstanceOf(SignerUnavailableException.class)
          .hasMessageStartingWith("Signer unavailable: Signer speaks protocol version")
          .hasCauseInstanceOf(UnsupportedProtocolVersionException.class);
    }
  }

  @Test
  void statusGivesUpWellBeforeTheRequestTimeout() throws Exception {
    // accepts connections (backlog) but never reads or answers
    try (ServerSocket silent = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        BlsEnclaveBulkLoader loader =
            new BlsEnclaveBulkLoader(
                new TestEnclaveSignerParameters("tcp:127.0.0.1:" + silent.getLocalPort()),
                FakeEnclaveSigner.pinnedKey())) {
      final long start = System.nanoTime();

      assertThatThrownBy(loader::status)
          .isInstanceOf(SignerUnavailableException.class)
          .hasMessageContaining("did not answer within 500 ms");
      // the 5 s request timeout of the parameters does not apply
      assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(2));
    }
  }

  @Test
  void statusUsesTheRequestTimeoutWhenItIsShorter() throws Exception {
    // accepts connections (backlog) but never reads or answers
    try (ServerSocket silent = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        BlsEnclaveBulkLoader loader =
            new BlsEnclaveBulkLoader(
                new TestEnclaveSignerParameters("tcp:127.0.0.1:" + silent.getLocalPort(), 4, 100),
                FakeEnclaveSigner.pinnedKey())) {
      assertThatThrownBy(loader::status)
          .isInstanceOf(SignerUnavailableException.class)
          .hasMessageContaining("did not answer within 100 ms");
    }
  }

  @Test
  void returnsAnErrorResultWhenNothingListens() {
    try (BlsEnclaveBulkLoader loader =
        new BlsEnclaveBulkLoader(
            new TestEnclaveSignerParameters("tcp:127.0.0.1:1"), FakeEnclaveSigner.pinnedKey())) {
      final MappedResults<ArtifactSigner> result = loader.load();
      assertThat(result.getErrorCount()).isEqualTo(1);
      assertThat(result.getValues()).isEmpty();
    }
  }

  @Test
  void staysWithinTheMaxConnectionsWhileSigningAndAnsweringStatus() throws Exception {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader =
            new BlsEnclaveBulkLoader(
                new TestEnclaveSignerParameters(enclave.address().toString(), 2),
                FakeEnclaveSigner.pinnedKey())) {
      enclave.load(FakeEnclaveSigner.randomKeys(1));
      final ArtifactSigner signer = loader.load().getValues().iterator().next();

      final ExecutorService executor = Executors.newFixedThreadPool(8);
      try {
        final List<Future<?>> requests =
            IntStream.range(0, 8)
                .<Future<?>>mapToObj(
                    i ->
                        executor.submit(
                            () -> {
                              for (int j = 0; j < 20; j++) {
                                signRequestThrough(signer);
                                loader.status();
                              }
                            }))
                .toList();
        for (final Future<?> request : requests) {
          request.get();
        }
      } finally {
        executor.shutdownNow();
      }

      assertThat(enclave.peakConnections()).isLessThanOrEqualTo(2);
    }
  }

  @Test
  void statusDoesNotWaitBehindSigning() throws Exception {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader =
            new BlsEnclaveBulkLoader(
                new TestEnclaveSignerParameters(enclave.address().toString(), 2),
                FakeEnclaveSigner.pinnedKey())) {
      enclave.load(FakeEnclaveSigner.randomKeys(1));
      final ArtifactSigner signer = loader.load().getValues().iterator().next();
      enclave.holdSigning();

      final ExecutorService executor = Executors.newSingleThreadExecutor();
      try {
        final Future<ArtifactSignature<?>> signing =
            executor.submit(() -> signRequestThrough(signer));
        enclave.awaitHeldSign();

        // the only signing connection is busy, but status has one of its own
        assertThat(loader.status().keyCount()).isEqualTo(1);

        enclave.releaseSigning();
        assertThat(signing.get(5, TimeUnit.SECONDS)).isNotNull();
      } finally {
        executor.shutdownNow();
      }
    }
  }

  @Test
  void rejectsFewerThanTwoMaxConnections() {
    assertThatThrownBy(
            () ->
                new BlsEnclaveBulkLoader(
                    new TestEnclaveSignerParameters("tcp:127.0.0.1:1", 1),
                    FakeEnclaveSigner.pinnedKey()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("at least 2");
  }

  @Test
  void rejectsAsManyMaxConnectionsAsTheEnclaveSignerServes() {
    assertThatThrownBy(
            () ->
                new BlsEnclaveBulkLoader(
                    new TestEnclaveSignerParameters("tcp:127.0.0.1:1", Protocol.MAX_CONNECTIONS),
                    FakeEnclaveSigner.pinnedKey()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("at most " + (Protocol.MAX_CONNECTIONS - 1));
  }

  @Test
  void theMostMaxConnectionsLeaveOneConnectionForProvisioning() throws Exception {
    final int maxConnections = Protocol.MAX_CONNECTIONS - 1;
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader =
            new BlsEnclaveBulkLoader(
                new TestEnclaveSignerParameters(enclave.address().toString(), maxConnections),
                FakeEnclaveSigner.pinnedKey())) {
      enclave.load(FakeEnclaveSigner.randomKeys(1));
      final ArtifactSigner signer = loader.load().getValues().iterator().next();
      enclave.holdSigning();

      final int signingConnections = maxConnections - 1;
      final ExecutorService executor = Executors.newFixedThreadPool(signingConnections);
      try {
        final List<Future<?>> signing =
            IntStream.range(0, signingConnections)
                .<Future<?>>mapToObj(i -> executor.submit(() -> signRequestThrough(signer)))
                .toList();
        for (int i = 0; i < signingConnections; i++) {
          enclave.awaitHeldSign();
        }

        // every signing connection is busy, and status takes the last one
        assertThat(loader.status().keyCount()).isEqualTo(1);
        // the host can still connect to provision the enclave signer
        try (EnclaveClient host =
            EnclaveClient.create(
                enclave.address(),
                TestChannelPki.shared().clientContext(),
                new EnclaveClient.Options(1, Duration.ofSeconds(5)))) {
          assertThat(host.status().keyCount()).isEqualTo(1);
        }
        assertThat(enclave.peakConnections()).isEqualTo(Protocol.MAX_CONNECTIONS);

        enclave.releaseSigning();
        for (final Future<?> sign : signing) {
          assertThat(sign.get(5, TimeUnit.SECONDS)).isNotNull();
        }
      } finally {
        executor.shutdownNow();
      }
    }
  }

  @Test
  void rejectsARequestTimeoutUnderOneMillisecond() {
    assertThatThrownBy(
            () ->
                new BlsEnclaveBulkLoader(
                    new TestEnclaveSignerParameters("tcp:127.0.0.1:1", 4, 0),
                    FakeEnclaveSigner.pinnedKey()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("request timeout");
  }

  @Test
  void rejectsAnInvalidAddress() {
    assertThatThrownBy(
            () ->
                new BlsEnclaveBulkLoader(
                    new TestEnclaveSignerParameters("udp:x:1"), FakeEnclaveSigner.pinnedKey()))
        .isInstanceOf(IllegalArgumentException.class);
  }

  private BlsEnclaveBulkLoader loader(final FakeEnclaveSigner enclave) {
    return new BlsEnclaveBulkLoader(
        new TestEnclaveSignerParameters(enclave.address().toString()),
        FakeEnclaveSigner.pinnedKey());
  }

  /** The test parameters, but presenting the client certificate of {@code client}. */
  private static EnclaveSignerParameters presenting(
      final FakeEnclaveSigner enclave, final ClientFiles client) {
    final TestEnclaveSignerParameters parameters =
        new TestEnclaveSignerParameters(enclave.address().toString());
    return new EnclaveSignerParameters() {
      @Override
      public boolean isEnabled() {
        return true;
      }

      @Override
      public String getAddress() {
        return parameters.getAddress();
      }

      @Override
      public int getMaxConnections() {
        return parameters.getMaxConnections();
      }

      @Override
      public int getRequestTimeoutMillis() {
        return parameters.getRequestTimeoutMillis();
      }

      @Override
      public Path getTlsKeyStoreFile() {
        return client.keyStore();
      }

      @Override
      public Path getTlsKeyStorePasswordFile() {
        return client.keyStorePasswordFile();
      }

      @Override
      public Path getBundleFile() {
        return parameters.getBundleFile();
      }

      @Override
      public Optional<Boolean> getVerifyKeyPolicy() {
        return parameters.getVerifyKeyPolicy();
      }

      @Override
      public Path getDevMasterKeyFile() {
        return parameters.getDevMasterKeyFile();
      }
    };
  }

  @Test
  void loadsNothingFromAnEnclaveThatPresentsAnotherKeyThanThePinnedOne() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader = loader(enclave)) {
      enclave.load(FakeEnclaveSigner.randomKeys(2));
      // an enclave that restarted with a new TLS key and was not provisioned again, or another one
      enclave.presentEnclaveIdentity(TestChannelPki.create().enclave());

      final MappedResults<ArtifactSigner> result = loader.load();
      assertThat(result.getErrorCount()).isEqualTo(1);
      assertThat(result.getValues()).isEmpty();
      ExpectedLoggingAssertions.assertThat(logging)
          .warningMessages()
          .extracting(LogEvent::getMessage)
          .anySatisfy(message -> assertThat(message).contains("TLS key differs from"));
    }
  }

  @Test
  void loadsNothingWhenTheEnclaveRefusesTheClientCertificate() {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader =
            new BlsEnclaveBulkLoader(
                presenting(enclave, TestChannelPki.create().clientFiles()),
                FakeEnclaveSigner.pinnedKey())) {
      enclave.load(FakeEnclaveSigner.randomKeys(2));

      final MappedResults<ArtifactSigner> result = loader.load();
      assertThat(result.getErrorCount()).isEqualTo(1);
      assertThat(result.getValues()).isEmpty();
      ExpectedLoggingAssertions.assertThat(logging)
          .warningMessages()
          .extracting(LogEvent::getMessage)
          .anySatisfy(
              message ->
                  assertThat(message)
                      .contains("The enclave signer does not accept this client certificate"));
    }
  }
}
