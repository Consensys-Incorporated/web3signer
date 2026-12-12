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
package tech.pegasys.web3signer.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import tech.pegasys.teku.bls.BLS;
import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.core.EnclaveSignerSupervisor.Monitor;
import tech.pegasys.web3signer.core.EnclaveSignerSupervisor.Provisioner;
import tech.pegasys.web3signer.core.EnclaveSignerSupervisor.Provisioning;
import tech.pegasys.web3signer.core.EnclaveSignerSupervisor.ProvisioningState;
import tech.pegasys.web3signer.enclave.client.EnclaveUnavailableException;
import tech.pegasys.web3signer.enclave.host.EnclaveHostException;
import tech.pegasys.web3signer.enclave.host.KeyBundle;
import tech.pegasys.web3signer.enclave.host.KeyBundleFile;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;
import tech.pegasys.web3signer.enclave.protocol.Messages.Status;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.signer.InProcessEnclaveSigner;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;
import tech.pegasys.web3signer.keystorage.common.MappedResults;
import tech.pegasys.web3signer.signing.ArtifactSigner;
import tech.pegasys.web3signer.signing.ArtifactSignerProvider;
import tech.pegasys.web3signer.signing.EnclaveProxy;
import tech.pegasys.web3signer.signing.Eth2ArtifactSigner;
import tech.pegasys.web3signer.signing.Eth2SigningMessage;
import tech.pegasys.web3signer.signing.FakeEnclaveSigner;
import tech.pegasys.web3signer.signing.SignerUnavailableException;
import tech.pegasys.web3signer.signing.TestEnclaveSignerParameters;
import tech.pegasys.web3signer.signing.TestKeyBundles;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader.LoadedSigners;
import tech.pegasys.web3signer.signing.config.EnclaveSignerParameters;
import tech.pegasys.web3signer.signing.config.PinnedEnclaveKey;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The supervisor against the real enclave signer, on the dev platform, behind a proxy. */
class EnclaveSignerSupervisorTest {
  private static final Instant START = Instant.parse("2026-12-11T10:00:00Z");

  @TempDir Path dir;

  private final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(2);
  private final EnclaveProxy proxy = new EnclaveProxy();
  private final TestClock clock = new TestClock();
  private final PinnedEnclaveKey pinned = new PinnedEnclaveKey();
  private final AtomicInteger provisionings = new AtomicInteger();
  private final AtomicInteger reloads = new AtomicInteger();
  private final List<AutoCloseable> closeables = new ArrayList<>();
  private InProcessEnclaveSigner enclave;
  private Path masterKeyFile;
  private Path bundleFile;
  private TestEnclaveSignerParameters parameters;
  private BlsEnclaveBulkLoader loader;
  private ArtifactSignerProvider provider;

  @BeforeEach
  void setUp() {
    enclave = startEnclave();
    masterKeyFile = TestKeyBundles.writeMasterKey(dir.resolve("master.key"));
    bundleFile = TestKeyBundles.seal(masterKeyFile, keys, dir.resolve("bundle.json"));
    parameters =
        new TestEnclaveSignerParameters(proxy.address().toString(), bundleFile, masterKeyFile);
    loader = new BlsEnclaveBulkLoader(parameters, pinned);
    provider = mock(ArtifactSignerProvider.class);
    when(provider.load())
        .thenAnswer(
            invocation -> {
              reloads.incrementAndGet();
              return CompletableFuture.completedFuture(loader.load().getErrorCount());
            });
  }

  @AfterEach
  void tearDown() throws Exception {
    loader.close();
    proxy.close();
    enclave.close();
    for (final AutoCloseable closeable : closeables) {
      closeable.close();
    }
  }

  private InProcessEnclaveSigner startEnclave() {
    final InProcessEnclaveSigner started = new InProcessEnclaveSigner();
    proxy.target(started.address());
    return started;
  }

  private void restartEnclave() {
    enclave.close();
    enclave = startEnclave();
  }

  /** A supervisor with the real monitor and provisioner, counting provisionings. */
  private EnclaveSignerSupervisor supervisor() {
    final Provisioner real =
        EnclaveSignerSupervisor.provisioner(parameters, EnclaveBundleSource.of(parameters));
    return supervisor(
        bundle -> {
          provisionings.incrementAndGet();
          return real.provision(bundle);
        });
  }

  private EnclaveSignerSupervisor supervisor(final Provisioner provisioner) {
    return supervisor(EnclaveSignerSupervisor.monitor(parameters), provisioner);
  }

  private EnclaveSignerSupervisor supervisor(final Monitor monitor, final Provisioner provisioner) {
    return new EnclaveSignerSupervisor(
        EnclaveBundleSource.of(parameters),
        monitor,
        provisioner,
        pinned,
        loader,
        List.of(provider),
        clock);
  }

  private long enclaveKeyCount() {
    return EnclaveSignerSupervisor.monitor(parameters).status().keyCount();
  }

  private String enclaveBootId() {
    return EnclaveSignerSupervisor.monitor(parameters).status().bootId();
  }

  private void assertSignsWithEveryKey(final List<BLSKeyPair> expected) {
    final MappedResults<ArtifactSigner> loaded = loader.load();
    assertThat(loaded.getErrorCount()).isZero();
    assertThat(loaded.getValues()).hasSize(expected.size());
    for (final BLSKeyPair key : expected) {
      final ArtifactSigner signer =
          loaded.getValues().stream()
              .filter(s -> s.getIdentifier().equals(key.getPublicKey().toString()))
              .findFirst()
              .orElseThrow();
      final Eth2SigningMessage message = FakeEnclaveSigner.signingMessage();
      assertThat(
              BLS.verify(
                  key.getPublicKey(),
                  message.signingRoot(),
                  ((Eth2ArtifactSigner) signer).sign(message).getSignatureData()))
          .isTrue();
    }
  }

  @Test
  void theFirstPollProvisionsPinsTheEnclaveKeyAndLoadsTheSigners() {
    final EnclaveSignerSupervisor supervisor = supervisor();
    assertThat(supervisor.provisioning().state()).isEqualTo(ProvisioningState.NOT_PROVISIONED);
    assertThat(pinned.get()).isEmpty();

    supervisor.run();

    assertThat(provisionings).hasValue(1);
    assertThat(supervisor.provisioning())
        .isEqualTo(
            new Provisioning(ProvisioningState.PROVISIONED, Optional.empty(), Optional.empty()));
    assertThat(pinned.get()).isPresent();
    assertThat(reloads).hasValue(1);
    assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.CURRENT);
    assertSignsWithEveryKey(keys);

    // the same boot, still provisioned and current: nothing to do
    supervisor.run();
    supervisor.run();
    assertThat(provisionings).hasValue(1);
    assertThat(reloads).hasValue(1);
  }

  @Test
  void anEnclaveRestartIsProvisionedAgainWithItsNewKeyPinnedAndTheSignersReloaded() {
    final EnclaveSignerSupervisor supervisor = supervisor();
    supervisor.run();
    final byte[] firstKey = pinned.get().orElseThrow();
    final String firstBoot = enclaveBootId();

    restartEnclave();
    // the signing connections accept only the key of the enclave that was provisioned
    assertThatThrownBy(loader::status).isInstanceOf(SignerUnavailableException.class);

    supervisor.run();

    assertThat(provisionings).hasValue(2);
    assertThat(enclaveBootId()).isNotEqualTo(firstBoot);
    assertThat(pinned.get()).isPresent().get().isNotEqualTo(firstKey);
    assertThat(reloads).hasValue(2);
    assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.CURRENT);
    assertSignsWithEveryKey(keys);
  }

  @Test
  void aRestartedEnclaveThatSomeoneElseProvisionedIsProvisionedAgainToPinItsKey() {
    final EnclaveSignerSupervisor supervisor = supervisor();
    supervisor.run();
    final byte[] firstKey = pinned.get().orElseThrow();

    restartEnclave();
    // provisioned by an operator before the next poll: it holds keys, but not its key pinned here
    EnclaveSignerSupervisor.provisioner(parameters, EnclaveBundleSource.of(parameters))
        .provision(EnclaveBundleSource.of(parameters).read());
    assertThat(enclaveKeyCount()).isEqualTo(2);

    supervisor.run();

    assertThat(provisionings).hasValue(2);
    assertThat(pinned.get()).isPresent().get().isNotEqualTo(firstKey);
    assertSignsWithEveryKey(keys);
  }

  @Test
  void theProvisionedBootReportingNoKeysIsProvisionedAgain() {
    final Monitor real = EnclaveSignerSupervisor.monitor(parameters);
    final AtomicInteger emptyAnswers = new AtomicInteger();
    final Monitor monitor =
        () -> {
          final Status status = real.status();
          if (emptyAnswers.getAndDecrement() <= 0) {
            return status;
          }
          return new Status(
              status.protocolVersion(),
              status.platform(),
              status.cpus(),
              0,
              status.trustInstalled(),
              status.bootId(),
              status.version());
        };
    final Provisioner provisioner =
        EnclaveSignerSupervisor.provisioner(parameters, EnclaveBundleSource.of(parameters));
    final EnclaveSignerSupervisor supervisor =
        supervisor(
            monitor,
            bundle -> {
              provisionings.incrementAndGet();
              return provisioner.provision(bundle);
            });
    supervisor.run();
    assertThat(provisionings).hasValue(1);

    emptyAnswers.set(1);
    supervisor.run();

    assertThat(provisionings).hasValue(2);
  }

  @Test
  void aRefusalBacksOffAndShowsItsReasonWithoutRestartingTheEnclave() throws Exception {
    final Path sealedWith = Files.copy(masterKeyFile, dir.resolve("sealed-with.key"));
    TestKeyBundles.writeMasterKey(masterKeyFile);
    final EnclaveSignerSupervisor supervisor = supervisor();
    final String boot = enclaveBootId();

    supervisor.run();

    final Provisioning failed = supervisor.provisioning();
    assertThat(failed.state()).isEqualTo(ProvisioningState.FAILED);
    assertThat(failed.lastError()).isPresent();
    assertThat(failed.nextAttempt()).contains(START.plus(EnclaveSignerSupervisor.FIRST_BACKOFF));
    assertThat(pinned.get()).isEmpty();
    assertThat(reloads).hasValue(0);
    assertThat(enclaveBootId()).isEqualTo(boot);

    // fixed meanwhile, but only tried again once the back-off is over
    Files.copy(sealedWith, masterKeyFile, StandardCopyOption.REPLACE_EXISTING);
    clock.advance(EnclaveSignerSupervisor.POLL_INTERVAL);
    supervisor.run();
    assertThat(provisionings).hasValue(1);
    assertThat(supervisor.provisioning()).isEqualTo(failed);

    clock.advance(EnclaveSignerSupervisor.FIRST_BACKOFF);
    supervisor.run();
    assertThat(provisionings).hasValue(2);
    assertThat(supervisor.provisioning().state()).isEqualTo(ProvisioningState.PROVISIONED);
    assertThat(enclaveBootId()).isEqualTo(boot);
    assertSignsWithEveryKey(keys);
  }

  @Test
  void theBackOffDoublesUpToFiveMinutesAndStartsAgainAfterASuccess() {
    final AtomicInteger refusals = new AtomicInteger(6);
    final Provisioner real =
        EnclaveSignerSupervisor.provisioner(parameters, EnclaveBundleSource.of(parameters));
    final EnclaveSignerSupervisor supervisor =
        supervisor(
            bundle -> {
              if (refusals.getAndDecrement() > 0) {
                throw new IllegalStateException("KMS refused the release");
              }
              return real.provision(bundle);
            });

    final List<Duration> waits = new ArrayList<>();
    for (int i = 0; i < 6; i++) {
      supervisor.run();
      final Instant next = supervisor.provisioning().nextAttempt().orElseThrow();
      waits.add(Duration.between(clock.instant(), next));
      clock.set(next);
    }
    assertThat(waits)
        .containsExactly(
            Duration.ofSeconds(30),
            Duration.ofSeconds(60),
            Duration.ofSeconds(120),
            Duration.ofSeconds(240),
            Duration.ofMinutes(5),
            Duration.ofMinutes(5));
    assertThat(supervisor.provisioning().lastError()).contains("KMS refused the release");

    supervisor.run();
    assertThat(supervisor.provisioning().state()).isEqualTo(ProvisioningState.PROVISIONED);
    restartEnclave();
    refusals.set(1);
    supervisor.run();
    assertThat(supervisor.provisioning().nextAttempt())
        .contains(clock.instant().plus(EnclaveSignerSupervisor.FIRST_BACKOFF));
  }

  @Test
  void anUnreachableEnclaveDuringProvisioningIsTriedAgainAtTheNextPoll() {
    final AtomicInteger attempts = new AtomicInteger();
    final EnclaveSignerSupervisor supervisor =
        supervisor(
            bundle -> {
              attempts.incrementAndGet();
              throw new EnclaveHostException(
                  "Enclave connection failed: Connection refused",
                  new EnclaveUnavailableException("Connection refused"));
            });

    supervisor.run();
    assertThat(supervisor.provisioning().state()).isEqualTo(ProvisioningState.FAILED);
    assertThat(supervisor.provisioning().nextAttempt())
        .contains(START.plus(EnclaveSignerSupervisor.POLL_INTERVAL));

    clock.advance(EnclaveSignerSupervisor.POLL_INTERVAL);
    supervisor.run();
    assertThat(attempts).hasValue(2);
  }

  @Test
  void aClientCertificateTheEnclaveDoesNotAcceptBacksOff() {
    final AtomicInteger attempts = new AtomicInteger();
    final EnclaveSignerSupervisor supervisor =
        supervisor(
            bundle -> {
              attempts.incrementAndGet();
              throw new EnclaveHostException(
                  "Enclave connection failed: The enclave signer does not accept this client"
                      + " certificate",
                  new EnclaveUnavailableException(
                      "The enclave signer does not accept this client certificate", null, true));
            });

    supervisor.run();
    clock.advance(EnclaveSignerSupervisor.POLL_INTERVAL);
    supervisor.run();

    assertThat(attempts).hasValue(1);
    assertThat(supervisor.provisioning().nextAttempt())
        .contains(START.plus(EnclaveSignerSupervisor.FIRST_BACKOFF));
  }

  @Test
  void anUnreachableEnclaveIsNotProvisionedAndLeavesTheStateAsItWas() {
    proxy.target(null);
    final AtomicInteger attempts = new AtomicInteger();
    final EnclaveSignerSupervisor supervisor =
        supervisor(
            bundle -> {
              attempts.incrementAndGet();
              throw new IllegalStateException("not expected");
            });

    supervisor.run();

    assertThat(attempts).hasValue(0);
    assertThat(supervisor.provisioning().state()).isEqualTo(ProvisioningState.NOT_PROVISIONED);
  }

  @Test
  void keysAddedInTheSameBootAreReloadedWithoutProvisioningAgain() {
    final EnclaveSignerSupervisor supervisor = supervisor();
    supervisor.run();
    final List<BLSKeyPair> added = FakeEnclaveSigner.randomKeys(1);
    // someone else provisions another bundle into the same boot
    final Path otherBundle = TestKeyBundles.seal(masterKeyFile, added, dir.resolve("other.json"));
    final EnclaveBundleSource other =
        EnclaveBundleSource.of(
            new TestEnclaveSignerParameters(
                proxy.address().toString(), otherBundle, masterKeyFile));
    EnclaveSignerSupervisor.provisioner(parameters, other).provision(other.read());
    assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.KEYS_ADDED);

    supervisor.run();

    assertThat(provisionings).hasValue(1);
    assertThat(reloads).hasValue(2);
    assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.CURRENT);
    assertSignsWithEveryKey(Stream.concat(keys.stream(), added.stream()).toList());
  }

  @Test
  void aKeyCountFromAStatusThatThePinnedEnclaveDoesNotConfirmReloadsNothing() {
    final Monitor real = EnclaveSignerSupervisor.monitor(parameters);
    final AtomicBoolean impostor = new AtomicBoolean();
    final Provisioner provisioner =
        EnclaveSignerSupervisor.provisioner(parameters, EnclaveBundleSource.of(parameters));
    final EnclaveSignerSupervisor supervisor =
        supervisor(
            () -> {
              final Status status = real.status();
              if (!impostor.get()) {
                return status;
              }
              // any enclave key passes the monitor: this one copies the boot id, not the keys
              return new Status(
                  status.protocolVersion(),
                  status.platform(),
                  status.cpus(),
                  status.keyCount() + 1,
                  status.trustInstalled(),
                  status.bootId(),
                  status.version());
            },
            bundle -> {
              provisionings.incrementAndGet();
              return provisioner.provision(bundle);
            });
    supervisor.run();
    assertThat(reloads).hasValue(1);

    impostor.set(true);
    supervisor.run();
    supervisor.run();

    assertThat(provisionings).hasValue(1);
    assertThat(reloads).hasValue(1);
    assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.CURRENT);
  }

  @Test
  void aFailedReloadIsTriedAgainAtTheNextPoll() {
    final AtomicInteger failures = new AtomicInteger(1);
    // doAnswer: when(provider.load()) would call the answer of setUp()
    doAnswer(
            invocation -> {
              reloads.incrementAndGet();
              final long errors = loader.load().getErrorCount();
              return failures.getAndDecrement() > 0
                  ? CompletableFuture.failedFuture(
                      new IllegalStateException("slashing protection database unavailable"))
                  : CompletableFuture.completedFuture(errors);
            })
        .when(provider)
        .load();
    final EnclaveSignerSupervisor supervisor = supervisor();
    supervisor.run();
    assertThat(reloads).hasValue(1);
    // the enclave signer's keys are loaded: only the failure calls for a reload
    assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.CURRENT);

    supervisor.run();
    assertThat(reloads).hasValue(2);

    supervisor.run();
    assertThat(reloads).hasValue(2);
    assertThat(provisionings).hasValue(1);
  }

  @Test
  void connectionsToThePreviouslyPinnedEnclaveAreNotUsedAfterTheKeyChanges() {
    final EnclaveSignerSupervisor supervisor = supervisor();
    supervisor.run();
    final byte[] firstKey = pinned.get().orElseThrow();
    // leaves a pooled status connection, beside the signing connection of the load
    assertThat(loader.status().bootId()).isEqualTo(enclaveBootId());

    // forwarding now leads to another enclave, while the open connections still reach the first
    final InProcessEnclaveSigner first = enclave;
    closeables.add(first);
    enclave = new InProcessEnclaveSigner();
    proxy.forwardNewConnections(enclave.address());

    supervisor.run();

    assertThat(provisionings).hasValue(2);
    assertThat(pinned.get()).isPresent().get().isNotEqualTo(firstKey);
    assertThat(loader.status().bootId()).isEqualTo(enclaveBootId());
    assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.CURRENT);
  }

  @Test
  void aFailureShowsItsRootCause() {
    final EnclaveSignerSupervisor supervisor =
        supervisor(
            bundle -> {
              throw new EnclaveUnavailableException(
                  "Enclave signer unavailable", new IOException("Too many open files"));
            });

    supervisor.run();

    assertThat(supervisor.provisioning().lastError())
        .contains("Enclave signer unavailable: Too many open files");
  }

  @Test
  void aStatusFromAnImpostorWithAnotherTlsKeyNeverLeadsToSigningThere() {
    final EnclaveSignerSupervisor supervisor = supervisor();
    supervisor.run();
    final List<ArtifactSigner> signers = List.copyOf(loader.load().getValues());
    final byte[] pinnedKey = pinned.get().orElseThrow();

    // something else answers at the enclave's address, holding the same keys
    final FakeEnclaveSigner impostor = new FakeEnclaveSigner();
    closeables.add(impostor);
    impostor.load(keys);
    proxy.target(impostor.address());

    supervisor.run();

    // its STATUS reached the supervisor, whose provisioning then failed before any release
    assertThat(impostor.requests(Protocol.STATUS)).isPositive();
    assertThat(provisionings).hasValue(2);
    assertThat(supervisor.provisioning().state()).isEqualTo(ProvisioningState.FAILED);
    assertThat(pinned.get()).contains(pinnedKey);
    // the signing connections refuse its key, so no signing request reaches it
    assertThatThrownBy(
            () -> ((Eth2ArtifactSigner) signers.get(0)).sign(FakeEnclaveSigner.signingMessage()))
        .isInstanceOf(SignerUnavailableException.class);
    assertThat(loader.load().getErrorCount()).isEqualTo(1);
    for (final int sign :
        List.of(Protocol.SIGN_BLOCK, Protocol.SIGN_ATTESTATION, Protocol.SIGN_OBJECT_ROOT)) {
      assertThat(impostor.requests(sign)).isZero();
    }
    assertThat(impostor.requests(Protocol.GET_PUBLIC_KEYS)).isZero();
  }

  @Test
  void provisioningTheBundleFileAgainAddsItsNewKeys() {
    final EnclaveSignerSupervisor supervisor = supervisor();
    supervisor.run();
    final List<BLSKeyPair> more =
        Stream.concat(keys.stream(), FakeEnclaveSigner.randomKeys(2).stream()).toList();
    TestKeyBundles.seal(masterKeyFile, more, bundleFile);

    supervisor.provisionBundleFile();

    assertThat(provisionings).hasValue(2);
    assertThat(enclaveKeyCount()).isEqualTo(4);
    assertSignsWithEveryKey(more);
    // provisioned: the polls leave it alone
    supervisor.run();
    assertThat(provisionings).hasValue(2);

    // and an enclave restart gets the new bundle
    restartEnclave();
    supervisor.run();
    assertThat(enclaveKeyCount()).isEqualTo(4);
  }

  @Test
  void anUnreadableBundleFileKeepsTheBundleProvisionedSoFar() throws Exception {
    final EnclaveSignerSupervisor supervisor = supervisor();
    supervisor.run();
    Files.writeString(bundleFile, "not a bundle");

    assertThatThrownBy(supervisor::provisionBundleFile)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Invalid key bundle " + bundleFile);

    assertThat(provisionings).hasValue(1);
    assertThat(supervisor.provisioning().state()).isEqualTo(ProvisioningState.PROVISIONED);
    restartEnclave();
    supervisor.run();
    assertThat(provisionings).hasValue(2);
    assertThat(enclaveKeyCount()).isEqualTo(2);
  }

  @Test
  void aFailedProvisioningOfTheBundleFileIsRetriedByThePolls() {
    final AtomicInteger refusals = new AtomicInteger(0);
    final Provisioner real =
        EnclaveSignerSupervisor.provisioner(parameters, EnclaveBundleSource.of(parameters));
    final EnclaveSignerSupervisor supervisor =
        supervisor(
            bundle -> {
              if (refusals.getAndDecrement() > 0) {
                throw new IllegalStateException("KMS refused the release");
              }
              return real.provision(bundle);
            });
    supervisor.run();
    TestKeyBundles.seal(
        masterKeyFile,
        Stream.concat(keys.stream(), FakeEnclaveSigner.randomKeys(1).stream()).toList(),
        bundleFile);
    refusals.set(1);

    assertThatThrownBy(supervisor::provisionBundleFile)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("Unable to provision the enclave signer: KMS refused the release");
    assertThat(supervisor.provisioning().state()).isEqualTo(ProvisioningState.FAILED);

    clock.advance(EnclaveSignerSupervisor.FIRST_BACKOFF);
    supervisor.run();

    assertThat(supervisor.provisioning().state()).isEqualTo(ProvisioningState.PROVISIONED);
    assertThat(enclaveKeyCount()).isEqualTo(3);
  }

  @Test
  void aRefusedStatusFailsBacksOffWithoutContactingTheEnclaveAndRecovers() throws Exception {
    final Monitor accepted = EnclaveSignerSupervisor.monitor(parameters);
    // a client certificate from another CA, which the sealed trust certificate does not accept
    final TestChannelPki otherPki = TestChannelPki.create();
    final Path otherKeyStore = otherPki.writeKeyStore(otherPki.client(), dir.resolve("other.p12"));
    final Monitor refused =
        EnclaveSignerSupervisor.monitor(withKeyStore(parameters, otherKeyStore));
    final AtomicInteger statusRequests = new AtomicInteger();
    final boolean[] rotated = {false};
    final EnclaveSignerSupervisor supervisor =
        supervisor(
            () -> {
              statusRequests.incrementAndGet();
              return rotated[0] ? refused.status() : accepted.status();
            },
            EnclaveSignerSupervisor.provisioner(parameters, EnclaveBundleSource.of(parameters)));
    supervisor.run();
    assertThat(supervisor.provisioning().state()).isEqualTo(ProvisioningState.PROVISIONED);

    rotated[0] = true;
    supervisor.run();

    final Provisioning failed = supervisor.provisioning();
    assertThat(failed.state()).isEqualTo(ProvisioningState.FAILED);
    assertThat(failed.lastError()).get().asString().containsIgnoringCase("certificate");
    assertThat(failed.nextAttempt()).contains(START.plus(EnclaveSignerSupervisor.FIRST_BACKOFF));
    assertThat(statusRequests).hasValue(2);

    // before the back-off ends the polls leave the enclave alone
    clock.advance(EnclaveSignerSupervisor.FIRST_BACKOFF.minusSeconds(1));
    supervisor.run();
    assertThat(statusRequests).hasValue(2);
    assertThat(supervisor.provisioning()).isEqualTo(failed);

    // the certificate is fixed
    rotated[0] = false;
    clock.advance(Duration.ofSeconds(1));
    supervisor.run();

    assertThat(statusRequests).hasValue(3);
    assertThat(supervisor.provisioning())
        .isEqualTo(
            new Provisioning(ProvisioningState.PROVISIONED, Optional.empty(), Optional.empty()));
    assertSignsWithEveryKey(keys);
  }

  @Test
  void aBundleWithoutKeysIsRefused() throws Exception {
    final KeyBundle sealed = KeyBundleFile.read(bundleFile);
    KeyBundleFile.write(new KeyBundle(sealed.dek(), sealed.trust(), List.of()), bundleFile);

    assertThatThrownBy(() -> EnclaveBundleSource.of(parameters).read())
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Key bundle " + bundleFile + " holds no keys");
  }

  @Test
  void aBundleWithMoreKeysThanTheEnclaveHoldsIsRefused() throws Exception {
    final KeyBundle sealed = KeyBundleFile.read(bundleFile);
    final SealedKey key = sealed.keys().get(0);
    final List<SealedKey> many = new ArrayList<>(Protocol.MAX_KEYS + 1);
    for (int i = 0; i <= Protocol.MAX_KEYS; i++) {
      final byte[] pubKey = key.pubKey().clone();
      pubKey[0] = (byte) i;
      pubKey[1] = (byte) (i >> 8);
      pubKey[2] = (byte) (i >> 16);
      many.add(new SealedKey(pubKey, key.nonce(), key.ciphertext()));
    }
    KeyBundleFile.write(new KeyBundle(sealed.dek(), sealed.trust(), many), bundleFile);

    assertThatThrownBy(() -> EnclaveBundleSource.of(parameters).read())
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Key bundle " + bundleFile + " holds more than " + Protocol.MAX_KEYS + " keys");
  }

  /** {@code parameters} with another TLS key store, of the same password. */
  private static EnclaveSignerParameters withKeyStore(
      final EnclaveSignerParameters parameters, final Path keyStore) {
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
        return keyStore;
      }

      @Override
      public Path getTlsKeyStorePasswordFile() {
        return parameters.getTlsKeyStorePasswordFile();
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

  /** A clock that moves only when told. */
  private static final class TestClock extends Clock {
    private Instant now = START;

    void advance(final Duration duration) {
      now = now.plus(duration);
    }

    void set(final Instant instant) {
      now = instant;
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(final ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }
}
