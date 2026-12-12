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
package tech.pegasys.web3signer.enclave.host;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.client.EnclaveUnavailableException;
import tech.pegasys.web3signer.enclave.protocol.Messages.Evidence;
import tech.pegasys.web3signer.enclave.protocol.Messages.KeyLoadCounts;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.enclave.transport.Listener;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;

import java.io.IOException;
import java.net.ConnectException;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.bouncycastle.cms.CMSEnvelopedData;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class KeyProvisionerTest {
  private static final TestChannelPki PKI = TestChannelPki.shared();
  private static final SecureRandom RANDOM = new SecureRandom();
  // the dev broker has no key policy, so its check always fails
  private static final KeyProvisioner.Options OPTIONS = options(false, null);

  @TempDir Path dir;

  private final FakeEnclaveSigner enclave = new FakeEnclaveSigner();
  // any enclave key: the provisioner checks it against the evidence where it can
  private final EnclaveClient client =
      EnclaveClient.create(
          enclave.address(), PKI.clientContext(PKI.client()), EnclaveClient.Options.DEFAULT);
  private final DevKeyReleaseBroker dev = new DevKeyReleaseBroker(randomMasterKey());

  @AfterEach
  void stop() {
    dev.close();
    client.close();
    enclave.close();
  }

  private static KeyProvisioner.Options options(
      final boolean verifyKeyPolicy, final Path dumpReleaseBlob) {
    return new KeyProvisioner.Options(
        Duration.ZERO,
        EnclaveClient.DEFAULT_PROVISIONING_TIMEOUT,
        verifyKeyPolicy,
        dumpReleaseBlob);
  }

  private static byte[] randomMasterKey() {
    final byte[] key = new byte[32];
    RANDOM.nextBytes(key);
    return key;
  }

  private KeyBundle seal(final List<BLSKeyPair> keys) {
    return new KeySealer(dev).seal(keys, PKI.ca());
  }

  private KeyProvisioner.Result provision(final KeyBundle bundle, final KeyReleaseBroker broker) {
    return new KeyProvisioner(broker, client, OPTIONS).provision(bundle);
  }

  @Test
  void loadsEveryKeyIntoTheEnclave() {
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(3);
    final KeyProvisioner.Result result = provision(seal(keys), dev);
    assertThat(result.counts()).isEqualTo(new KeyLoadCounts(3, 0, 0));
    assertThat(result.enclaveKeyCount()).isEqualTo(OptionalLong.of(3));
    assertThat(keys).allMatch(enclave::holds);
  }

  @Test
  void theFirstProvisioningReleasesOnceAndLoadsTheKeysAfterReconnecting() {
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(Protocol.MAX_LOAD_KEYS + 1);
    try (TestBroker broker = new TestBroker(dev)) {
      final KeyProvisioner.Result result =
          new KeyProvisioner(broker, client, OPTIONS).provision(seal(keys));
      assertThat(result.counts()).isEqualTo(new KeyLoadCounts(keys.size(), 0, 0));
      assertThat(broker.releases).isOne();
    }
    // the enclave closed the provisioning connection at the install; the keys came on a second
    assertThat(enclave.acceptedConnections()).isEqualTo(2);
    assertThat(enclave.unwrapRequests()).isOne();
    assertThat(keys).allMatch(enclave::holds);
    // the last LOAD_KEYS request deleted the data key
    assertThat(enclave.hasStoredDataKey()).isFalse();
  }

  @Test
  void aLaterProvisioningOfTheSameEnclaveIsOneSession() {
    provision(seal(FakeEnclaveSigner.randomKeys(1)), dev);
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(2);
    final KeyProvisioner.Result again = provision(seal(keys), dev);
    assertThat(again.counts()).isEqualTo(new KeyLoadCounts(2, 0, 0));
    assertThat(enclave.acceptedConnections()).isEqualTo(3);
    assertThat(enclave.unwrapRequests()).isEqualTo(2);
    assertThat(keys).allMatch(enclave::holds);
    assertThat(enclave.hasStoredDataKey()).isFalse();
  }

  @Test
  void failsWhenTheEnclaveRestartsBeforeTheReconnect() {
    enclave.afterFirstInstall(enclave::restart);
    assertRestartedDuringProvisioning();
  }

  @Test
  void failsWhenTheEnclaveRestartsAndIsProvisionedByOthersBeforeTheReconnect() {
    // the new instance has a trust certificate that admits this client, but not the data key
    enclave.afterFirstInstall(
        () -> {
          enclave.restart();
          enclave.installTrust(PKI.ca());
        });
    assertRestartedDuringProvisioning();
  }

  private void assertRestartedDuringProvisioning() {
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    // the restart drops a reconnect already under way: a wait lets the retry reach the new instance
    final KeyProvisioner.Options waitLong =
        new KeyProvisioner.Options(
            Duration.ofSeconds(10), EnclaveClient.DEFAULT_PROVISIONING_TIMEOUT, false, null);
    assertThatThrownBy(() -> new KeyProvisioner(dev, client, waitLong).provision(bundle))
        .isInstanceOf(EnclaveHostException.class)
        .hasMessageStartingWith("The enclave restarted during provisioning (boot id ")
        // a connection failure, not a refusal: provisioning the new instance can work
        .cause()
        .isInstanceOfSatisfying(
            EnclaveUnavailableException.class, e -> assertThat(e.isPermanent()).isFalse());
    assertThat(enclave.keyCount()).isZero();
  }

  @Test
  void refusesAReconnectToAnotherTlsKeyUnderTheSameBootId() {
    // the same boot id, trust certificate and data key behind another TLS key: not the attested
    // enclave, so it must not receive the keys
    enclave.afterFirstInstall(enclave::replaceTlsKey);
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    assertThatThrownBy(() -> provision(bundle, dev))
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage(
            "The enclave answering the reconnect does not hold the TLS key of its attestation"
                + " document")
        // permanent: retrying reaches the same endpoint
        .hasNoCause();
    // a LOAD_KEYS would have loaded the key and, as the last one, used up the data key
    assertThat(enclave.keyCount()).isZero();
    assertThat(enclave.hasStoredDataKey()).isTrue();
  }

  @Test
  void anEnclaveThatRefusesTheClientCertificateFailsAtOnce() {
    enclave.installTrust(TestChannelPki.create().ca());
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    final KeyProvisioner.Options waitLong =
        new KeyProvisioner.Options(
            Duration.ofMinutes(1), EnclaveClient.DEFAULT_PROVISIONING_TIMEOUT, false, null);
    assertTimeoutPreemptively(
        Duration.ofSeconds(10),
        () ->
            assertThatThrownBy(() -> new KeyProvisioner(dev, client, waitLong).provision(bundle))
                .isInstanceOf(EnclaveHostException.class)
                .hasMessage(
                    "Enclave connection failed: The enclave signer does not accept this client"
                        + " certificate")
                .cause()
                .isInstanceOfSatisfying(
                    EnclaveUnavailableException.class, e -> assertThat(e.isPermanent()).isTrue()));
    assertThat(enclave.acceptedConnections()).isOne();
  }

  @Test
  void theTlsHandshakeCountsAgainstTheWait() throws IOException {
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    // listens and never accepts: the connect succeeds, the TLS handshake never gets an answer
    try (Listener silent = EnclaveAddress.tcp("127.0.0.1", 0).listen();
        EnclaveClient silentClient =
            EnclaveClient.create(
                silent.address(), PKI.clientContext(PKI.client()), EnclaveClient.Options.DEFAULT)) {
      final KeyProvisioner.Options longResponses =
          new KeyProvisioner.Options(Duration.ofSeconds(1), Duration.ofMinutes(5), false, null);
      // the session's 5 minute response timeout must not apply to the handshake
      assertTimeoutPreemptively(
          Duration.ofSeconds(10),
          () ->
              assertThatThrownBy(
                      () -> new KeyProvisioner(dev, silentClient, longResponses).provision(bundle))
                  .isInstanceOf(EnclaveHostException.class)
                  .hasMessage(
                      "Enclave connection failed: Enclave signer did not complete the TLS"
                          + " handshake within 2000 ms"));
    }
  }

  @Test
  void returnsTheEnclaveKeyAndHandsOverTheTrustCertificate() {
    final KeyProvisioner.Result result = provision(seal(FakeEnclaveSigner.randomKeys(1)), dev);
    assertThat(result.enclavePublicKey()).isEqualTo(enclave.tlsPublicKey());
    assertThat(enclave.trustCertificate()).contains(PKI.ca());
  }

  @Test
  void provisioningTwiceCountsDuplicates() {
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(5));
    provision(bundle, dev);
    final KeyProvisioner.Result again = provision(bundle, dev);
    assertThat(again.counts()).isEqualTo(new KeyLoadCounts(0, 5, 0));
    assertThat(again.enclaveKeyCount()).isEqualTo(OptionalLong.of(5));
  }

  @Test
  void releasesForTheNonceTheEnclaveGotAndTheConnectionsTlsKeyAFreshNonceEachTime() {
    try (TestBroker broker = new TestBroker(dev)) {
      // one provisioner, two calls: a fresh nonce for each call, not for each provisioner
      final KeyProvisioner provisioner = new KeyProvisioner(broker, client, OPTIONS);
      provisioner.provision(seal(FakeEnclaveSigner.randomKeys(1)));
      provisioner.provision(seal(FakeEnclaveSigner.randomKeys(1)));
      assertThat(broker.releaseCalls).hasSize(2);
      final Release first = broker.releaseCalls.get(0);
      final Release second = broker.releaseCalls.get(1);
      assertThat(first.nonce()).hasSize(32).isNotEqualTo(second.nonce());
      // the nonce the release checks is the one the enclave was asked to bind into its evidence
      assertThat(enclave.evidenceNonces()).containsExactly(first.nonce(), second.nonce());
      // and the key it checks is the TLS key of the provisioning connection
      assertThat(first.enclavePublicKey()).isEqualTo(enclave.tlsPublicKey());
    }
  }

  @Test
  void reportsATrustCertificateTheEnclaveRejects() {
    final KeyBundle sealed = seal(FakeEnclaveSigner.randomKeys(1));
    try (DevKeyReleaseBroker other = new DevKeyReleaseBroker(randomMasterKey())) {
      final KeyBundle otherDek =
          new KeySealer(other).seal(FakeEnclaveSigner.randomKeys(1), PKI.ca());
      // the trust certificate's tag was made under another data key
      final KeyBundle bundle = new KeyBundle(sealed.dek(), otherDek.trust(), sealed.keys());
      assertThatThrownBy(() -> provision(bundle, dev))
          .isInstanceOf(EnclaveHostException.class)
          .hasMessageContaining("TRUST_REJECTED")
          .hasMessageContaining("the trust certificate is not sealed under this data key");
    }
  }

  @Test
  void aRefusedReleaseSendsTheEnclaveNothing() {
    final Path blob = dir.resolve("release.der");
    try (TestBroker broker = new TestBroker(dev)) {
      broker.releaseFailure = new EnclaveHostException("not the attested key");
      assertThatThrownBy(
              () ->
                  new KeyProvisioner(broker, client, options(false, blob))
                      .provision(seal(FakeEnclaveSigner.randomKeys(1))))
          .isSameAs(broker.releaseFailure);
    }
    assertThat(enclave.unwrapRequests()).isZero();
    assertThat(enclave.keyCount()).isZero();
    assertThat(enclave.trustCertificate()).isEmpty();
    assertThat(blob).doesNotExist();
  }

  @Test
  void addsToTheKeysAlreadyLoaded() {
    provision(seal(FakeEnclaveSigner.randomKeys(2)), dev);
    assertThat(provision(seal(FakeEnclaveSigner.randomKeys(3)), dev).enclaveKeyCount()).hasValue(5);
  }

  @Test
  void loadsABundleLargerThanOneLoadRequest() {
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(Protocol.MAX_LOAD_KEYS + 1);
    assertThat(provision(seal(keys), dev).counts())
        .isEqualTo(new KeyLoadCounts(Protocol.MAX_LOAD_KEYS + 1, 0, 0));
  }

  @Test
  void failsAsIncompleteWhenALaterLoadRequestIsRefused() {
    enclave.refuseLoadKeysAfter(1);
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(Protocol.MAX_LOAD_KEYS + 1));
    assertThatThrownBy(() -> provision(bundle, dev))
        .isInstanceOf(EnclaveHostException.class)
        .hasMessageStartingWith(
            "Provisioning incomplete: Loading keys failed after "
                + Protocol.MAX_LOAD_KEYS
                + " loaded, 0 duplicates and 0 rejected: ")
        .hasMessageContaining("KEY_LIMIT_REACHED");
    assertThat(enclave.keyCount()).isEqualTo(Protocol.MAX_LOAD_KEYS);
  }

  @Test
  void succeedsWithoutAKeyCountWhenTheConnectionDropsAfterLoading() {
    enclave.dropConnectionAfterLoadKeys();
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(2);
    final KeyProvisioner.Result result = provision(seal(keys), dev);
    assertThat(result.counts()).isEqualTo(new KeyLoadCounts(2, 0, 0));
    assertThat(result.enclaveKeyCount()).isEmpty();
    assertThat(keys).allMatch(enclave::holds);
  }

  @Test
  void anEmptyBundleFailsBeforeContactingTheEnclave() {
    final KeyBundle empty = seal(List.of());
    try (EnclaveClient nowhere = clientWhereNothingListens()) {
      assertThatThrownBy(() -> new KeyProvisioner(dev, nowhere, OPTIONS).provision(empty))
          .isInstanceOf(EnclaveHostException.class)
          .hasMessage("The key bundle contains no keys; nothing to provision");
    }
  }

  @Test
  void failsWhenEveryEntryIsSealedUnderAnotherDataKey() {
    try (DevKeyReleaseBroker other = new DevKeyReleaseBroker(randomMasterKey())) {
      final KeyBundle otherDek =
          new KeySealer(other).seal(FakeEnclaveSigner.randomKeys(1), PKI.ca());
      final KeyBundle mixed =
          new KeyBundle(
              otherDek.dek(), otherDek.trust(), seal(FakeEnclaveSigner.randomKeys(3)).keys());
      assertThatThrownBy(() -> provision(mixed, other))
          .isInstanceOf(EnclaveHostException.class)
          .hasMessage(
              "The enclave loaded no key and rejected 3: the data key most likely does not match"
                  + " this bundle (0 loaded, 0 duplicates, 3 rejected of 3)");
    }
    assertThat(enclave.keyCount()).isZero();
  }

  @Test
  void aWrongDataKeyRejectsEvenTheKeysAlreadyHeld() {
    final KeyBundle held = seal(FakeEnclaveSigner.randomKeys(2));
    provision(held, dev);
    try (DevKeyReleaseBroker other = new DevKeyReleaseBroker(randomMasterKey())) {
      final KeyBundle otherDek =
          new KeySealer(other).seal(FakeEnclaveSigner.randomKeys(1), PKI.ca());
      final List<SealedKey> entries = new ArrayList<>(held.keys());
      entries.addAll(seal(FakeEnclaveSigner.randomKeys(3)).keys());
      final KeyBundle mixed = new KeyBundle(otherDek.dek(), otherDek.trust(), entries);
      assertThatThrownBy(() -> provision(mixed, other))
          .isInstanceOf(EnclaveHostException.class)
          .hasMessage(
              "The enclave loaded no key and rejected 5: the data key most likely does not match"
                  + " this bundle (0 loaded, 0 duplicates, 5 rejected of 5)");
    }
    assertThat(enclave.keyCount()).isEqualTo(2);
  }

  @Test
  void aDamagedEntryOfAKeyAlreadyHeldIsRejected() {
    final KeyBundle sealed = seal(FakeEnclaveSigner.randomKeys(2));
    provision(sealed, dev);
    final SealedKey first = sealed.keys().get(0);
    final byte[] damaged = first.ciphertext().clone();
    damaged[0] ^= 1;
    final KeyBundle bundle =
        new KeyBundle(
            sealed.dek(),
            sealed.trust(),
            List.of(new SealedKey(first.pubKey(), first.nonce(), damaged), sealed.keys().get(1)));
    // a duplicate would pass, and the damaged entry fail only at the next start; the duplicate
    // opened, so the data key is the bundle's: incomplete, not a data key mismatch
    assertThatThrownBy(() -> provision(bundle, dev))
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage("Provisioning incomplete: 0 loaded, 1 duplicates, 1 rejected of 2");
  }

  @Test
  void failsAsIncompleteWhenSomeEntriesAreRejected() {
    final KeyBundle sealed = seal(FakeEnclaveSigner.randomKeys(3));
    final SealedKey first = sealed.keys().get(0);
    final byte[] damaged = first.ciphertext().clone();
    damaged[0] ^= 1;
    final KeyBundle bundle =
        new KeyBundle(
            sealed.dek(),
            sealed.trust(),
            List.of(
                new SealedKey(first.pubKey(), first.nonce(), damaged),
                sealed.keys().get(1),
                sealed.keys().get(2)));
    assertThatThrownBy(() -> provision(bundle, dev))
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage("Provisioning incomplete: 2 loaded, 0 duplicates, 1 rejected of 3");
    assertThat(enclave.keyCount()).isEqualTo(2);
  }

  @Test
  void rejectsAnEntryUnderAnotherPublicKey() {
    final KeyBundle sealed = seal(FakeEnclaveSigner.randomKeys(2));
    final SealedKey first = sealed.keys().get(0);
    final SealedKey second = sealed.keys().get(1);
    // opens with the second key's own public key only, as it is the additional data
    final KeyBundle swapped =
        new KeyBundle(
            sealed.dek(),
            sealed.trust(),
            List.of(new SealedKey(first.pubKey(), second.nonce(), second.ciphertext())));
    assertThatThrownBy(() -> provision(swapped, dev))
        .isInstanceOf(EnclaveHostException.class)
        .hasMessageContaining("1 rejected of 1");
  }

  @Test
  void bundleProviderMustMatchTheBroker() {
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    try (TestBroker aws = new TestBroker(dev)) {
      aws.provider = KeyBundle.Provider.AWS_KMS;
      assertThatThrownBy(() -> provision(bundle, aws))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage("The bundle was sealed with provider dev, but the aws-kms broker was given");
      assertThat(aws.releases).isZero();
    }
  }

  @Test
  void enclavePlatformMustMatchTheBroker() {
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    try (TestBroker broker = new TestBroker(dev)) {
      broker.platform = Protocol.PLATFORM_AWS_NITRO;
      assertThatThrownBy(() -> provision(bundle, broker))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage(
              "The dev broker releases data keys only to an enclave on platform aws-nitro, but the"
                  + " enclave runs dev");
      assertThat(broker.releases).isZero();
    }
  }

  @Test
  void checksTheKeyPolicyBeforeTheRelease() {
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    try (TestBroker broker = new TestBroker(dev)) {
      assertThat(new KeyProvisioner(broker, client, options(true, null)).provision(bundle).counts())
          .isEqualTo(new KeyLoadCounts(1, 0, 0));
      assertThat(broker.policyChecks).isOne();
    }
  }

  @Test
  void failedKeyPolicyCheckStopsBeforeTheRelease() {
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    try (TestBroker broker = new TestBroker(dev)) {
      broker.policyFailure = new IllegalStateException("policy too open");
      assertThatThrownBy(
              () -> new KeyProvisioner(broker, client, options(true, null)).provision(bundle))
          .isSameAs(broker.policyFailure);
      assertThat(broker.releases).isZero();
    }
    assertThat(enclave.keyCount()).isZero();
  }

  @Test
  void reportsAFailedKeyPolicyCheckWithoutWaitingForTheEnclave() {
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    try (TestBroker broker = new TestBroker(dev);
        EnclaveClient nowhere = clientWhereNothingListens()) {
      broker.policyFailure = new IllegalStateException("policy too open");
      final KeyProvisioner.Options waitLong =
          new KeyProvisioner.Options(
              Duration.ofMinutes(1), EnclaveClient.DEFAULT_PROVISIONING_TIMEOUT, true, null);
      assertThatThrownBy(() -> new KeyProvisioner(broker, nowhere, waitLong).provision(bundle))
          .isSameAs(broker.policyFailure);
    }
  }

  @Test
  void failsAtOnceOnAnEnclaveOfAnotherProtocolVersion() {
    enclave.setProtocolVersion(Protocol.VERSION + 1);
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    final KeyProvisioner.Options waitLong =
        new KeyProvisioner.Options(
            Duration.ofMinutes(1), EnclaveClient.DEFAULT_PROVISIONING_TIMEOUT, false, null);
    assertTimeoutPreemptively(
        Duration.ofSeconds(10),
        () ->
            assertThatThrownBy(() -> new KeyProvisioner(dev, client, waitLong).provision(bundle))
                .isInstanceOf(EnclaveHostException.class)
                .hasMessage(
                    "Signer speaks protocol version "
                        + (Protocol.VERSION + 1)
                        + ", expected "
                        + Protocol.VERSION));
    assertThat(enclave.keyCount()).isZero();
  }

  @Test
  void skipsTheKeyPolicyCheckWhenNotAsked() {
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    try (TestBroker broker = new TestBroker(dev)) {
      provision(bundle, broker);
      assertThat(broker.policyChecks).isZero();
    }
  }

  @Test
  void writesTheReleaseBlobWhenAsked() throws Exception {
    final Path blob = dir.resolve("release.der");
    new KeyProvisioner(dev, client, options(false, blob))
        .provision(seal(FakeEnclaveSigner.randomKeys(1)));
    assertThat(new CMSEnvelopedData(Files.readAllBytes(blob)).getRecipientInfos().size())
        .isEqualTo(1);
  }

  @Test
  void startsNoAttemptOnceTheWaitIsOver() {
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    final AtomicInteger connects = new AtomicInteger();
    try (EnclaveClient refusing =
        new EnclaveClient(
            (connectTimeout, ioTimeout) -> {
              connects.incrementAndGet();
              throw new ConnectException("Connection refused");
            },
            EnclaveClient.Options.DEFAULT)) {
      // shorter than the pause between attempts, so the wait ends during the first pause
      final KeyProvisioner.Options shortWait =
          new KeyProvisioner.Options(
              Duration.ofMillis(300), EnclaveClient.DEFAULT_PROVISIONING_TIMEOUT, false, null);
      assertThatThrownBy(() -> new KeyProvisioner(dev, refusing, shortWait).provision(bundle))
          .isInstanceOf(EnclaveHostException.class)
          .hasMessageStartingWith("Enclave connection failed: ");
    }
    assertThat(connects).hasValue(1);
  }

  @Test
  void aZeroWaitStillGetsOneAttempt() {
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    final AtomicInteger connects = new AtomicInteger();
    try (EnclaveClient refusing =
        new EnclaveClient(
            (connectTimeout, ioTimeout) -> {
              connects.incrementAndGet();
              throw new ConnectException("Connection refused");
            },
            EnclaveClient.Options.DEFAULT)) {
      assertThatThrownBy(() -> new KeyProvisioner(dev, refusing, OPTIONS).provision(bundle))
          .isInstanceOf(EnclaveHostException.class);
    }
    assertThat(connects).hasValue(1);
  }

  @Test
  void failsAtOnceWhenWaitingCannotHelp() {
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    final AtomicInteger connects = new AtomicInteger();
    try (EnclaveClient unknownHost =
        new EnclaveClient(
            (connectTimeout, ioTimeout) -> {
              connects.incrementAndGet();
              throw new UnknownHostException("no-such-host");
            },
            EnclaveClient.Options.DEFAULT)) {
      final KeyProvisioner.Options waitLong =
          new KeyProvisioner.Options(
              Duration.ofMinutes(1), EnclaveClient.DEFAULT_PROVISIONING_TIMEOUT, false, null);
      assertTimeoutPreemptively(
          Duration.ofSeconds(10),
          () ->
              assertThatThrownBy(
                      () -> new KeyProvisioner(dev, unknownHost, waitLong).provision(bundle))
                  .isInstanceOf(EnclaveHostException.class)
                  .hasMessage("Enclave connection failed: Enclave signer unavailable")
                  .hasRootCauseInstanceOf(UnknownHostException.class));
    }
    assertThat(connects).hasValue(1);
  }

  @Test
  void givesUpWhenNothingListens() throws IOException {
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    try (EnclaveClient nowhere = clientWhereNothingListens()) {
      assertThatThrownBy(
              () ->
                  new KeyProvisioner(
                          dev,
                          nowhere,
                          new KeyProvisioner.Options(
                              Duration.ofMillis(1500),
                              EnclaveClient.DEFAULT_PROVISIONING_TIMEOUT,
                              false,
                              null))
                      .provision(bundle))
          .isInstanceOf(EnclaveHostException.class)
          .hasMessageStartingWith("Enclave connection failed: ");
    }
  }

  @Test
  void waitsForAnEnclaveThatStartsLate() {
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(1);
    enclave.setAnswering(false);
    CompletableFuture.runAsync(
        () -> enclave.setAnswering(true), CompletableFuture.delayedExecutor(1, TimeUnit.SECONDS));
    final KeyProvisioner.Result result =
        new KeyProvisioner(
                dev,
                client,
                new KeyProvisioner.Options(
                    Duration.ofSeconds(10),
                    EnclaveClient.DEFAULT_PROVISIONING_TIMEOUT,
                    false,
                    null))
            .provision(seal(keys));
    assertThat(result.counts()).isEqualTo(new KeyLoadCounts(1, 0, 0));
    assertThat(keys).allMatch(enclave::holds);
  }

  @Test
  void keepsToTheWaitWhenTheEnclaveAcceptsButNeverAnswers() {
    enclave.setSilent(true);
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    try (EnclaveClient shortRequests =
        EnclaveClient.create(
            enclave.address(),
            PKI.clientContext(PKI.client()),
            new EnclaveClient.Options(1, Duration.ofMillis(300)))) {
      final KeyProvisioner.Options longResponses =
          new KeyProvisioner.Options(Duration.ofSeconds(1), Duration.ofMinutes(5), false, null);
      // the session's 5 minute response timeout must not apply while waiting for the enclave
      assertTimeoutPreemptively(
          Duration.ofSeconds(10),
          () ->
              assertThatThrownBy(
                      () -> new KeyProvisioner(dev, shortRequests, longResponses).provision(bundle))
                  .isInstanceOf(EnclaveHostException.class)
                  .hasMessage(
                      "Enclave connection failed: The enclave accepted the connection but did not"
                          + " answer STATUS within 2000 ms"));
    }
    assertThat(enclave.keyCount()).isZero();
  }

  @Test
  void requestsOtherThanLoadKeysGetTheShortTimeout() {
    enclave.neverAnswer(Protocol.GET_EVIDENCE);
    final KeyBundle bundle = seal(FakeEnclaveSigner.randomKeys(1));
    final KeyProvisioner.Options longResponses =
        new KeyProvisioner.Options(Duration.ZERO, Duration.ofMinutes(5), false, null);
    // the session's 5 minute response timeout is for LOAD_KEYS only
    assertTimeoutPreemptively(
        Duration.ofSeconds(10),
        () ->
            assertThatThrownBy(
                    () ->
                        new KeyProvisioner(dev, client, longResponses, Duration.ofMillis(500))
                            .provision(bundle))
                .isInstanceOf(EnclaveHostException.class)
                .hasMessage(
                    "Enclave connection failed: The enclave did not answer GET_EVIDENCE within"
                        + " 500 ms")
                .cause()
                .isInstanceOfSatisfying(
                    EnclaveUnavailableException.class, e -> assertThat(e.isPermanent()).isFalse()));
    assertThat(enclave.unwrapRequests()).isZero();
  }

  @Test
  void theKeyCountAfterLoadingWaitsOnlyTheShortTimeout() {
    enclave.stopAnsweringAfterLoadKeys();
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(2);
    final KeyBundle bundle = seal(keys);
    final KeyProvisioner.Options longResponses =
        new KeyProvisioner.Options(Duration.ZERO, Duration.ofMinutes(5), false, null);
    final KeyProvisioner.Result result =
        assertTimeoutPreemptively(
            Duration.ofSeconds(10),
            () ->
                new KeyProvisioner(dev, client, longResponses, Duration.ofSeconds(2))
                    .provision(bundle));
    assertThat(result.counts()).isEqualTo(new KeyLoadCounts(2, 0, 0));
    assertThat(result.enclaveKeyCount()).isEmpty();
    assertThat(keys).allMatch(enclave::holds);
  }

  @Test
  void loadKeysMayTakeLongerThanTheShortTimeout() {
    enclave.delayLoadKeys(Duration.ofSeconds(3));
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(1);
    final KeyProvisioner.Result result =
        new KeyProvisioner(
                dev,
                client,
                new KeyProvisioner.Options(Duration.ZERO, Duration.ofMinutes(5), false, null),
                Duration.ofSeconds(2))
            .provision(seal(keys));
    assertThat(result.counts()).isEqualTo(new KeyLoadCounts(1, 0, 0));
    assertThat(result.enclaveKeyCount()).hasValue(1);
  }

  /** A client for port 1, where nothing listens without root, even with other test JVMs running. */
  private static EnclaveClient clientWhereNothingListens() {
    return EnclaveClient.create(
        EnclaveAddress.tcp("127.0.0.1", 1),
        PKI.clientContext(PKI.client()),
        EnclaveClient.Options.DEFAULT);
  }

  /** A call of {@link KeyReleaseBroker#release}: the nonce and the enclave key it checks. */
  @SuppressWarnings("ArrayRecordComponent")
  private record Release(byte[] nonce, byte[] enclavePublicKey) {}

  /** Delegates to a real broker, with overrides for the checks under test. */
  private static final class TestBroker implements KeyReleaseBroker {
    private final KeyReleaseBroker delegate;
    private KeyBundle.Provider provider;
    private Integer platform;
    private RuntimeException policyFailure;
    private RuntimeException releaseFailure;
    private int policyChecks;
    private int releases;
    private final List<Release> releaseCalls = new ArrayList<>();

    TestBroker(final KeyReleaseBroker delegate) {
      this.delegate = delegate;
    }

    @Override
    public KeyBundle.Provider provider() {
      return provider != null ? provider : delegate.provider();
    }

    @Override
    public int expectedPlatform() {
      return platform != null ? platform : delegate.expectedPlatform();
    }

    @Override
    public int expectedEvidenceType() {
      return delegate.expectedEvidenceType();
    }

    @Override
    public DataKey newDataKey() {
      return delegate.newDataKey();
    }

    @Override
    public byte[] release(
        final KeyBundle.Dek dek,
        final Evidence evidence,
        final byte[] nonce,
        final byte[] enclavePublicKey) {
      releases++;
      releaseCalls.add(new Release(nonce.clone(), enclavePublicKey.clone()));
      if (releaseFailure != null) {
        throw releaseFailure;
      }
      return delegate.release(dek, evidence, nonce, enclavePublicKey);
    }

    @Override
    public void assertEvidenceRequired(final KeyBundle.Dek dek) {
      // stands in for a provider whose key policy passes, unless told to fail
      policyChecks++;
      if (policyFailure != null) {
        throw policyFailure;
      }
    }

    @Override
    public void close() {
      // the test closes the delegate
    }
  }
}
