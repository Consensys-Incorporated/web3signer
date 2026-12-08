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
package tech.pegasys.web3signer.enclave.signer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import tech.pegasys.teku.bls.BLS;
import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.client.EnclaveException;
import tech.pegasys.web3signer.enclave.client.ProvisioningSession;
import tech.pegasys.web3signer.enclave.protocol.Frames;
import tech.pegasys.web3signer.enclave.protocol.Frames.Frame;
import tech.pegasys.web3signer.enclave.protocol.Messages;
import tech.pegasys.web3signer.enclave.protocol.Messages.Evidence;
import tech.pegasys.web3signer.enclave.protocol.Messages.KeyLoadCounts;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;
import tech.pegasys.web3signer.enclave.protocol.Messages.UnwrapDekRequest;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.TestSignRequests;
import tech.pegasys.web3signer.enclave.transport.Connection;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki.Identity;
import tech.pegasys.web3signer.enclave.transport.Tls;
import tech.pegasys.web3signer.enclave.transport.TlsConnection;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class ProvisioningTest {
  private static final Duration TIMEOUT = Duration.ofSeconds(30);
  private static final TestChannelPki PKI = TestChannelPki.shared();

  private final ByteArrayOutputStream responses = new ByteArrayOutputStream();
  private final List<EnclaveClient> otherClients = new ArrayList<>();
  private InProcessEnclaveSigner signer;
  private EnclaveClient client;

  @BeforeEach
  void start() {
    signer = new InProcessEnclaveSigner();
    final SSLContext tls = PKI.clientContext(PKI.client());
    client =
        new EnclaveClient(
            (connectTimeout, ioTimeout) ->
                new RecordingConnection(
                    TlsConnection.handshake(
                        signer.address().connect(connectTimeout, ioTimeout),
                        Tls.clientEngine(tls))),
            new EnclaveClient.Options(1, Duration.ofSeconds(30)));
  }

  @AfterEach
  void stop() {
    otherClients.forEach(EnclaveClient::close);
    client.close();
    signer.close();
  }

  /** Another client of the signer, with the certificate and trust of {@code tls}. */
  private EnclaveClient clientOf(final SSLContext tls) {
    final EnclaveClient other =
        EnclaveClient.create(signer.address(), tls, new EnclaveClient.Options(1, TIMEOUT));
    otherClients.add(other);
    return other;
  }

  /** A TLS connection to the signer that presents {@link TestChannelPki#client()}. */
  private Connection connect() throws IOException {
    return TlsConnection.handshake(
        signer.address().connect(30_000, 30_000),
        Tls.clientEngine(PKI.clientContext(PKI.client())));
  }

  private static byte[] secret(final BLSKeyPair key) {
    return key.getSecretKey().toBytes().toArrayUnsafe();
  }

  private static byte[] publicKey(final BLSKeyPair key) {
    return key.getPublicKey().toBytesCompressed().toArrayUnsafe();
  }

  private static List<SealedKey> seal(final byte[] dek, final List<BLSKeyPair> keys) {
    final List<SealedKey> sealed = new ArrayList<>();
    for (final BLSKeyPair key : keys) {
      sealed.add(TestEnvelopes.seal(dek, publicKey(key), secret(key)));
    }
    return sealed;
  }

  /** The release key of a new GET_EVIDENCE. */
  private static byte[] releaseKey(final ProvisioningSession session) {
    return session.evidence(new byte[0]).releaseKey();
  }

  /**
   * GET_EVIDENCE, then an envelope of {@code dek} for its release key, then UNWRAP_DEK, then
   * LOAD_TRUST with {@link TestChannelPki#ca()} as the trust certificate.
   */
  private static void release(final ProvisioningSession session, final byte[] dek) {
    releaseWithoutTrust(session, dek);
    session.loadTrust(TestEnvelopes.sealTrust(dek, PKI.ca()));
  }

  /** GET_EVIDENCE, then an envelope of {@code dek} for its release key, then UNWRAP_DEK. */
  private static void releaseWithoutTrust(final ProvisioningSession session, final byte[] dek) {
    final byte[] spki = session.evidence(TestEnvelopes.randomBytes(32)).releaseKey();
    session.unwrapDek(
        Protocol.BLOB_FORMAT_CMS,
        TestEnvelopes.envelope(TestEnvelopes.rsaPublicKey(spki), dek, true));
  }

  private static int result(final Runnable call) {
    try {
      call.run();
      return Protocol.OK;
    } catch (final EnclaveException e) {
      return e.result();
    }
  }

  @Test
  void provisionsKeysThatSign() {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    final List<BLSKeyPair> keys = TestKeys.random(5);
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      release(session, dek);
      assertThat(session.loadKeys(seal(dek, keys))).isEqualTo(new KeyLoadCounts(5, 0, 0));
      assertThat(session.loadKeys(seal(dek, keys))).isEqualTo(new KeyLoadCounts(0, 5, 0));
      assertThat(session.status().keyCount()).isEqualTo(5);
    }
    final Bytes root = Bytes.random(32);
    for (final BLSKeyPair key : keys) {
      final byte[] signature = client.sign(publicKey(key), root.toArrayUnsafe());
      assertThat(Bytes.wrap(signature))
          .isEqualTo(BLS.sign(key.getSecretKey(), root).toBytesCompressed());
      final SignRequest request = TestSignRequests.any(publicKey(key));
      assertThat(Bytes.wrap(client.sign(request)))
          .isEqualTo(
              BLS.sign(key.getSecretKey(), Bytes.wrap(request.signingRoot())).toBytesCompressed());
    }
    assertThat(client.publicKeys()).hasSize(5);
  }

  @Test
  void unwrapNeedsFreshEvidenceEveryTime() {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      assertThat(result(() -> session.unwrapDek(1, new byte[10])))
          .isEqualTo(Protocol.INVALID_STATE);

      // after a success
      final byte[] spki = releaseKey(session);
      final byte[] envelope = TestEnvelopes.envelope(TestEnvelopes.rsaPublicKey(spki), dek, true);
      session.unwrapDek(1, envelope);
      assertThat(result(() -> session.unwrapDek(1, envelope))).isEqualTo(Protocol.INVALID_STATE);

      // after a failure
      releaseKey(session);
      assertThatThrownBy(() -> session.unwrapDek(1, new byte[10]))
          .isInstanceOfSatisfying(
              EnclaveException.class,
              e -> {
                assertThat(e.result()).isEqualTo(Protocol.UNWRAP_FAILED);
                assertThat(e.detail()).isEqualTo("the release blob did not open");
              });
      assertThat(result(() -> session.unwrapDek(1, envelope))).isEqualTo(Protocol.INVALID_STATE);

      // an envelope made for an earlier release key fails after a new GET_EVIDENCE
      final byte[] first = releaseKey(session);
      final byte[] forFirst = TestEnvelopes.envelope(TestEnvelopes.rsaPublicKey(first), dek, true);
      releaseKey(session);
      assertThat(result(() -> session.unwrapDek(1, forFirst))).isEqualTo(Protocol.UNWRAP_FAILED);

      // the DEK of a successful unwrap is gone after a new GET_EVIDENCE
      release(session, dek);
      releaseKey(session);
      assertThat(result(() -> session.loadKeys(seal(dek, TestKeys.random(1)))))
          .isEqualTo(Protocol.INVALID_STATE);
    }
  }

  @Test
  void unknownBlobFormatIsUnsupportedAndUsesTheKey() {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      final byte[] spki = releaseKey(session);
      final byte[] envelope = TestEnvelopes.envelope(TestEnvelopes.rsaPublicKey(spki), dek, true);
      assertThat(result(() -> session.unwrapDek(2, envelope))).isEqualTo(Protocol.UNSUPPORTED);
      assertThat(result(() -> session.unwrapDek(1, envelope))).isEqualTo(Protocol.INVALID_STATE);
    }
  }

  @Test
  void aMalformedUnwrapUsesTheKey() throws IOException {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    try (Connection connection = connect()) {
      final Frame evidence =
          exchange(connection, 1, Protocol.GET_EVIDENCE, Messages.encodeNonce(new byte[0]));
      final byte[] spki = Messages.decodeEvidence(evidence.body()).releaseKey();
      // a format and no blob offset
      final Frame malformed = exchange(connection, 2, Protocol.UNWRAP_DEK, new byte[] {1});
      assertThat(malformed.kind()).isEqualTo(Protocol.BAD_REQUEST);
      assertThat(Messages.decodeErrorMessage(malformed.body()))
          .startsWith("Malformed UNWRAP_DEK request");
      final byte[] blob = TestEnvelopes.envelope(TestEnvelopes.rsaPublicKey(spki), dek, true);
      final Frame unwrap =
          exchange(
              connection,
              3,
              Protocol.UNWRAP_DEK,
              Messages.encodeUnwrapDekRequest(
                  new UnwrapDekRequest(Protocol.BLOB_FORMAT_CMS, blob)));
      assertThat(unwrap.kind()).isEqualTo(Protocol.INVALID_STATE);
      assertThat(Messages.decodeErrorMessage(unwrap.body()))
          .isEqualTo("no release key: GET_EVIDENCE first");
    }
  }

  @Test
  void loadKeysNeedsADataKey() {
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      assertThat(result(() -> session.loadKeys(seal(new byte[32], TestKeys.random(1)))))
          .isEqualTo(Protocol.INVALID_STATE);
    }
    // a refused load does not initialize the signer
    assertThat(result(() -> client.sign(new byte[48], new byte[32])))
        .isEqualTo(Protocol.NOT_INITIALIZED);
  }

  /** Dev evidence that fails only the call after {@link #failNext}, in the way that was asked. */
  private static final class EvidenceThatFailsOnce implements EvidenceProvider {
    enum Failure {
      PLATFORM_DOWN,
      OVERSIZED
    }

    private final AtomicReference<Failure> next = new AtomicReference<>();

    void failNext(final Failure failure) {
      next.set(failure);
    }

    @Override
    public int type() {
      return Protocol.EVIDENCE_DEV;
    }

    @Override
    public byte[] evidence(
        final byte[] releaseKeySpki, final byte[] channelKeySpki, final byte[] nonce)
        throws EvidenceException {
      final Failure failure = next.getAndSet(null);
      if (failure == Failure.PLATFORM_DOWN) {
        throw new EvidenceException("the platform has no evidence");
      }
      return failure == Failure.OVERSIZED
          ? new byte[Protocol.MAX_EVIDENCE_SIZE + 1]
          : releaseKeySpki.clone();
    }
  }

  /** Runs {@code test} on a provisioning session of a signer that has {@code evidence}. */
  private static void provisionWith(
      final EvidenceProvider evidence, final Consumer<ProvisioningSession> test) {
    try (InProcessEnclaveSigner evidenceSigner = new InProcessEnclaveSigner(evidence);
        EnclaveClient evidenceClient =
            EnclaveClient.create(
                evidenceSigner.address(),
                PKI.clientContext(PKI.client()),
                new EnclaveClient.Options(1, TIMEOUT));
        ProvisioningSession session = evidenceClient.openProvisioningSession(TIMEOUT)) {
      test.accept(session);
    }
  }

  @Test
  void aFailedEvidenceIsRefusedAndDropsTheDataKeyHeldBefore() {
    final EvidenceThatFailsOnce evidence = new EvidenceThatFailsOnce();
    final byte[] dek = TestEnvelopes.randomBytes(32);
    provisionWith(
        evidence,
        session -> {
          release(session, dek); // the connection holds the data key
          evidence.failNext(EvidenceThatFailsOnce.Failure.PLATFORM_DOWN);
          assertThat(result(() -> session.evidence(new byte[0])))
              .isEqualTo(Protocol.EVIDENCE_FAILED);
          // a new GET_EVIDENCE starts over: the data key from before is gone
          assertThat(result(() -> session.loadKeys(seal(dek, TestKeys.random(1)))))
              .isEqualTo(Protocol.INVALID_STATE);
        });
  }

  @Test
  void aFailedEvidenceDropsTheReleaseKeyOfAnEarlierOne() {
    final EvidenceThatFailsOnce evidence = new EvidenceThatFailsOnce();
    final byte[] dek = TestEnvelopes.randomBytes(32);
    provisionWith(
        evidence,
        session -> {
          final byte[] spki = releaseKey(session);
          evidence.failNext(EvidenceThatFailsOnce.Failure.PLATFORM_DOWN);
          assertThat(result(() -> session.evidence(new byte[0])))
              .isEqualTo(Protocol.EVIDENCE_FAILED);
          final byte[] envelope =
              TestEnvelopes.envelope(TestEnvelopes.rsaPublicKey(spki), dek, true);
          assertThat(result(() -> session.unwrapDek(Protocol.BLOB_FORMAT_CMS, envelope)))
              .isEqualTo(Protocol.INVALID_STATE);
        });
  }

  @Test
  void evidenceThatCannotBeSentLeavesNoReleaseKeyBehind() {
    final EvidenceThatFailsOnce evidence = new EvidenceThatFailsOnce();
    provisionWith(
        evidence,
        session -> {
          evidence.failNext(EvidenceThatFailsOnce.Failure.OVERSIZED);
          assertThat(result(() -> session.evidence(new byte[0])))
              .isEqualTo(Protocol.INTERNAL_ERROR);
          assertThat(result(() -> session.unwrapDek(Protocol.BLOB_FORMAT_CMS, new byte[10])))
              .isEqualTo(Protocol.INVALID_STATE);
        });
  }

  @Test
  void provisioningStateDiesWithTheConnection() {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      release(session, dek);
    }
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      assertThat(result(() -> session.loadKeys(seal(dek, TestKeys.random(1)))))
          .isEqualTo(Protocol.INVALID_STATE);
    }
  }

  @Test
  void everyEvidenceUsesANewReleaseKey() {
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      final Evidence first = session.evidence(new byte[] {1});
      final Evidence second = session.evidence(new byte[] {1});
      assertThat(first.evidenceType()).isEqualTo(Protocol.EVIDENCE_DEV);
      assertThat(first.releaseKey()).hasSize(294).isNotEqualTo(second.releaseKey());
      // dev evidence is the release key itself
      assertThat(first.evidence()).isEqualTo(first.releaseKey());
      assertThat(session.evidence(new byte[64]).releaseKey()).hasSize(294);
    }
  }

  private static Frame exchange(
      final Connection connection, final int requestId, final int opcode, final byte[] body)
      throws IOException {
    Frames.write(connection, new Frame(requestId, opcode, body));
    final Frame response = Frames.readResponse(connection);
    assertThat(response.requestId()).isEqualTo(requestId);
    return response;
  }

  @Test
  void keysPastTheLimitAreRefusedAndTheSessionStaysUsable() {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    final int held = Protocol.MAX_KEYS - 1;
    TestKeys.addRandom(signer.context().keys(), held);
    final List<BLSKeyPair> keys = TestKeys.random(2);
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      release(session, dek);
      // two new keys do not fit, so neither is added
      assertThat(result(() -> session.loadKeys(seal(dek, keys))))
          .isEqualTo(Protocol.KEY_LIMIT_REACHED);
      assertThat(session.status().keyCount()).isEqualTo(held);
      // a refused load does not initialize the signer
      assertThat(result(() -> client.sign(new byte[48], new byte[32])))
          .isEqualTo(Protocol.NOT_INITIALIZED);
      // the refusal leaves the data key in place: one key fits, then the limit is reached
      assertThat(session.loadKeys(seal(dek, keys.subList(0, 1))))
          .isEqualTo(new KeyLoadCounts(1, 0, 0));
      // an OK load initializes the signer
      assertThat(result(() -> client.sign(new byte[48], new byte[32])))
          .isEqualTo(Protocol.RESOURCE_UNAVAILABLE);
      assertThat(result(() -> session.loadKeys(seal(dek, keys.subList(1, 2)))))
          .isEqualTo(Protocol.KEY_LIMIT_REACHED);
      // a key that is already loaded is a duplicate, also at the limit
      assertThat(session.loadKeys(seal(dek, keys.subList(0, 1))))
          .isEqualTo(new KeyLoadCounts(0, 1, 0));
    }
  }

  @Test
  void anOkLoadInitializesTheSignerWhateverItsCounts() {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    assertThat(result(() -> client.sign(new byte[48], new byte[32])))
        .isEqualTo(Protocol.NOT_INITIALIZED);
    assertThat(result(client::publicKeys)).isEqualTo(Protocol.NOT_INITIALIZED);
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      release(session, dek);
      // every entry is sealed under another data key, so every one is rejected
      assertThat(session.loadKeys(seal(TestEnvelopes.randomBytes(32), TestKeys.random(2))))
          .isEqualTo(new KeyLoadCounts(0, 0, 2));
    }
    assertThat(result(() -> client.sign(new byte[48], new byte[32])))
        .isEqualTo(Protocol.RESOURCE_UNAVAILABLE);
    assertThat(client.publicKeys()).isEmpty();
  }

  @Test
  void invalidEntriesAreRejectedAndNotSignable() {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    final List<BLSKeyPair> keys = TestKeys.random(6);
    final SealedKey good = TestEnvelopes.seal(dek, publicKey(keys.get(0)), secret(keys.get(0)));
    // a valid entry of a key of its own, with its tag changed
    final SealedKey tagged = TestEnvelopes.seal(dek, publicKey(keys.get(5)), secret(keys.get(5)));
    final byte[] badTag = tagged.ciphertext().clone();
    badTag[47] ^= 1;
    final List<SealedKey> entries =
        List.of(
            good,
            // the same entry again: a duplicate
            good,
            // wrong tag
            new SealedKey(tagged.pubKey(), tagged.nonce(), badTag),
            // another key's public key: the tag verifies, the derived key does not match
            TestEnvelopes.seal(dek, publicKey(keys.get(2)), secret(keys.get(1))),
            // not a valid scalar
            TestEnvelopes.seal(dek, publicKey(keys.get(4)), new byte[32]));
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      release(session, dek);
      assertThat(session.loadKeys(entries)).isEqualTo(new KeyLoadCounts(1, 1, 3));
    }
    assertThat(client.publicKeys()).containsExactly(publicKey(keys.get(0)));
  }

  /**
   * Zero and the group order are not secret keys, and both have the point at infinity as their
   * public key. Sealed under that key, the public key comparison passes, so that only the check of
   * the scalar rejects them.
   */
  @Test
  void aSecretThatIsNotAValidScalarIsRejectedEvenWhenItsPublicKeyMatches() {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    final byte[] infinity = new byte[48];
    infinity[0] = (byte) 0xc0;
    final byte[] groupOrder =
        HexFormat.of().parseHex("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001");
    final List<SealedKey> entries =
        List.of(
            TestEnvelopes.seal(dek, infinity, new byte[32]),
            TestEnvelopes.seal(dek, infinity, groupOrder));
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      release(session, dek);
      assertThat(session.loadKeys(entries)).isEqualTo(new KeyLoadCounts(0, 0, 2));
    }
    assertThat(client.publicKeys()).isEmpty();
  }

  @Test
  void aRejectedEntryDoesNotBlockAValidOneForTheSameKey() {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    final BLSKeyPair key = TestKeys.random(1).get(0);
    final SealedKey good = TestEnvelopes.seal(dek, publicKey(key), secret(key));
    final byte[] badTag = good.ciphertext().clone();
    badTag[47] ^= 1;
    final SealedKey bad = new SealedKey(good.pubKey(), good.nonce(), badTag);
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      release(session, dek);
      assertThat(session.loadKeys(List.of(bad, good))).isEqualTo(new KeyLoadCounts(1, 0, 1));
    }
    final Bytes root = Bytes.random(32);
    assertThat(Bytes.wrap(client.sign(publicKey(key), root.toArrayUnsafe())))
        .isEqualTo(BLS.sign(key.getSecretKey(), root).toBytesCompressed());
  }

  @Test
  void anEntryOfAKeyAlreadyHeldIsADuplicateOnlyWhenItOpens() {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    final List<BLSKeyPair> keys = TestKeys.random(2);
    final SealedKey held = TestEnvelopes.seal(dek, publicKey(keys.get(0)), secret(keys.get(0)));
    final SealedKey added = TestEnvelopes.seal(dek, publicKey(keys.get(1)), secret(keys.get(1)));
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      release(session, dek);
      assertThat(session.loadKeys(List.of(held))).isEqualTo(new KeyLoadCounts(1, 0, 0));
      // of a key the table holds: a wrong tag, the secret of another key, then a valid entry
      assertThat(
              session.loadKeys(
                  List.of(
                      withFlippedTag(held),
                      TestEnvelopes.seal(dek, publicKey(keys.get(0)), secret(keys.get(1))),
                      held)))
          .isEqualTo(new KeyLoadCounts(0, 1, 2));
      // of a key an earlier entry of the same call opened
      assertThat(session.loadKeys(List.of(added, withFlippedTag(added), added)))
          .isEqualTo(new KeyLoadCounts(1, 1, 1));
    }
    assertThat(client.publicKeys()).hasSize(2);
    // clearing the duplicate in the same request must leave the key opened before it intact
    final Bytes root = Bytes.random(32);
    assertThat(Bytes.wrap(client.sign(publicKey(keys.get(1)), root.toArrayUnsafe())))
        .isEqualTo(BLS.sign(keys.get(1).getSecretKey(), root).toBytesCompressed());
  }

  /** {@code entry} with a bit of its GCM tag flipped. */
  private static SealedKey withFlippedTag(final SealedKey entry) {
    final byte[] ciphertext = entry.ciphertext().clone();
    ciphertext[ciphertext.length - 1] ^= 1;
    return new SealedKey(entry.pubKey(), entry.nonce(), ciphertext);
  }

  @Test
  void concurrentLoadsOfTheSameKeysAddEachKeyOnce() throws Exception {
    final int n = Protocol.MAX_LOAD_KEYS;
    final List<BLSKeyPair> keys = TestKeys.random(n);
    final CountDownLatch go = new CountDownLatch(1);
    final List<Future<KeyLoadCounts>> loads = new ArrayList<>();
    try (ProvisioningSession first = client.openProvisioningSession(TIMEOUT);
        ProvisioningSession second = client.openProvisioningSession(TIMEOUT);
        ExecutorService executor = Executors.newFixedThreadPool(2)) {
      for (final ProvisioningSession session : List.of(first, second)) {
        final byte[] dek = TestEnvelopes.randomBytes(32);
        release(session, dek);
        final List<SealedKey> sealed = seal(dek, keys);
        loads.add(
            executor.submit(
                () -> {
                  go.await();
                  return session.loadKeys(sealed);
                }));
      }
      go.countDown();
      long loaded = 0;
      for (final Future<KeyLoadCounts> load : loads) {
        final KeyLoadCounts counts = load.get(TIMEOUT.toSeconds(), TimeUnit.SECONDS);
        assertThat(counts.rejected()).isZero();
        assertThat(counts.loaded() + counts.duplicates()).isEqualTo(n);
        loaded += counts.loaded();
      }
      // a key added by the other connection while this one opened it is a duplicate
      assertThat(loaded).isEqualTo(n);
    }
    assertThat(signer.context().keys().size()).isEqualTo(n);
  }

  @Test
  void loadKeysValidatesItsBody() throws IOException {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    try (Connection connection = connect()) {
      final Frame evidence =
          exchange(connection, 1, Protocol.GET_EVIDENCE, Messages.encodeNonce(new byte[0]));
      final byte[] spki = Messages.decodeEvidence(evidence.body()).releaseKey();
      final byte[] blob = TestEnvelopes.envelope(TestEnvelopes.rsaPublicKey(spki), dek, true);
      assertThat(
              exchange(
                      connection,
                      2,
                      Protocol.UNWRAP_DEK,
                      Messages.encodeUnwrapDekRequest(
                          new UnwrapDekRequest(Protocol.BLOB_FORMAT_CMS, blob)))
                  .kind())
          .isEqualTo(Protocol.OK);
      assertThat(
              exchange(
                      connection,
                      10,
                      Protocol.LOAD_TRUST,
                      Messages.encodeLoadTrustRequest(TestEnvelopes.sealTrust(dek, PKI.ca())))
                  .kind())
          .isEqualTo(Protocol.OK);

      final byte[] request = Messages.encodeSealedKeys(seal(dek, TestKeys.random(1)));
      final byte[] partialEntry = Arrays.copyOf(request, request.length - 1);
      assertThat(exchange(connection, 3, Protocol.LOAD_KEYS, partialEntry).kind())
          .isEqualTo(Protocol.BAD_REQUEST);
      assertThat(exchange(connection, 4, Protocol.LOAD_KEYS, new byte[0]).kind())
          .isEqualTo(Protocol.BAD_REQUEST);
      // malformed loads do not initialize the signer
      assertThat(result(() -> client.sign(new byte[48], new byte[32])))
          .isEqualTo(Protocol.NOT_INITIALIZED);
      // the data key survives a malformed request
      final Frame loaded = exchange(connection, 5, Protocol.LOAD_KEYS, request);
      assertThat(Messages.decodeKeyLoadCounts(loaded.body(), 1))
          .isEqualTo(new KeyLoadCounts(1, 0, 0));
      // an OK load initializes the signer
      assertThat(result(() -> client.sign(new byte[48], new byte[32])))
          .isEqualTo(Protocol.RESOURCE_UNAVAILABLE);
    }
  }

  @Test
  void noResponseAndNoLogLineCarriesASecretOrTheDataKey() {
    final PrintStream originalErr = System.err;
    final ByteArrayOutputStream log = new ByteArrayOutputStream();
    final byte[] dek = TestEnvelopes.randomBytes(32);
    final List<BLSKeyPair> keys = TestKeys.random(20);
    System.setErr(new PrintStream(log, true, StandardCharsets.UTF_8));
    try {
      try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
        session.status();
        release(session, dek);
        session.loadKeys(seal(dek, keys));
        session.loadKeys(seal(dek, keys));
        session.loadKeys(seal(TestEnvelopes.randomBytes(32), TestKeys.random(3)));
        assertThat(result(() -> session.unwrapDek(1, new byte[3])))
            .isEqualTo(Protocol.INVALID_STATE);
        releaseKey(session);
        assertThat(result(() -> session.unwrapDek(1, new byte[3])))
            .isEqualTo(Protocol.UNWRAP_FAILED);
      }
      client.publicKeys();
      for (final BLSKeyPair key : keys) {
        client.sign(publicKey(key), TestEnvelopes.randomBytes(32));
      }
      assertThat(result(() -> client.sign(new byte[48], new byte[32])))
          .isEqualTo(Protocol.RESOURCE_UNAVAILABLE);
      // a typed request with a wrong signing root is refused and logged
      final SignRequest request = TestSignRequests.any(publicKey(keys.get(0)));
      assertThat(
              result(
                  () ->
                      client.sign(
                          new SignRequest(
                              request.pubKey(),
                              request.forkVersion(),
                              request.genesisValidatorsRoot(),
                              request.payload(),
                              new byte[32]))))
          .isEqualTo(Protocol.SIGNING_ROOT_MISMATCH);
    } finally {
      System.setErr(originalErr);
    }

    final byte[] captured = responses.toByteArray();
    final String logText = log.toString(StandardCharsets.UTF_8);
    assertThat(captured.length).isGreaterThan(1000);
    assertThat(logText).contains("load keys");
    assertThat(logText)
        .contains(
            "SIGN_OBJECT_ROOT RANDAO_REVEAL refused: the signing root differs from the one the"
                + " enclave computed");
    final List<byte[]> secrets = new ArrayList<>();
    secrets.add(dek);
    keys.forEach(
        key -> {
          secrets.add(secret(key));
          // blst keeps the secret as a scalar, in little-endian byte order
          secrets.add(reversed(secret(key)));
        });
    for (final byte[] secret : secrets) {
      assertThat(contains(captured, secret)).isFalse();
      assertThat(logText.toLowerCase(Locale.ROOT))
          .doesNotContain(HexFormat.of().formatHex(secret, 0, 8));
    }
  }

  private static byte[] reversed(final byte[] bytes) {
    final byte[] out = new byte[bytes.length];
    for (int i = 0; i < bytes.length; i++) {
      out[i] = bytes[bytes.length - 1 - i];
    }
    return out;
  }

  private static boolean contains(final byte[] haystack, final byte[] needle) {
    for (int i = 0; i <= haystack.length - needle.length; i++) {
      if (Arrays.equals(haystack, i, i + needle.length, needle, 0, needle.length)) {
        return true;
      }
    }
    return false;
  }

  /** Records every byte the client reads: all response frames of all opcodes. */
  private final class RecordingConnection implements Connection {
    private final Connection delegate;

    RecordingConnection(final Connection delegate) {
      this.delegate = delegate;
    }

    @Override
    public int read(final byte[] buffer, final int offset, final int length) throws IOException {
      final int n = delegate.read(buffer, offset, length);
      if (n > 0) {
        synchronized (responses) {
          responses.write(buffer, offset, n);
        }
      }
      return n;
    }

    @Override
    public void write(final byte[] buffer, final int offset, final int length) throws IOException {
      delegate.write(buffer, offset, length);
    }

    @Override
    public void write(final byte[] head, final byte[] tail) throws IOException {
      delegate.write(head, tail);
    }

    @Override
    public Optional<SSLSession> tlsSession() {
      return delegate.tlsSession();
    }

    @Override
    public void close() {
      delegate.close();
    }
  }

  // ------------------------------------------------------------------ trust certificate

  private static void assertRefused(final Runnable call, final int result, final String detail) {
    assertThatThrownBy(call::run)
        .isInstanceOfSatisfying(
            EnclaveException.class,
            e -> {
              assertThat(e.result()).isEqualTo(result);
              assertThat(e.detail()).isEqualTo(detail);
            });
  }

  @Test
  void beforeAnyTrustCertificateAnAnonymousConnectionGetsEvidence() {
    final EnclaveClient anonymous = clientOf(PKI.anonymousContext());
    try (ProvisioningSession session = anonymous.openProvisioningSession(TIMEOUT)) {
      assertThat(session.evidence(new byte[0]).releaseKey()).hasSize(294);
      assertThat(session.enclavePublicKey()).isPresent();
    }
  }

  @Test
  void loadKeysNeedsLoadTrustFirst() {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      assertRefused(
          () -> session.loadTrust(TestEnvelopes.sealTrust(dek, PKI.ca())),
          Protocol.INVALID_STATE,
          "no data key: UNWRAP_DEK first");
      releaseWithoutTrust(session, dek);
      assertRefused(
          () -> session.loadKeys(seal(dek, TestKeys.random(1))),
          Protocol.INVALID_STATE,
          "no trust certificate: LOAD_TRUST first");
      session.loadTrust(TestEnvelopes.sealTrust(dek, PKI.ca()));
      assertThat(session.loadKeys(seal(dek, TestKeys.random(1))))
          .isEqualTo(new KeyLoadCounts(1, 0, 0));
      // a new data key needs its own LOAD_TRUST
      releaseWithoutTrust(session, dek);
      assertThat(result(() -> session.loadKeys(seal(dek, TestKeys.random(1)))))
          .isEqualTo(Protocol.INVALID_STATE);
    }
  }

  @Test
  void aTrustCertificateSealedUnderAnotherDataKeyIsRejected() {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      releaseWithoutTrust(session, dek);
      final byte[] otherDek = TestEnvelopes.randomBytes(32);
      assertRefused(
          () -> session.loadTrust(TestEnvelopes.sealTrust(otherDek, PKI.ca())),
          Protocol.TRUST_REJECTED,
          "the trust certificate is not sealed under this data key");
      assertThat(result(() -> session.loadKeys(seal(dek, TestKeys.random(1)))))
          .isEqualTo(Protocol.INVALID_STATE);
    }
    // nothing was installed: an anonymous connection is still served
    assertThat(result(() -> clientOf(PKI.anonymousContext()).sign(new byte[48], new byte[32])))
        .isEqualTo(Protocol.NOT_INITIALIZED);
  }

  @Test
  void aLeafTrustCertificateAdmitsItsClientOnly() {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    final BLSKeyPair key = TestKeys.random(1).get(0);
    final X509Certificate leaf = PKI.client().certificate();
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      releaseWithoutTrust(session, dek);
      session.loadTrust(TestEnvelopes.sealTrust(dek, leaf));
      assertThat(session.loadKeys(seal(dek, List.of(key)))).isEqualTo(new KeyLoadCounts(1, 0, 0));
      // the same certificate again is accepted, another one is not
      session.loadTrust(TestEnvelopes.sealTrust(dek, leaf));
      assertRefused(
          () -> session.loadTrust(TestEnvelopes.sealTrust(dek, PKI.ca())),
          Protocol.TRUST_REJECTED,
          "another trust certificate is installed");
    }

    final Bytes root = Bytes.random(32);
    final EnclaveClient anonymous = clientOf(PKI.anonymousContext());
    assertThat(anonymous.status().keyCount()).isEqualTo(1);
    assertRefused(
        () -> anonymous.sign(publicKey(key), root.toArrayUnsafe()),
        Protocol.UNAUTHORIZED,
        "this request needs a client certificate that the trust certificate accepts");
    assertThat(result(anonymous::publicKeys)).isEqualTo(Protocol.UNAUTHORIZED);
    try (ProvisioningSession session = anonymous.openProvisioningSession(TIMEOUT)) {
      assertThat(result(() -> session.evidence(new byte[0]))).isEqualTo(Protocol.UNAUTHORIZED);
    }

    assertThat(Bytes.wrap(client.sign(publicKey(key), root.toArrayUnsafe())))
        .isEqualTo(BLS.sign(key.getSecretKey(), root).toBytesCompressed());

    final Instant now = Instant.now();
    final Identity other =
        PKI.issue(
            "other", Tls.CLIENT_AUTH, now.minus(Duration.ofHours(1)), now.plus(Duration.ofDays(1)));
    final EnclaveClient otherClient = clientOf(PKI.clientContext(other));
    assertThat(result(() -> otherClient.sign(publicKey(key), root.toArrayUnsafe())))
        .isEqualTo(Protocol.UNAUTHORIZED);
  }

  @Test
  void aCaTrustCertificateAdmitsTheClientCertificatesItIssued() {
    try (ProvisioningSession session = client.openProvisioningSession(TIMEOUT)) {
      release(session, TestEnvelopes.randomBytes(32));
    }
    // authorized: the signer only says that it holds no keys yet
    assertThat(result(() -> client.sign(new byte[48], new byte[32])))
        .isEqualTo(Protocol.NOT_INITIALIZED);

    final Instant now = Instant.now();
    final Identity noExtendedKeyUsage =
        PKI.issue("no eku", null, now.minus(Duration.ofHours(1)), now.plus(Duration.ofDays(1)));
    final Identity expired =
        PKI.issue(
            "expired",
            Tls.CLIENT_AUTH,
            now.minus(Duration.ofDays(2)),
            now.minus(Duration.ofDays(1)));
    final Identity otherCa = TestChannelPki.create().client();
    for (final Identity identity : List.of(noExtendedKeyUsage, expired, otherCa)) {
      assertThat(
              result(() -> clientOf(PKI.clientContext(identity)).sign(new byte[48], new byte[32])))
          .isEqualTo(Protocol.UNAUTHORIZED);
    }
    assertThat(clientOf(PKI.anonymousContext()).status().protocolVersion())
        .isEqualTo(Protocol.VERSION);
  }

  @Test
  void theEvidenceBindsTheTlsKeyOfTheConnection() {
    final AtomicReference<byte[]> channelKey = new AtomicReference<>();
    final EvidenceProvider recording =
        new EvidenceProvider() {
          @Override
          public int type() {
            return Protocol.EVIDENCE_DEV;
          }

          @Override
          public byte[] evidence(
              final byte[] releaseKeySpki, final byte[] channelKeySpki, final byte[] nonce) {
            channelKey.set(channelKeySpki.clone());
            return releaseKeySpki.clone();
          }
        };
    provisionWith(
        recording,
        session -> {
          session.evidence(new byte[0]);
          assertThat(channelKey.get()).isEqualTo(session.enclavePublicKey().orElseThrow());
        });
  }
}
