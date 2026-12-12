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
package tech.pegasys.web3signer.signing;

import tech.pegasys.teku.bls.BLS;
import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.teku.infrastructure.bytes.Bytes4;
import tech.pegasys.web3signer.enclave.protocol.Frames;
import tech.pegasys.web3signer.enclave.protocol.Frames.Frame;
import tech.pegasys.web3signer.enclave.protocol.Messages;
import tech.pegasys.web3signer.enclave.protocol.Messages.PublicKeysRequest;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.protocol.SignRequests;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.UnsupportedSignTypeException;
import tech.pegasys.web3signer.enclave.transport.Connection;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.enclave.transport.Listener;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki.Identity;
import tech.pegasys.web3signer.enclave.transport.Tls;
import tech.pegasys.web3signer.enclave.transport.TlsConnection;
import tech.pegasys.web3signer.enclave.transport.TrustRules;
import tech.pegasys.web3signer.signing.config.PinnedEnclaveKey;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.io.UncheckedIOException;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.IntStream;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;

/**
 * An enclave signer on {@code tcp:127.0.0.1:<free port>} that answers {@code STATUS}, {@code
 * GET_PUBLIC_KEYS} and the typed signing requests with Teku BLS, for tests of the signing path. It
 * checks the signing root like the real signer. Keys are added with {@link #load}, without
 * provisioning: tests that provision run the real enclave signer. Not initialized until the first
 * load, like a signer that has just started. Like the real signer, it closes any connection past
 * {@link Protocol#MAX_CONNECTIONS}, and speaks TLS with {@link TestChannelPki#enclave()}'s key,
 * also after {@link #restart()}, which {@link #pinnedKey()} pins as if Web3Signer had provisioned
 * it, unless {@link #presentEnclaveIdentity} gives it another. Like a signer provisioned for the
 * test CA, it requires a client certificate, and admits only a chain that the CA accepts by the
 * {@link TrustRules}.
 */
public final class FakeEnclaveSigner implements AutoCloseable {
  private static final Bytes4 RANDAO_DOMAIN = Bytes4.fromHexString("0x02000000");
  private static final SecureRandom RANDOM = new SecureRandom();
  // the real signer's message
  private static final String NOT_INITIALIZED_MESSAGE = "no LOAD_KEYS answered OK since the start";
  private static final TrustRules CLIENTS = new TrustRules(TestChannelPki.shared().ca());

  private final Listener listener;
  private final Thread acceptThread;
  private final Set<Connection> connections = ConcurrentHashMap.newKeySet();
  private final Set<Thread> serveThreads = ConcurrentHashMap.newKeySet();
  private final AtomicInteger peakConnections = new AtomicInteger();
  private final List<BLSKeyPair> keys = new CopyOnWriteArrayList<>();
  private final Map<Bytes, BLSKeyPair> byPublicKey = new ConcurrentHashMap<>();
  private volatile byte[] bootId = newBootId();
  private volatile boolean initialized;
  private final Map<Integer, Integer> refusals = new ConcurrentHashMap<>();
  private final Map<Integer, AtomicInteger> requests = new ConcurrentHashMap<>();
  private volatile int protocolVersion = Protocol.VERSION;
  private volatile CountDownLatch signingRelease;
  private final Semaphore heldSigns = new Semaphore(0);
  private final AtomicReference<Runnable> beforeStatusAnswer = new AtomicReference<>();
  private final AtomicReference<Runnable> afterStatusAnswer = new AtomicReference<>();
  private volatile SSLContext tls = tls(TestChannelPki.shared().enclave());

  public FakeEnclaveSigner() {
    try {
      listener = EnclaveAddress.tcp("127.0.0.1", 0).listen();
    } catch (final IOException e) {
      throw new UncheckedIOException(e);
    }
    acceptThread = Thread.ofPlatform().daemon(true).start(this::acceptLoop);
  }

  private static SSLContext tls(final Identity enclave) {
    return Tls.context(
        TestChannelPki.keyManagers(enclave),
        Tls.clientTrust(
            chain -> {
              final String rejection = CLIENTS.clientRejection(chain, Instant.now());
              if (rejection != null) {
                throw new CertificateException(rejection);
              }
            }),
        null);
  }

  /** Presents {@code enclave}'s key from the next connection on, as an enclave that restarted. */
  public void presentEnclaveIdentity(final Identity enclave) {
    tls = tls(enclave);
  }

  private static byte[] newBootId() {
    final byte[] id = new byte[16];
    RANDOM.nextBytes(id);
    return id;
  }

  public static List<BLSKeyPair> randomKeys(final int count) {
    return IntStream.range(0, count).mapToObj(i -> BLSKeyPair.random(RANDOM)).toList();
  }

  /** An eth2 message whose signing root is right. */
  public static Eth2SigningMessage signingMessage() {
    final Eth2SigningInputs inputs =
        new Eth2SigningInputs(
            Bytes4.fromHexString("0x01020304"),
            Bytes32.ZERO,
            new Eth2SigningInputs.DomainObjectRoot(RANDAO_DOMAIN, Bytes32.random()));
    final SignRequest request =
        new EnclaveSignRequestMapper()
            .map(
                new byte[Protocol.PUBLIC_KEY_SIZE],
                new Eth2SigningMessage(Bytes32.ZERO, () -> inputs));
    return new Eth2SigningMessage(
        Bytes.wrap(SignRequests.computeSigningRoot(request)), () -> inputs);
  }

  public EnclaveAddress address() {
    return listener.address();
  }

  /** A pin of this signer's TLS key, as Web3Signer holds it once it has provisioned the signer. */
  public static PinnedEnclaveKey pinnedKey() {
    return new PinnedEnclaveKey(
        TestChannelPki.shared().enclave().certificate().getPublicKey().getEncoded());
  }

  /** The number of requests of {@code kind} that reached this signer, whatever their answer. */
  public int requests(final int kind) {
    final AtomicInteger count = requests.get(kind);
    return count == null ? 0 : count.get();
  }

  /** The boot id answered to {@code STATUS}, as hex. */
  public String bootId() {
    return HexFormat.of().formatHex(bootId);
  }

  /**
   * Answers every later request of {@code kind} with {@code result}, or as usual for {@code OK}.
   */
  public void refuse(final int kind, final int result) {
    if (result == Protocol.OK) {
      refusals.remove(kind);
    } else {
      refusals.put(kind, result);
    }
  }

  /** The most connections that were open at once. */
  public int peakConnections() {
    return peakConnections.get();
  }

  /**
   * Holds every later signing request without answering until {@link #releaseSigning}. Forgets the
   * requests held before, so {@link #awaitHeldSign} waits for one held from now on.
   */
  public void holdSigning() {
    heldSigns.drainPermits();
    signingRelease = new CountDownLatch(1);
  }

  /** Waits until a signing request is being held, and throws if none is within 5 s. */
  public void awaitHeldSign() throws InterruptedException {
    if (!heldSigns.tryAcquire(5, TimeUnit.SECONDS)) {
      throw new IllegalStateException("No signing request was held within 5 s");
    }
  }

  /** Answers the held signing requests, and every later one at once. */
  public void releaseSigning() {
    final CountDownLatch release = signingRelease;
    signingRelease = null;
    if (release != null) {
      release.countDown();
    }
  }

  /**
   * Runs {@code action} once, on the thread serving the next {@code STATUS}, after its answer is
   * taken and before it is sent. Other connections are served meanwhile.
   */
  public void beforeNextStatusAnswer(final Runnable action) {
    beforeStatusAnswer.set(action);
  }

  /**
   * Runs {@code action} once, on the thread serving the next {@code STATUS}, after its answer is
   * sent and before the next request on that connection is read.
   */
  public void afterNextStatusAnswer(final Runnable action) {
    afterStatusAnswer.set(action);
  }

  /** Answers every later {@code STATUS} as a signer speaking {@code version} of the protocol. */
  public void speakProtocolVersion(final int version) {
    protocolVersion = version;
  }

  /**
   * Adds keys, as a successful {@code LOAD_KEYS} would.
   *
   * @throws IllegalArgumentException when {@code newKeys} is empty, which the real signer refuses
   */
  public synchronized void load(final List<BLSKeyPair> newKeys) {
    if (newKeys.isEmpty()) {
      throw new IllegalArgumentException("LOAD_KEYS needs at least one key");
    }
    for (final BLSKeyPair key : newKeys) {
      if (byPublicKey.putIfAbsent(key.getPublicKey().toBytesCompressed(), key) == null) {
        keys.add(key);
      }
    }
    initialized = true;
  }

  /**
   * Forgets every key, picks a new boot id and drops open connections, like a signer that restarted
   * on the same address and is not provisioned yet.
   */
  public synchronized void restart() {
    startNewBoot();
    connections.forEach(Connection::close);
  }

  /**
   * Like {@link #restart()} followed by {@link #load}, except that the open connections are only
   * dropped once {@code newKeys} are loaded, so that a client which reconnects finds them.
   */
  public synchronized void restart(final List<BLSKeyPair> newKeys) {
    startNewBoot();
    load(newKeys);
    connections.forEach(Connection::close);
  }

  private void startNewBoot() {
    keys.clear();
    byPublicKey.clear();
    initialized = false;
    bootId = newBootId();
  }

  private void acceptLoop() {
    while (true) {
      final Connection connection;
      try {
        connection = listener.accept();
      } catch (final IOException e) {
        return;
      }
      // like the real signer: accept the connection, then close it at once
      if (connections.size() >= Protocol.MAX_CONNECTIONS) {
        connection.close();
        continue;
      }
      connections.add(connection);
      peakConnections.accumulateAndGet(connections.size(), Math::max);
      serveThreads.add(Thread.ofPlatform().daemon(true).start(() -> serve(connection)));
    }
  }

  /**
   * Like the real signer, every connection is TLS with a client certificate, and {@link
   * #connections} holds the raw connections.
   */
  private void serve(final Connection raw) {
    try (raw) {
      final SSLEngine engine = Tls.serverEngine(tls);
      final Connection connection = TlsConnection.handshake(raw, engine);
      while (true) {
        final Frame request = Frames.readRequest(connection);
        final Frame answer = answer(request);
        final boolean status = request.kind() == Protocol.STATUS;
        if (status) {
          runOnce(beforeStatusAnswer);
        }
        Frames.write(connection, answer);
        if (status) {
          runOnce(afterStatusAnswer);
        }
      }
    } catch (final IOException e) {
      // peer gone, or closed by close()
    } finally {
      connections.remove(raw);
    }
  }

  private static void runOnce(final AtomicReference<Runnable> hook) {
    final Runnable action = hook.getAndSet(null);
    if (action != null) {
      action.run();
    }
  }

  private Frame answer(final Frame request) throws IOException {
    requests.computeIfAbsent(request.kind(), kind -> new AtomicInteger()).incrementAndGet();
    final Integer refusal = refusals.get(request.kind());
    if (refusal != null) {
      return error(request, refusal, "refused by the fake");
    }
    return switch (request.kind()) {
      case Protocol.STATUS -> {
        final byte[] status =
            Messages.encodeStatus(
                Protocol.PLATFORM_DEV, 1, keys.size(), !keys.isEmpty(), bootId, "fake");
        // the protocol version is the first field
        status[0] = (byte) protocolVersion;
        yield ok(request, status);
      }
      case Protocol.GET_PUBLIC_KEYS -> {
        if (!initialized) {
          yield error(request, Protocol.NOT_INITIALIZED, NOT_INITIALIZED_MESSAGE);
        }
        final PublicKeysRequest page = Messages.decodePublicKeysRequest(request.body());
        final List<BLSKeyPair> snapshot = List.copyOf(keys);
        final int from = (int) Math.min(page.offset(), snapshot.size());
        final int to = Math.min(from + page.limit(), snapshot.size());
        yield ok(
            request,
            Messages.encodePublicKeys(
                snapshot.subList(from, to).stream()
                    .map(key -> key.getPublicKey().toBytesCompressed().toArray())
                    .toList()));
      }
      case Protocol.SIGN_OBJECT_ROOT, Protocol.SIGN_BLOCK, Protocol.SIGN_ATTESTATION -> {
        holdIfAsked();
        if (!initialized) {
          yield error(request, Protocol.NOT_INITIALIZED, NOT_INITIALIZED_MESSAGE);
        }
        final SignRequest sign;
        try {
          sign = SignRequests.decode(request.kind(), request.body());
        } catch (final UnsupportedSignTypeException e) {
          yield error(request, Protocol.UNSUPPORTED, e.getMessage());
        } catch (final IOException e) {
          yield error(request, Protocol.BAD_REQUEST, "malformed request");
        }
        final Bytes publicKey = Bytes.wrap(sign.pubKey());
        final BLSKeyPair key = byPublicKey.get(publicKey);
        if (key == null) {
          yield error(request, Protocol.RESOURCE_UNAVAILABLE, "the enclave does not hold this key");
        }
        final byte[] computed = SignRequests.computeSigningRoot(sign);
        if (!Arrays.equals(computed, sign.signingRoot())) {
          yield error(
              request,
              Protocol.SIGNING_ROOT_MISMATCH,
              "the signing root differs from the one the enclave computed");
        }
        final Bytes signature =
            BLS.sign(key.getSecretKey(), Bytes.wrap(computed)).toBytesCompressed();
        yield ok(request, Messages.encodeSignature(signature.toArray()));
      }
      default -> error(request, Protocol.UNSUPPORTED, "not supported by the fake");
    };
  }

  private void holdIfAsked() throws IOException {
    final CountDownLatch release = signingRelease;
    if (release == null) {
      return;
    }
    heldSigns.release();
    try {
      release.await();
    } catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new InterruptedIOException();
    }
  }

  private static Frame ok(final Frame request, final byte[] body) {
    return new Frame(request.requestId(), Protocol.OK, body);
  }

  private static Frame error(final Frame request, final int result, final String message) {
    return new Frame(request.requestId(), result, Messages.encodeErrorMessage(message));
  }

  /**
   * Stops listening and drops every open connection, like a stopped enclave. Releases any held
   * signing request first.
   */
  @Override
  public void close() {
    releaseSigning();
    listener.close();
    // on Linux a socket is only closed once the thread blocked on it wakes, so wait for them
    join(acceptThread);
    connections.forEach(Connection::close);
    serveThreads.forEach(this::join);
  }

  private void join(final Thread thread) {
    try {
      thread.join(Duration.ofSeconds(5));
    } catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }
}
