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
package tech.pegasys.web3signer.enclave.client;

import tech.pegasys.web3signer.enclave.protocol.Frames;
import tech.pegasys.web3signer.enclave.protocol.Frames.Frame;
import tech.pegasys.web3signer.enclave.protocol.Messages;
import tech.pegasys.web3signer.enclave.protocol.Messages.PublicKeysRequest;
import tech.pegasys.web3signer.enclave.protocol.Messages.Status;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.protocol.SignRequests;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.UnsupportedProtocolVersionException;
import tech.pegasys.web3signer.enclave.transport.Connection;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.enclave.transport.Tls;
import tech.pegasys.web3signer.enclave.transport.TlsConnection;

import java.io.Closeable;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;

/**
 * Client of an enclave signer.
 *
 * <ul>
 *   <li>{@link #sign}, {@link #status} and {@link #publicKeys} borrow a connection from a pool of
 *       at most {@code connections}, send one request on the caller's thread and give the
 *       connection back. Connections are opened on demand and kept while they work.
 *   <li>{@link #retireConnections} stops the reuse of the pooled connections opened so far.
 *   <li>A request that fails on a pooled connection, other than by a timeout, is sent once more on
 *       a new connection: after the enclave restarts, every pooled connection is stale.
 *   <li>{@link #openProvisioningSession} opens a connection of its own and never retries.
 * </ul>
 */
public final class EnclaveClient implements Closeable {
  /**
   * How long a provisioning reply may take: a reply may be that of a full {@code LOAD_KEYS}, which
   * the signer may run for up to {@link Protocol#LOAD_KEYS_TIME_LIMIT}, plus a margin.
   */
  public static final Duration DEFAULT_PROVISIONING_TIMEOUT =
      Protocol.LOAD_KEYS_TIME_LIMIT.plusSeconds(10);

  /**
   * Client settings.
   *
   * @param connections largest number of pooled connections, and so of requests in flight; the
   *     signer accepts {@link Protocol#MAX_CONNECTIONS}, so the default of 32 leaves room for
   *     provisioning
   * @param requestTimeout how long a request waits for a free connection, and the timeout of each
   *     read and write, not of the whole request: a retry on a new connection adds a connect, a
   *     write and a read; 1 ms to {@link Integer#MAX_VALUE} ms
   * @param connectTimeout the timeout of connect, for pooled and provisioning connections; 1 ms to
   *     {@link Integer#MAX_VALUE} ms
   */
  public record Options(int connections, Duration requestTimeout, Duration connectTimeout) {
    public static final Options DEFAULT = new Options(32, Duration.ofSeconds(2));

    public Options {
      if (connections < 1) {
        throw new IllegalArgumentException("connections must be at least 1: " + connections);
      }
      timeoutMillis(requestTimeout, "request timeout");
      timeoutMillis(connectTimeout, "connect timeout");
    }

    /** One timeout for connect, read and write. */
    public Options(final int connections, final Duration requestTimeout) {
      this(connections, requestTimeout, requestTimeout);
    }

    int requestTimeoutMillis() {
      return (int) requestTimeout.toMillis();
    }

    int connectTimeoutMillis() {
      return (int) connectTimeout.toMillis();
    }
  }

  private static final Duration MAX_TIMEOUT = Duration.ofMillis(Integer.MAX_VALUE);

  /** A timeout in whole milliseconds, 1 to {@link Integer#MAX_VALUE}. */
  private static int timeoutMillis(final Duration timeout, final String name) {
    // compared before toMillis(), which overflows on a huge duration
    if (timeout.compareTo(MAX_TIMEOUT) > 0 || timeout.toMillis() < 1) {
      throw new IllegalArgumentException("Invalid " + name + ": " + timeout);
    }
    return (int) timeout.toMillis();
  }

  /** Opens a connection to the enclave signer. */
  @FunctionalInterface
  public interface Connector {
    Connection connect(int connectTimeoutMillis, int ioTimeoutMillis) throws IOException;
  }

  /**
   * Runs the handshake of a new connection, such as TLS, over the connection the {@link Connector}
   * opened. Closing that connection from another thread ends the handshake.
   */
  @FunctionalInterface
  private interface Handshake {
    Connection run(Connection raw) throws IOException;
  }

  /**
   * The enclave signer refused this end's client certificate: it sends one of these TLS alerts. In
   * TLS 1.3 the client's handshake is over before the signer has checked its certificate, so the
   * alert can also come with the first answer. The JDK reports a received alert only in the message
   * of its {@link SSLException}.
   */
  private static final Set<String> CERTIFICATE_ALERTS =
      Set.of(
          "bad_certificate",
          "unsupported_certificate",
          "certificate_revoked",
          "certificate_expired",
          "certificate_unknown",
          "certificate_required");

  private static final String RECEIVED_ALERT = "Received fatal alert: ";
  static final String CERTIFICATE_REFUSED =
      "The enclave signer does not accept this client certificate";

  /** Decodes the body of an {@code OK} response. */
  @FunctionalInterface
  interface BodyDecoder<T> {
    T decode(byte[] body) throws IOException;
  }

  /** A pooled connection, and the {@link #retireConnections()} generation it was opened in. */
  private record Pooled(Connection connection, long generation) {}

  /**
   * Ends the handshakes that overrun their deadline: one daemon thread for every client, so that
   * the deadline holds whatever else the common pool is busy with. Cancelled deadlines leave the
   * queue at once.
   */
  private static final ScheduledThreadPoolExecutor HANDSHAKE_DEADLINES = handshakeDeadlines();

  private final Connector connector;
  private final Handshake handshake;
  private final Options options;
  private final Semaphore permits;
  private final Deque<Pooled> idle = new ConcurrentLinkedDeque<>();
  private final Set<Connection> open = ConcurrentHashMap.newKeySet();
  private final AtomicInteger requestIds = new AtomicInteger();
  // advanced by retireConnections(); pooled connections of an earlier one are not used again
  private final AtomicLong generation = new AtomicLong();
  private volatile boolean closed;

  private static ScheduledThreadPoolExecutor handshakeDeadlines() {
    final ScheduledThreadPoolExecutor executor =
        new ScheduledThreadPoolExecutor(
            1,
            runnable -> {
              final Thread thread = new Thread(runnable, "enclave-handshake-deadline");
              thread.setDaemon(true);
              return thread;
            });
    executor.setRemoveOnCancelPolicy(true);
    executor.setKeepAliveTime(1, TimeUnit.MINUTES);
    executor.allowCoreThreadTimeOut(true);
    return executor;
  }

  /** A client whose connections are what {@code connector} opens, without a handshake. */
  public EnclaveClient(final Connector connector, final Options options) {
    this(connector, raw -> raw, options);
  }

  private EnclaveClient(
      final Connector connector, final Handshake handshake, final Options options) {
    this.connector = connector;
    this.handshake = handshake;
    this.options = options;
    this.permits = new Semaphore(options.connections(), true);
  }

  /**
   * A client whose connections are TLS over {@code address}, with the certificate and the trust
   * that {@code tls} carries. A failed handshake fails the connect: transient when the signer
   * closed the connection first or did not answer in time, permanent on a TLS alert or a key that
   * {@code tls} does not trust. A signer that refuses the client certificate fails the connect or
   * the first request permanently, with {@value #CERTIFICATE_REFUSED}. {@link #close()} also ends
   * the handshakes in progress.
   */
  public static EnclaveClient create(
      final EnclaveAddress address, final SSLContext tls, final Options options) {
    return new EnclaveClient(
        address::connect, raw -> TlsConnection.handshake(raw, Tls.clientEngine(tls)), options);
  }

  /**
   * Signs a 32-byte signing root with the key {@code pubKey} held by the enclave.
   *
   * @return the 96-byte compressed signature
   * @throws IllegalArgumentException when the key is not 48 bytes or the root not 32
   * @throws EnclaveException when the enclave refuses, for example {@link
   *     Protocol#RESOURCE_UNAVAILABLE} for a key it does not hold, or {@link
   *     Protocol#NOT_INITIALIZED} when no {@code LOAD_KEYS} has been answered {@code OK} since it
   *     started
   * @throws EnclaveUnavailableException on a timeout or a connection failure
   */
  public byte[] sign(final byte[] pubKey, final byte[] signingRoot) {
    final byte[] request =
        Messages.encodeSignRequest(new Messages.SignRequest(pubKey, signingRoot));
    return sendPooled(Protocol.SIGN, request, Messages::decodeSignature);
  }

  /**
   * Signs a typed request with the key it names. The enclave computes the signing root itself and
   * refuses the request when it differs from the request's own.
   *
   * @return the 96-byte compressed signature
   * @throws EnclaveException when the enclave refuses, for example {@link
   *     Protocol#RESOURCE_UNAVAILABLE} for a key it does not hold, {@link Protocol#NOT_INITIALIZED}
   *     when no {@code LOAD_KEYS} has been answered {@code OK} since it started, or {@link
   *     Protocol#SIGNING_ROOT_MISMATCH}
   * @throws EnclaveUnavailableException on a timeout or a connection failure
   */
  public byte[] sign(final SignRequest request) {
    return sendPooled(request.opcode(), SignRequests.encode(request), Messages::decodeSignature);
  }

  /**
   * The signer's status: platform, key count, whether a trust certificate is installed, boot id and
   * version.
   *
   * @throws UnsupportedProtocolVersionException when the signer speaks another protocol version;
   *     retrying cannot help
   * @throws EnclaveUnavailableException on a timeout or a connection failure
   */
  public Status status() {
    return sendPooled(Protocol.STATUS, Messages.encodeStatusRequest(), Messages::decodeStatus);
  }

  /**
   * All public keys, in load order.
   *
   * @throws EnclaveUnavailableException also when the enclave restarted while the keys were listed,
   *     since the pages then come from two different key sets, listed more than {@link
   *     Protocol#MAX_KEYS} keys, or listed a number of keys its key counts rule out
   * @throws EnclaveException with {@link Protocol#NOT_INITIALIZED} when no {@code LOAD_KEYS} has
   *     been answered {@code OK} since the signer started, so that a restarted signer is not taken
   *     to hold none
   * @throws UnsupportedProtocolVersionException when the signer speaks another protocol version
   */
  public List<byte[]> publicKeys() {
    final Status before = status();
    final List<byte[]> keys = publicKeyPages();
    final Status after = status();
    if (!after.bootId().equals(before.bootId())) {
      throw new EnclaveUnavailableException("Enclave signer restarted while its keys were listed");
    }
    // keys are only added, so the list must hold at least the first count and at most the second
    if (keys.size() < before.keyCount() || keys.size() > after.keyCount()) {
      throw new EnclaveUnavailableException(
          "Enclave signer listed "
              + keys.size()
              + " keys, but holds "
              + before.keyCount()
              + " to "
              + after.keyCount());
    }
    return keys;
  }

  private List<byte[]> publicKeyPages() {
    final List<byte[]> keys = new ArrayList<>();
    while (true) {
      final byte[] request =
          Messages.encodePublicKeysRequest(
              new PublicKeysRequest(keys.size(), Protocol.MAX_PUBLIC_KEYS_PAGE));
      final List<byte[]> page =
          sendPooled(Protocol.GET_PUBLIC_KEYS, request, Messages::decodePublicKeys);
      keys.addAll(page);
      // a signer that keeps filling pages would otherwise be listed until we run out of memory
      if (keys.size() > Protocol.MAX_KEYS) {
        throw new EnclaveUnavailableException(
            "Enclave signer listed more than " + Protocol.MAX_KEYS + " keys");
      }
      // keys are only ever added, so a short page is the last one
      if (page.size() < Protocol.MAX_PUBLIC_KEYS_PAGE) {
        return keys;
      }
    }
  }

  /**
   * Opens a provisioning session on a connection of its own. The handshake reads with the response
   * timeout; {@link #close()} ends it.
   *
   * @param responseTimeout how long each provisioning response may take, for example while a key
   *     release waits for approval
   * @throws IllegalArgumentException when the timeout is under 1 ms or over {@link
   *     Integer#MAX_VALUE} ms
   * @throws EnclaveUnavailableException when the client is closed or the connect fails
   */
  public ProvisioningSession openProvisioningSession(final Duration responseTimeout) {
    final int millis = timeoutMillis(responseTimeout, "provisioning timeout");
    requireOpen();
    return new ProvisioningSession(this, connect(millis, null));
  }

  /**
   * Opens a provisioning session on a connection of its own, whose handshake must be over within
   * {@code handshakeTimeout} of the connect, however long the response timeout: a caller's deadline
   * then holds against a signer that accepts and goes silent.
   *
   * @param responseTimeout how long each provisioning response may take, for example while a key
   *     release waits for approval
   * @param handshakeTimeout how long the handshake may take in all
   * @throws IllegalArgumentException when a timeout is under 1 ms or over {@link Integer#MAX_VALUE}
   *     ms
   * @throws EnclaveUnavailableException when the client is closed, the connect fails, or the
   *     handshake is not over in time
   */
  public ProvisioningSession openProvisioningSession(
      final Duration responseTimeout, final Duration handshakeTimeout) {
    final int millis = timeoutMillis(responseTimeout, "provisioning timeout");
    timeoutMillis(handshakeTimeout, "handshake timeout");
    requireOpen();
    return new ProvisioningSession(this, connect(millis, handshakeTimeout));
  }

  // ------------------------------------------------------------------ requests

  /**
   * Sends one request and reads its response.
   *
   * @return the body of an {@code OK} response
   * @throws EnclaveException when the enclave refuses; the connection stays usable
   * @throws IOException on an I/O error or an answer to another request; close the connection
   */
  byte[] sendAndReceive(final Connection connection, final int opcode, final byte[] body)
      throws IOException {
    final int requestId = requestIds.incrementAndGet();
    Frames.write(connection, new Frame(requestId, opcode, body));
    final Frame response = Frames.readResponse(connection);
    if (response.requestId() != requestId) {
      throw new IOException(
          "Response to request " + response.requestId() + ", expected " + requestId);
    }
    if (response.kind() != Protocol.OK) {
      throw new EnclaveException(
          response.kind(),
          Protocol.opcodeName(opcode),
          Messages.decodeErrorMessage(response.body()));
    }
    return response.body();
  }

  /** One request on a pooled connection, resent once on a new one if a pooled one failed. */
  private <T> T sendPooled(final int opcode, final byte[] body, final BodyDecoder<T> decoder) {
    waitForFreeConnection();
    try {
      requireOpen();
      final Pooled pooled = pollIdle();
      if (pooled != null) {
        try {
          return sendAndDecode(pooled, opcode, body, decoder);
        } catch (final IOException e) {
          if (closed || e instanceof SocketTimeoutException || refusesClientCertificate(e)) {
            throw unavailable(e);
          }
          // most likely stale: try a new connection
        }
      }
      // outside the try: a failed connect is reported by connect(), with whether it is permanent;
      // the generation is read first, so that a retirement during the connect retires it too
      final long openedIn = generation.get();
      final Pooled fresh = new Pooled(connect(options.requestTimeoutMillis(), null), openedIn);
      try {
        return sendAndDecode(fresh, opcode, body, decoder);
      } catch (final IOException e) {
        throw unavailable(e);
      }
    } finally {
      permits.release();
    }
  }

  /** Sends and decodes; keeps the connection unless it failed, closes it otherwise. */
  private <T> T sendAndDecode(
      final Pooled pooled, final int opcode, final byte[] body, final BodyDecoder<T> decoder)
      throws IOException {
    try {
      final T result = decoder.decode(sendAndReceive(pooled.connection(), opcode, body));
      releaseConnection(pooled);
      return result;
    } catch (final EnclaveException refused) {
      releaseConnection(pooled); // a refusal leaves the connection usable
      throw refused;
    } catch (final Throwable e) {
      // anything else, an Error included, leaves the connection in an unknown state
      closeConnection(pooled.connection());
      throw e;
    }
  }

  private void waitForFreeConnection() {
    final boolean acquired;
    try {
      acquired = permits.tryAcquire(options.requestTimeoutMillis(), TimeUnit.MILLISECONDS);
    } catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new EnclaveUnavailableException("Interrupted while waiting for the enclave signer", e);
    }
    if (!acquired) {
      throw new EnclaveUnavailableException(
          "No connection to the enclave signer free within "
              + options.requestTimeoutMillis()
              + " ms");
    }
  }

  /**
   * Opens a connection, pooled or provisioning, with the connect timeout for the connect, then runs
   * its handshake. The new connection is registered before the handshake, so that {@link #close()}
   * ends a handshake that hangs.
   *
   * @param handshakeTimeout how long the handshake may take in all, or null for no bound beyond the
   *     I/O timeout of each read
   * @throws EnclaveUnavailableException when the connect or the handshake fails; {@link
   *     EnclaveUnavailableException#isPermanent() permanent} unless trying again later can help
   */
  private Connection connect(final int ioTimeoutMillis, final Duration handshakeTimeout) {
    final Connection raw;
    try {
      raw = connector.connect(options.connectTimeoutMillis(), ioTimeoutMillis);
    } catch (final SocketTimeoutException e) {
      // named here: the request timeout that unavailable() reports can be another one
      throw closed
          ? closedFailure()
          : new EnclaveUnavailableException(
              "Could not connect to the enclave signer within "
                  + options.connectTimeoutMillis()
                  + " ms",
              e);
    } catch (final IOException e) {
      // the failure of a connect says whether trying again can help
      throw closed
          ? closedFailure()
          : new EnclaveUnavailableException(
              "Enclave signer unavailable", e, !EnclaveAddress.mayConnectLater(e));
    }
    registerConnection(raw);
    final AtomicBoolean expired = new AtomicBoolean();
    final ScheduledFuture<?> deadline =
        handshakeTimeout == null
            ? null
            : HANDSHAKE_DEADLINES.schedule(
                () -> {
                  expired.set(true);
                  raw.close();
                },
                handshakeTimeout.toNanos(),
                TimeUnit.NANOSECONDS);
    final Connection connection;
    try {
      connection = handshake.run(raw);
    } catch (final IOException e) {
      closeConnection(raw);
      throw handshakeFailure(e, ioTimeoutMillis, expired.get(), handshakeTimeout);
    } finally {
      if (deadline != null) {
        deadline.cancel(false);
      }
    }
    if (expired.get()) {
      // the deadline closed the connection just as the handshake ended
      closeConnection(raw);
      throw handshakeFailure(null, ioTimeoutMillis, true, handshakeTimeout);
    }
    // the handshake's connection, which may be raw itself, takes the place of raw
    open.remove(raw);
    return registerConnection(connection);
  }

  /**
   * Stops using the pooled connections opened so far, for example because they may lead to an
   * enclave whose key is no longer pinned: the idle ones are closed now, those in use are closed
   * instead of going back to the pool once their request is over. Later requests open new
   * connections. Provisioning sessions are not affected.
   */
  public void retireConnections() {
    final long current = generation.incrementAndGet();
    for (final Pooled pooled : idle) {
      if (pooled.generation() != current && idle.removeFirstOccurrence(pooled)) {
        closeConnection(pooled.connection());
      }
    }
  }

  private EnclaveUnavailableException handshakeFailure(
      final IOException cause,
      final int ioTimeoutMillis,
      final boolean expired,
      final Duration handshakeTimeout) {
    if (closed) {
      return closedFailure();
    }
    if (expired) {
      return new EnclaveUnavailableException(
          "Enclave signer did not complete the TLS handshake within "
              + handshakeTimeout.toMillis()
              + " ms",
          cause);
    }
    if (refusesClientCertificate(cause)) {
      return certificateRefused(cause);
    }
    if (cause instanceof SocketTimeoutException) {
      return new EnclaveUnavailableException(
          "Enclave signer did not answer within " + ioTimeoutMillis + " ms", cause);
    }
    // a closed connection may work later; a TLS alert or an untrusted enclave key will not
    return new EnclaveUnavailableException(
        "Enclave signer unavailable", cause, !EnclaveAddress.mayConnectLater(cause));
  }

  /**
   * Whether {@code failure}, or one of its causes, is a TLS alert by which the signer refused this
   * end's client certificate. The JDK words it {@code (certificate_unknown) Received fatal alert:
   * certificate_unknown}.
   */
  static boolean refusesClientCertificate(final Throwable failure) {
    for (Throwable e = failure; e != null; e = e.getCause()) {
      final String message = e.getMessage();
      final int received = message == null ? -1 : message.indexOf(RECEIVED_ALERT);
      if (e instanceof SSLException
          && received >= 0
          && CERTIFICATE_ALERTS.contains(message.substring(received + RECEIVED_ALERT.length()))) {
        return true;
      }
    }
    return false;
  }

  /** Waiting cannot help: the signer accepts this certificate only once its trust changes. */
  static EnclaveUnavailableException certificateRefused(final IOException cause) {
    return new EnclaveUnavailableException(CERTIFICATE_REFUSED, cause, true);
  }

  /** Registers a new connection, pooled or provisioning, so that {@link #close()} reaches it. */
  private Connection registerConnection(final Connection connection) {
    open.add(connection);
    if (closed) {
      // close() may have looked before this connection existed
      closeConnection(connection);
      throw closedFailure();
    }
    return connection;
  }

  /**
   * Puts a working connection back in the idle pool, or closes it when it was opened before the
   * last {@link #retireConnections()}. {@link #close()} closes it if needed.
   */
  private void releaseConnection(final Pooled pooled) {
    if (pooled.generation() != generation.get()) {
      closeConnection(pooled.connection());
      return;
    }
    idle.offerFirst(pooled);
  }

  /**
   * An idle connection opened since the last {@link #retireConnections()}, or null; closes the
   * retired ones it comes across, which a release racing the retirement may have put back.
   */
  private Pooled pollIdle() {
    for (Pooled pooled = idle.pollFirst(); pooled != null; pooled = idle.pollFirst()) {
      if (pooled.generation() == generation.get()) {
        return pooled;
      }
      closeConnection(pooled.connection());
    }
    return null;
  }

  void closeConnection(final Connection connection) {
    open.remove(connection);
    connection.close();
  }

  private EnclaveUnavailableException unavailable(final IOException cause) {
    if (closed) {
      return closedFailure();
    }
    if (refusesClientCertificate(cause)) {
      return certificateRefused(cause);
    }
    if (cause instanceof SocketTimeoutException) {
      return new EnclaveUnavailableException(
          "Enclave signer did not answer within " + options.requestTimeoutMillis() + " ms", cause);
    }
    return new EnclaveUnavailableException("Enclave signer unavailable", cause);
  }

  private static EnclaveUnavailableException closedFailure() {
    return new EnclaveUnavailableException("Enclave client is closed");
  }

  private void requireOpen() {
    if (closed) {
      throw closedFailure();
    }
  }

  /**
   * Closes every connection, provisioning sessions included, which fails the requests in flight,
   * and fails the callers waiting for a connection.
   */
  @Override
  public void close() {
    closed = true;
    // wakes the waiting callers: each one sees closed and passes its permit on
    permits.release(options.connections());
    idle.clear();
    for (final Connection connection : open) {
      closeConnection(connection);
    }
  }
}
