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

import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.client.EnclaveException;
import tech.pegasys.web3signer.enclave.client.EnclaveUnavailableException;
import tech.pegasys.web3signer.enclave.client.PartialLoadException;
import tech.pegasys.web3signer.enclave.client.ProvisioningSession;
import tech.pegasys.web3signer.enclave.protocol.Messages.Evidence;
import tech.pegasys.web3signer.enclave.protocol.Messages.KeyLoadCounts;
import tech.pegasys.web3signer.enclave.protocol.Messages.Status;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.protocol.UnsupportedProtocolVersionException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.OptionalLong;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

/**
 * Loads a bundle into a running enclave signer: get the enclave's evidence for a fresh nonce, have
 * the broker check that the evidence carries the nonce and binds the TLS key of this connection
 * (where the provider's evidence can carry them) and release the data key to the release key the
 * evidence binds, unwrap the data key there, hand over the trust certificate, load the sealed keys.
 * The first trust certificate an enclave installs closes every connection to it, so the keys are
 * then loaded on a new connection, which the enclave admits by the trust certificate. One release
 * per provisioning; additive; never retried once the enclave answers.
 */
public final class KeyProvisioner {
  private static final long RETRY_MILLIS = 1000;
  // the shortest wait for the handshake and first STATUS of a session, whatever is left of the wait
  private static final Duration MIN_STATUS_WAIT = Duration.ofSeconds(2);
  // the longest handshake timeout the client takes
  private static final Duration MAX_BOUND = Duration.ofMillis(Integer.MAX_VALUE);
  // how long a request other than LOAD_KEYS may take: the enclave ends itself on one that runs
  // longer than REQUEST_TIME_LIMIT, plus a margin for the network
  private static final Duration REQUEST_TIMEOUT = Protocol.REQUEST_TIME_LIMIT.plusSeconds(10);

  // A fresh nonce per provisioning, checked in the evidence before the broker asks for the data
  // key. Without it, whatever answers at the enclave's address, holding the release key of an
  // earlier enclave, could replay that enclave's evidence: provision would ask for a release blob
  // that key opens, the data key and with it every sealed key, and send it there. It does not stop
  // someone with the instance role's credentials from asking KMS directly.
  private static final int NONCE_SIZE = 32;
  private static final SecureRandom RANDOM = new SecureRandom();

  /**
   * Provisioning options.
   *
   * @param connectWait how long to retry while the enclave is not reachable
   * @param responseTimeout how long each {@code LOAD_KEYS} response may take; every other response
   *     gets at most {@link Protocol#REQUEST_TIME_LIMIT} and 10 seconds
   * @param verifyKeyPolicy run the negative key policy check first
   * @param dumpReleaseBlob file for the release blob, for parser debugging; null for none
   */
  public record Options(
      Duration connectWait,
      Duration responseTimeout,
      boolean verifyKeyPolicy,
      Path dumpReleaseBlob) {}

  /**
   * Outcome of provisioning.
   *
   * @param counts the counts added up over all {@code LOAD_KEYS} requests
   * @param enclaveKeyCount keys held by the enclave afterwards; empty when it did not say
   * @param enclavePublicKey DER SubjectPublicKeyInfo of the enclave's TLS key, checked against its
   *     evidence, for Web3Signer to pin
   * @param bootId the boot id of the enclave signer that was provisioned, as STATUS reports it
   */
  @SuppressWarnings("ArrayRecordComponent")
  public record Result(
      KeyLoadCounts counts, OptionalLong enclaveKeyCount, byte[] enclavePublicKey, String bootId) {}

  /** A provisioning session and the status the enclave answered when it was opened. */
  private record Connected(ProvisioningSession session, Status status) implements AutoCloseable {
    @Override
    public void close() {
      session.close();
    }
  }

  private final KeyReleaseBroker broker;
  private final EnclaveClient client;
  private final Options options;
  private final Duration requestTimeout;

  public KeyProvisioner(
      final KeyReleaseBroker broker, final EnclaveClient client, final Options options) {
    this(
        broker,
        client,
        options,
        options.responseTimeout().compareTo(REQUEST_TIMEOUT) < 0
            ? options.responseTimeout()
            : REQUEST_TIMEOUT);
  }

  /** With {@code requestTimeout} for every response but {@code LOAD_KEYS}, for tests. */
  KeyProvisioner(
      final KeyReleaseBroker broker,
      final EnclaveClient client,
      final Options options,
      final Duration requestTimeout) {
    this.broker = broker;
    this.client = client;
    this.options = options;
    this.requestTimeout = requestTimeout;
  }

  /**
   * Provisions {@code bundle}.
   *
   * @throws IllegalArgumentException when the bundle, the enclave's platform or its evidence is not
   *     for this broker, or the evidence cannot be read
   * @throws IllegalStateException when the broker fails the key policy check or refuses the release
   * @throws EnclaveHostException when the enclave cannot be reached (caused by an {@link
   *     EnclaveUnavailableException}, permanent when the enclave refuses the client certificate),
   *     restarted between installing the trust certificate and loading the keys (caused by a
   *     transient one), its evidence does not carry this provisioning's nonce or bind this
   *     connection's TLS key (where the provider's evidence can carry them), the enclave answering
   *     the reconnect after the first install does not hold the attested TLS key, it refuses a step
   *     (such as {@code TRUST_REJECTED}), speaks another protocol version, or does not load every
   *     key
   */
  public Result provision(final KeyBundle bundle) {
    if (bundle.keys().isEmpty()) {
      throw new EnclaveHostException("The key bundle contains no keys; nothing to provision");
    }
    broker.checkProvider(bundle.dek());
    // needs only the bundle, so a key policy problem is not hidden behind waiting for the enclave
    if (options.verifyKeyPolicy()) {
      broker.assertEvidenceRequired(bundle.dek());
    }
    final long deadline = System.nanoTime() + options.connectWait().toNanos();
    // Removes a watchdog when it is cancelled: otherwise each one would keep its session and
    // connection until its time has passed.
    final ScheduledThreadPoolExecutor watchdogs =
        new ScheduledThreadPoolExecutor(
            1, Thread.ofPlatform().daemon(true).name("enclave-provision-watchdog").factory());
    watchdogs.setRemoveOnCancelPolicy(true);
    try (Connected connected = connect(deadline, watchdogs)) {
      final ProvisioningSession session = connected.session();
      final Status status = connected.status();
      broker.checkPlatform(status.platform());
      final byte[] enclavePublicKey =
          session
              .enclavePublicKey()
              .orElseThrow(
                  () ->
                      new EnclaveHostException(
                          "Provisioning needs a TLS connection to the enclave"));
      final byte[] nonce = new byte[NONCE_SIZE];
      RANDOM.nextBytes(nonce);
      final Evidence evidence =
          request(session, "GET_EVIDENCE", watchdogs, () -> session.evidence(nonce));
      final byte[] blob = broker.release(bundle.dek(), evidence, nonce, enclavePublicKey);
      dumpReleaseBlob(blob);
      request(
          session,
          "UNWRAP_DEK",
          watchdogs,
          () -> {
            session.unwrapDek(Protocol.BLOB_FORMAT_CMS, blob);
            return null;
          });
      request(
          session,
          "LOAD_TRUST",
          watchdogs,
          () -> {
            session.loadTrust(bundle.trust());
            return null;
          });
      if (status.trustInstalled()) {
        return loadKeys(bundle, session, enclavePublicKey, status, watchdogs);
      }
      // The first install: the enclave closes every connection, this one included, and keeps the
      // data key. A new connection passes its handshake only with a client certificate that the
      // trust certificate accepts.
      session.close();
      try (Connected reconnected = connect(deadline, watchdogs)) {
        checkSameBoot(status, reconnected.status());
        checkSameKey(enclavePublicKey, reconnected.session());
        return loadKeys(bundle, reconnected.session(), enclavePublicKey, status, watchdogs);
      }
    } catch (final PartialLoadException e) {
      throw new EnclaveHostException("Provisioning incomplete: " + e.getMessage(), e);
    } catch (final EnclaveException e) {
      throw new EnclaveHostException(e.getMessage(), e);
    } catch (final EnclaveUnavailableException e) {
      throw new EnclaveHostException("Enclave connection failed: " + e.getMessage(), e);
    } catch (final UnsupportedProtocolVersionException e) {
      throw new EnclaveHostException(e.getMessage(), e);
    } finally {
      watchdogs.shutdownNow();
    }
  }

  /** Loads the keys with the response timeout, the one request that gets it. */
  private Result loadKeys(
      final KeyBundle bundle,
      final ProvisioningSession session,
      final byte[] enclavePublicKey,
      final Status status,
      final ScheduledExecutorService watchdogs) {
    final KeyLoadCounts counts = session.loadKeys(bundle.keys());
    checkCounts(counts, bundle.keys().size());
    return new Result(counts, keyCount(session, watchdogs), enclavePublicKey, status.bootId());
  }

  /**
   * Sends a request other than {@code LOAD_KEYS}. The session reads with the response timeout,
   * sized for {@code LOAD_KEYS}, so it is closed from another thread once the answer takes longer
   * than the request timeout.
   *
   * @throws EnclaveUnavailableException (transient) when the answer did not come in time
   */
  private <T> T request(
      final ProvisioningSession session,
      final String name,
      final ScheduledExecutorService watchdogs,
      final Supplier<T> request) {
    final AtomicBoolean waiting = new AtomicBoolean(true);
    final ScheduledFuture<?> watchdog =
        watchdogs.schedule(
            () -> {
              if (waiting.compareAndSet(true, false)) {
                session.close();
              }
            },
            requestTimeout.toNanos(),
            TimeUnit.NANOSECONDS);
    try {
      final T answer = request.get();
      if (waiting.compareAndSet(true, false)) {
        return answer;
      }
      // the watchdog won the race and closed the session after the answer came in
    } catch (final EnclaveUnavailableException e) {
      if (waiting.get()) {
        throw e;
      }
      // the watchdog closed the session: the enclave was slow, the connection did not drop
    } finally {
      watchdog.cancel(false);
    }
    throw new EnclaveUnavailableException(
        "The enclave did not answer " + name + " within " + requestTimeout.toMillis() + " ms");
  }

  /**
   * Fails unless the enclave after the reconnect is the one that installed the trust certificate: a
   * restarted one holds neither the trust certificate nor the data key. Transient, as provisioning
   * the new instance can work.
   */
  private static void checkSameBoot(final Status installed, final Status now) {
    if (!now.trustInstalled() || !now.bootId().equals(installed.bootId())) {
      final String message =
          "The enclave restarted during provisioning (boot id "
              + installed.bootId()
              + " installed the trust certificate, "
              + now.bootId()
              + " answered the reconnect)";
      throw new EnclaveHostException(message, new EnclaveUnavailableException(message));
    }
  }

  /**
   * Fails unless the enclave after the reconnect presents the TLS key that its evidence bound: the
   * reconnect accepts any enclave key, and another endpoint could report the same boot id. Not
   * transient: retrying reaches the same endpoint.
   */
  private static void checkSameKey(
      final byte[] attestedPublicKey, final ProvisioningSession reconnected) {
    final boolean same =
        reconnected
            .enclavePublicKey()
            .map(key -> Arrays.equals(key, attestedPublicKey))
            .orElse(false);
    if (!same) {
      throw new EnclaveHostException(
          "The enclave answering the reconnect does not hold the TLS key of its attestation"
              + " document");
    }
  }

  /** Every key is in by now, so a failure here, or a late answer, only costs the count. */
  private OptionalLong keyCount(
      final ProvisioningSession session, final ScheduledExecutorService watchdogs) {
    try {
      return OptionalLong.of(request(session, "STATUS", watchdogs, session::status).keyCount());
    } catch (final EnclaveException | EnclaveUnavailableException e) {
      return OptionalLong.empty();
    }
  }

  private void checkCounts(final KeyLoadCounts counts, final int expected) {
    // the enclave opens every entry, also of keys it holds, so a wrong data key rejects them all;
    // an entry that opened (loaded or duplicate) shows that the data key is the bundle's
    if (counts.loaded() == 0 && counts.duplicates() == 0 && counts.rejected() > 0) {
      throw new EnclaveHostException(
          "The enclave loaded no key and rejected "
              + counts.rejected()
              + ": the data key most likely does not match this bundle ("
              + summary(counts, expected)
              + ")");
    }
    // the client checks that each answer's counts add up, so only rejections leave keys out
    if (counts.rejected() > 0) {
      throw new EnclaveHostException("Provisioning incomplete: " + summary(counts, expected));
    }
  }

  private String summary(final KeyLoadCounts counts, final int expected) {
    return counts.loaded()
        + " loaded, "
        + counts.duplicates()
        + " duplicates, "
        + counts.rejected()
        + " rejected of "
        + expected;
  }

  private void dumpReleaseBlob(final byte[] blob) {
    if (options.dumpReleaseBlob() == null) {
      return;
    }
    try {
      Files.write(options.dumpReleaseBlob(), blob);
    } catch (final IOException e) {
      throw new EnclaveHostException("Cannot write " + options.dumpReleaseBlob(), e);
    }
  }

  /**
   * Opens a provisioning session, retrying until the enclave answers or {@code deadline} (a {@link
   * System#nanoTime()}) passes. There is always one attempt, and none starts once the wait is over.
   */
  private Connected connect(final long deadline, final ScheduledExecutorService watchdogs) {
    EnclaveUnavailableException failure;
    // Once, and again while the wait has time left. Waiting cannot fix a permanent failure, such
    // as a missing vsock driver or a host name that does not resolve: that one is reported now.
    do {
      try {
        return open(deadline, watchdogs);
      } catch (final EnclaveUnavailableException e) {
        failure = e;
      }
    } while (!failure.isPermanent() && pauseBeforeRetry(deadline));
    throw failure;
  }

  /**
   * Sleeps until the next attempt is due, or the wait ends if that is sooner.
   *
   * @return whether the wait still has time left for another attempt. False once it is over, also
   *     when it ended during this sleep: no attempt starts after the wait, as in {@code status}
   */
  private static boolean pauseBeforeRetry(final long deadline) {
    final long remaining = deadline - System.nanoTime();
    if (remaining <= 0) {
      return false;
    }
    try {
      TimeUnit.NANOSECONDS.sleep(Math.min(remaining, TimeUnit.MILLISECONDS.toNanos(RETRY_MILLIS)));
    } catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new EnclaveHostException("Interrupted while waiting for the enclave", e);
    }
    return deadline - System.nanoTime() > 0;
  }

  /**
   * Opens a session and asks for its status, since a proxy in front may accept before the enclave
   * is up. The session reads with the response timeout, which can be far longer than the wait, so
   * the TLS handshake and this first status together get only what is left of the wait (or {@link
   * #MIN_STATUS_WAIT}, so that a zero wait still gets a fair try): the client ends a handshake that
   * takes longer, and the session is closed from another thread if the status does; the retry loop
   * then gives up or tries again.
   */
  private Connected open(final long deadline, final ScheduledExecutorService watchdogs) {
    final long start = System.nanoTime();
    final long bound =
        Math.min(Math.max(deadline - start, MIN_STATUS_WAIT.toNanos()), MAX_BOUND.toNanos());
    final ProvisioningSession session =
        client.openProvisioningSession(options.responseTimeout(), Duration.ofNanos(bound));
    final AtomicBoolean waiting = new AtomicBoolean(true);
    final ScheduledFuture<?> watchdog =
        watchdogs.schedule(
            () -> {
              if (waiting.compareAndSet(true, false)) {
                session.close();
              }
            },
            bound - (System.nanoTime() - start),
            TimeUnit.NANOSECONDS);
    try {
      final Status status = session.status();
      if (!waiting.compareAndSet(true, false)) {
        // the watchdog won the race and closed the session after the answer came in
        throw new EnclaveUnavailableException("late");
      }
      return new Connected(session, status);
    } catch (final EnclaveUnavailableException e) {
      session.close();
      if (waiting.get()) {
        throw e;
      }
      // the watchdog closed the session: the enclave was slow, the connection did not drop
      throw new EnclaveUnavailableException(
          "The enclave accepted the connection but did not answer STATUS within "
              + TimeUnit.NANOSECONDS.toMillis(bound)
              + " ms");
    } catch (final RuntimeException e) {
      session.close();
      throw e;
    } finally {
      watchdog.cancel(false);
    }
  }
}
