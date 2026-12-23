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
import java.util.OptionalLong;
import java.util.concurrent.TimeUnit;

/**
 * Loads a bundle into a running enclave signer: get the enclave's evidence for a fresh nonce, have
 * the broker check that the evidence carries the nonce and binds the TLS key of this connection
 * (where the provider's evidence can carry them) and release the data key to the release key the
 * evidence binds, unwrap the data key there, hand over the trust certificate, load the sealed keys,
 * all on one connection. The first trust certificate an enclave installs makes that connection
 * trusted and closes every other one opened before it. One release per provisioning; additive;
 * never retried once the enclave answers.
 */
public final class KeyProvisioner {
  private static final Duration RETRY_PAUSE = Duration.ofSeconds(1);
  // an attempt with less of the wait left would only time out, and hide why the earlier ones failed
  private static final Duration MIN_ATTEMPT = Duration.ofMillis(250);
  // the shortest wait for the enclave, so that a zero wait still gets a fair try
  private static final Duration MIN_WAIT = Duration.ofSeconds(2);
  // the shortest and the longest handshake timeout the client takes
  private static final Duration MIN_BOUND = Duration.ofMillis(1);
  private static final Duration MAX_BOUND = Duration.ofMillis(Integer.MAX_VALUE);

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
   * @param connectWait how long to retry while the enclave is not reachable; at least 2 s
   * @param responseTimeout how long each {@code LOAD_KEYS} response may take; every other response
   *     gets at most {@link ProvisioningSession#REQUEST_TIMEOUT}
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
    this(broker, client, options, ProvisioningSession.REQUEST_TIMEOUT);
  }

  /**
   * With {@code requestTimeout} in place of {@link ProvisioningSession#REQUEST_TIMEOUT}, for tests.
   */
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
   *     its evidence does not carry this provisioning's nonce or bind this connection's TLS key
   *     (where the provider's evidence can carry them), it refuses a step (such as {@code
   *     TRUST_REJECTED}), speaks another protocol version, or does not load every key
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
    final long deadline =
        System.nanoTime() + Math.max(options.connectWait().toNanos(), MIN_WAIT.toNanos());
    try (Connected connected = connect(deadline)) {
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
      final Evidence evidence = session.evidence(nonce);
      final byte[] blob = broker.release(bundle.dek(), evidence, nonce, enclavePublicKey);
      dumpReleaseBlob(blob);
      session.unwrapDek(Protocol.BLOB_FORMAT_CMS, blob);
      session.loadTrust(bundle.trust());
      final KeyLoadCounts counts = session.loadKeys(bundle.keys());
      checkCounts(counts, bundle.keys().size());
      return new Result(counts, keyCount(session), enclavePublicKey, status.bootId());
    } catch (final PartialLoadException e) {
      throw new EnclaveHostException("Provisioning incomplete: " + e.getMessage(), e);
    } catch (final EnclaveException e) {
      throw new EnclaveHostException(e.getMessage(), e);
    } catch (final EnclaveUnavailableException e) {
      throw new EnclaveHostException("Enclave connection failed: " + e.getMessage(), e);
    } catch (final UnsupportedProtocolVersionException e) {
      throw new EnclaveHostException(e.getMessage(), e);
    }
  }

  /** Every key is in by now, so a failure here, or a late answer, only costs the count. */
  private OptionalLong keyCount(final ProvisioningSession session) {
    try {
      return OptionalLong.of(session.status().keyCount());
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
  private Connected connect(final long deadline) {
    EnclaveUnavailableException failure;
    // Once, and again while the wait has time left. Waiting cannot fix a permanent failure, such
    // as a missing vsock driver or a host name that does not resolve: that one is reported now.
    do {
      try {
        return open(deadline);
      } catch (final EnclaveUnavailableException e) {
        failure = e;
      }
    } while (!failure.isPermanent() && pauseBeforeRetry(deadline));
    throw failure;
  }

  /**
   * Sleeps until the next attempt is due: after the usual pause, or sooner so that the attempt
   * still gets {@link #MIN_ATTEMPT} of the wait.
   *
   * @return whether there is another attempt. False when less than {@link #MIN_ATTEMPT} of the wait
   *     is left, without sleeping
   */
  private static boolean pauseBeforeRetry(final long deadline) {
    final long pause =
        Math.min(RETRY_PAUSE.toNanos(), deadline - System.nanoTime() - MIN_ATTEMPT.toNanos());
    if (pause < 0) {
      return false;
    }
    try {
      TimeUnit.NANOSECONDS.sleep(pause);
    } catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new EnclaveHostException("Interrupted while waiting for the enclave", e);
    }
    return true;
  }

  /** What is left of the wait, as a timeout the client takes. */
  private static Duration remaining(final long deadline) {
    return Duration.ofNanos(
        Math.min(Math.max(deadline - System.nanoTime(), MIN_BOUND.toNanos()), MAX_BOUND.toNanos()));
  }

  /**
   * Opens a session and asks for its status, since a proxy in front may accept before the enclave
   * is up. The connect and the TLS handshake together get only what is left of the wait in place of
   * the client's longer limits, and so does this first status: the client ends a connect or
   * handshake that takes longer, and the session a status that does; the retry loop then gives up
   * or tries again.
   */
  private Connected open(final long deadline) {
    final ProvisioningSession session =
        client.openProvisioningSession(
            options.responseTimeout(), requestTimeout, remaining(deadline));
    try {
      return new Connected(session, session.status(remaining(deadline)));
    } catch (final RuntimeException e) {
      session.close();
      throw e;
    }
  }
}
