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

import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.client.EnclaveUnavailableException;
import tech.pegasys.web3signer.enclave.host.KeyBundle;
import tech.pegasys.web3signer.enclave.host.KeyProvisioner;
import tech.pegasys.web3signer.enclave.host.KeyReleaseBroker;
import tech.pegasys.web3signer.enclave.protocol.Messages.Status;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.signing.ArtifactSignerProvider;
import tech.pegasys.web3signer.signing.SignerUnavailableException;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader.EnclaveSignerStatus;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader.LoadedSigners;
import tech.pegasys.web3signer.signing.config.EnclaveSignerParameters;
import tech.pegasys.web3signer.signing.config.EnclaveTlsContexts;
import tech.pegasys.web3signer.signing.config.PinnedEnclaveKey;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.RejectedExecutionException;
import javax.net.ssl.SSLContext;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Keeps the enclave signer provisioned with the key bundle and the signers in step with its keys.
 * Run at a fixed delay on one thread; each poll:
 *
 * <ol>
 *   <li>asks for {@code STATUS} on a monitoring connection of its own, which presents Web3Signer's
 *       client certificate, accepts any enclave key, carries nothing but this {@code STATUS} and is
 *       closed right after. Its answer is not trusted for anything that matters: a false one can at
 *       most start a provisioning, which checks the enclave's evidence before any key is released,
 *       or hold one back;
 *   <li>provisions the bundle when the enclave signer runs another boot than the one Web3Signer
 *       provisioned last (or none yet), holds no keys, or the bundle was replaced by {@link
 *       #provisionBundleFile()} and is not provisioned yet. On success it pins the enclave's TLS
 *       key, which provisioning checked against its evidence, for the signing connections, retires
 *       the pooled connections when that key changed, and loads the signers;
 *   <li>otherwise reloads the signers when they do not match the enclave signer's keys, for example
 *       when someone else added keys in the same boot, once the pinned status connection confirms
 *       what the monitor reported; or when the last reload failed.
 * </ol>
 *
 * <p>A failed provisioning never restarts anything. When the enclave signer cannot be reached it is
 * tried again at the next poll; when it, the key release or a check refuses, after a back-off of
 * {@link #FIRST_BACKOFF} that doubles up to {@link #MAX_BACKOFF}, so that a fixed key policy is
 * picked up without a restart. {@link #provisioning()} reports the outcome for the health check.
 */
public class EnclaveSignerSupervisor implements Runnable {
  private static final Logger LOG = LogManager.getLogger();

  /** Delay between two polls. */
  public static final Duration POLL_INTERVAL = Duration.ofSeconds(5);

  static final Duration FIRST_BACKOFF = Duration.ofSeconds(30);
  static final Duration MAX_BACKOFF = Duration.ofMinutes(5);
  // how long a provisioning retries while the enclave signer is not reachable, also for the
  // reconnect after the first trust certificate install
  private static final Duration CONNECT_WAIT = Duration.ofSeconds(10);

  /** Where provisioning stands. */
  public enum ProvisioningState {
    /** No provisioning has finished since Web3Signer started. */
    NOT_PROVISIONED,
    /** A provisioning is running. */
    PROVISIONING,
    /** The last provisioning succeeded. */
    PROVISIONED,
    /** The last provisioning failed; it is tried again at the next attempt. */
    FAILED
  }

  /**
   * Outcome of provisioning, for the health check.
   *
   * @param state where provisioning stands
   * @param lastError why the last provisioning failed; empty once one succeeds
   * @param nextAttempt when a failed provisioning is tried again, at the earliest
   */
  public record Provisioning(
      ProvisioningState state, Optional<String> lastError, Optional<Instant> nextAttempt) {}

  /** Asks the enclave signer for {@code STATUS} on a short-lived connection. */
  @FunctionalInterface
  interface Monitor {
    Status status();
  }

  /** Provisions a bundle; one call at a time. */
  @FunctionalInterface
  interface Provisioner {
    KeyProvisioner.Result provision(KeyBundle bundle);
  }

  private final EnclaveBundleSource source;
  private final Monitor monitor;
  private final Provisioner provisioner;
  private final PinnedEnclaveKey pinned;
  private final BlsEnclaveBulkLoader loader;
  private final List<ArtifactSignerProvider> providers;
  private final Clock clock;

  // guarded by this, so that one provisioning runs at a time
  private KeyBundle bundle;
  private boolean bundleProvisioned;
  private String provisionedBootId;
  private Instant retryAt = Instant.MIN;
  private Duration backoff = FIRST_BACKOFF;
  private String lastMonitorFailure;
  private boolean monitorRefused;
  private String lastPinnedStatusFailure;
  // whether the last reload of the signers failed, for example to register them for slashing
  // protection; it is tried again at the next poll
  private boolean reloadFailed;

  private volatile Provisioning provisioning =
      new Provisioning(ProvisioningState.NOT_PROVISIONED, Optional.empty(), Optional.empty());

  EnclaveSignerSupervisor(
      final EnclaveBundleSource source,
      final Monitor monitor,
      final Provisioner provisioner,
      final PinnedEnclaveKey pinned,
      final BlsEnclaveBulkLoader loader,
      final List<ArtifactSignerProvider> providers,
      final Clock clock) {
    this.source = source;
    this.bundle = source.read();
    this.monitor = monitor;
    this.provisioner = provisioner;
    this.pinned = pinned;
    this.loader = loader;
    this.providers = providers;
    this.clock = clock;
  }

  /**
   * A supervisor of the enclave signer at the parameters' address, which pins the provisioned
   * enclave key in {@code pinned} for {@code loader}'s signing connections, and reloads {@code
   * providers}.
   *
   * @throws IllegalArgumentException when the bundle file does not read, or the TLS keystore does
   *     not load
   */
  public static EnclaveSignerSupervisor create(
      final EnclaveSignerParameters parameters,
      final PinnedEnclaveKey pinned,
      final BlsEnclaveBulkLoader loader,
      final List<ArtifactSignerProvider> providers) {
    return create(parameters, pinned, loader, providers, Clock.systemUTC());
  }

  static EnclaveSignerSupervisor create(
      final EnclaveSignerParameters parameters,
      final PinnedEnclaveKey pinned,
      final BlsEnclaveBulkLoader loader,
      final List<ArtifactSignerProvider> providers,
      final Clock clock) {
    final EnclaveBundleSource source = EnclaveBundleSource.of(parameters);
    return new EnclaveSignerSupervisor(
        source,
        monitor(parameters),
        provisioner(parameters, source),
        pinned,
        loader,
        providers,
        clock);
  }

  /**
   * {@code STATUS} on a new connection that presents the client certificate, accepts any enclave
   * key and is closed right after.
   */
  static Monitor monitor(final EnclaveSignerParameters parameters) {
    final EnclaveAddress address = EnclaveAddress.parseConnect(parameters.getAddress());
    final SSLContext tls = anyEnclaveKey(parameters);
    final EnclaveClient.Options options = options(parameters);
    return () -> {
      try (EnclaveClient client = EnclaveClient.create(address, tls, options)) {
        return client.status();
      }
    };
  }

  /** {@link KeyProvisioner} on a new connection, with a new broker, both closed right after. */
  static Provisioner provisioner(
      final EnclaveSignerParameters parameters, final EnclaveBundleSource source) {
    final EnclaveAddress address = EnclaveAddress.parseConnect(parameters.getAddress());
    final SSLContext tls = anyEnclaveKey(parameters);
    final EnclaveClient.Options options = options(parameters);
    return keyBundle -> {
      final KeyProvisioner.Options provisioning =
          new KeyProvisioner.Options(
              CONNECT_WAIT,
              EnclaveClient.DEFAULT_PROVISIONING_TIMEOUT,
              source.verifyKeyPolicy(keyBundle),
              null);
      try (KeyReleaseBroker broker = source.broker(keyBundle);
          EnclaveClient client = EnclaveClient.create(address, tls, options)) {
        return new KeyProvisioner(broker, client, provisioning).provision(keyBundle);
      }
    };
  }

  // any enclave key: provisioning checks it against the evidence, and monitoring never signs
  private static SSLContext anyEnclaveKey(final EnclaveSignerParameters parameters) {
    return EnclaveTlsContexts.provisioner(
        parameters.getTlsKeyStoreFile(), parameters.getTlsKeyStorePasswordFile());
  }

  private static EnclaveClient.Options options(final EnclaveSignerParameters parameters) {
    return new EnclaveClient.Options(1, Duration.ofMillis(parameters.getRequestTimeoutMillis()));
  }

  /** The outcome of provisioning so far. */
  public Provisioning provisioning() {
    return provisioning;
  }

  @Override
  public synchronized void run() {
    try {
      poll();
    } catch (final RuntimeException e) {
      // a scheduled task that throws is never run again
      LOG.error("Unable to supervise the enclave signer", e);
    }
  }

  /**
   * Reads the bundle file again and provisions it now, whatever the back-off: additive, so that
   * keys added to the bundle are loaded and the others count as duplicates. The caller reloads the
   * signers afterwards. On failure the polls keep trying to provision the new bundle.
   *
   * @throws IllegalArgumentException when the bundle file does not read; the bundle provisioned so
   *     far stays
   * @throws IllegalStateException when provisioning fails
   */
  public synchronized void provisionBundleFile() {
    bundle = source.read();
    bundleProvisioned = false;
    LOG.info("Provisioning the enclave signer with {} keys of the reread bundle", keyCount());
    if (!provision()) {
      throw new IllegalStateException(
          "Unable to provision the enclave signer: " + provisioning.lastError().orElse(""));
    }
  }

  private void poll() {
    if (monitorRefused && clock.instant().isBefore(retryAt)) {
      // the enclave signer refused the monitor; asking again before the back-off ends repeats it
      return;
    }
    final Status status;
    try {
      status = monitor.status();
    } catch (final RuntimeException e) {
      if (!isConnectionFailure(e)) {
        lastMonitorFailure = null;
        monitorRefused = true;
        failed(e, "Querying the enclave signer status");
        return;
      }
      // the health check reports the outage; logged once per change
      final String reason = SignerUnavailableException.messageWithRootCause(e);
      if (!Objects.equals(reason, lastMonitorFailure)) {
        LOG.warn("Enclave signer status unavailable: {}", reason);
      }
      lastMonitorFailure = reason;
      return;
    }
    lastMonitorFailure = null;
    monitorRefused = false;
    if (needsProvisioning(status)) {
      if (clock.instant().isBefore(retryAt)) {
        return;
      }
      LOG.info(
          "Provisioning the enclave signer (boot {}, {} keys) with {} keys of the bundle",
          status.bootId(),
          status.keyCount(),
          keyCount());
      if (provision()) {
        reloadSigners();
      }
      return;
    }
    if (provisioning.state() == ProvisioningState.FAILED) {
      retryAt = Instant.MIN;
      backoff = FIRST_BACKOFF;
      provisioning =
          new Provisioning(ProvisioningState.PROVISIONED, Optional.empty(), Optional.empty());
      LOG.info("The enclave signer (boot {}) is provisioned again", status.bootId());
    }
    final Optional<EnclaveSignerStatus> outOfStep = signersOutOfStep(status);
    if (outOfStep.isPresent()) {
      LOG.info(
          "Reloading signers: enclave signer holds {} keys, loaded signers {}",
          outOfStep.get().keyCount(),
          outOfStep.get().loadedSigners());
      reloadSigners();
    } else if (reloadFailed) {
      LOG.info("Reloading signers: the last reload failed");
      reloadSigners();
    }
  }

  /**
   * The provisioned enclave signer's status when the signers do not match its keys. The monitor's
   * {@code STATUS} accepts any enclave key, so when it reports a change, the pinned status
   * connection confirms it before every key source is reloaded.
   */
  private Optional<EnclaveSignerStatus> signersOutOfStep(final Status status) {
    if (loader.compareWith(status.bootId(), status.keyCount()) == LoadedSigners.CURRENT) {
      return Optional.empty();
    }
    final EnclaveSignerStatus confirmed;
    try {
      confirmed = loader.status();
    } catch (final RuntimeException e) {
      // logged once per change
      final String reason = e.getMessage();
      if (!Objects.equals(reason, lastPinnedStatusFailure)) {
        LOG.warn(
            "Not reloading signers: the provisioned enclave signer did not confirm: {}", reason);
      }
      lastPinnedStatusFailure = reason;
      return Optional.empty();
    }
    lastPinnedStatusFailure = null;
    return confirmed.loadedSigners() == LoadedSigners.CURRENT
        ? Optional.empty()
        : Optional.of(confirmed);
  }

  private boolean needsProvisioning(final Status status) {
    return !bundleProvisioned
        || !status.bootId().equals(provisionedBootId)
        || status.keyCount() == 0;
  }

  private int keyCount() {
    return bundle.keys().size();
  }

  /** Provisions the bundle; returns whether it succeeded. */
  private boolean provision() {
    final Provisioning before = provisioning;
    provisioning =
        new Provisioning(ProvisioningState.PROVISIONING, before.lastError(), Optional.empty());
    final KeyProvisioner.Result result;
    try {
      result = provisioner.provision(bundle);
    } catch (final RuntimeException e) {
      failed(e, "Provisioning the enclave signer");
      return false;
    }
    final Optional<byte[]> previousKey = pinned.get();
    pinned.pin(result.enclavePublicKey());
    if (previousKey.isPresent() && !Arrays.equals(previousKey.get(), result.enclavePublicKey())) {
      // behind TCP forwarding, pooled connections may still lead to the enclave pinned before
      loader.retireConnections();
    }
    provisionedBootId = result.bootId();
    bundleProvisioned = true;
    retryAt = Instant.MIN;
    backoff = FIRST_BACKOFF;
    provisioning =
        new Provisioning(ProvisioningState.PROVISIONED, Optional.empty(), Optional.empty());
    LOG.info(
        "Provisioned the enclave signer (boot {}): {} loaded, {} duplicates of {}; it holds {}"
            + " keys",
        result.bootId(),
        result.counts().loaded(),
        result.counts().duplicates(),
        keyCount(),
        result.enclaveKeyCount().isPresent() ? result.enclaveKeyCount().getAsLong() : "unknown");
    return true;
  }

  private void failed(final RuntimeException e, final String action) {
    final Instant now = clock.instant();
    final String reason = SignerUnavailableException.messageWithRootCause(e);
    final Instant nextAttempt;
    if (isConnectionFailure(e)) {
      // the enclave signer may just be starting: the next poll tries again
      retryAt = now;
      nextAttempt = now.plus(POLL_INTERVAL);
      LOG.warn("{} failed, trying again at the next poll: {}", action, reason);
    } else {
      retryAt = now.plus(backoff);
      nextAttempt = retryAt;
      LOG.error("{} was refused, trying again in {} s: {}", action, backoff.toSeconds(), reason);
      final Duration doubled = backoff.multipliedBy(2);
      backoff = doubled.compareTo(MAX_BACKOFF) < 0 ? doubled : MAX_BACKOFF;
    }
    provisioning =
        new Provisioning(ProvisioningState.FAILED, Optional.of(reason), Optional.of(nextAttempt));
  }

  /**
   * Whether the enclave signer could not be reached, which waiting may fix, rather than refused:
   * the enclave, the key release or a check of its evidence said no, which waiting does not fix
   * unless someone changes something.
   */
  private static boolean isConnectionFailure(final Throwable failure) {
    for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
      if (cause instanceof EnclaveUnavailableException unavailable) {
        return !unavailable.isPermanent();
      }
    }
    return false;
  }

  /** Reloads every provider; a failure is tried again at the next poll. */
  private void reloadSigners() {
    boolean failed = false;
    for (final ArtifactSignerProvider provider : providers) {
      try {
        provider.load().get();
      } catch (final InterruptedException e) {
        Thread.currentThread().interrupt();
        return;
      } catch (final RejectedExecutionException e) {
        // the provider is closed, at shutdown
        return;
      } catch (final ExecutionException | RuntimeException e) {
        LOG.error("Unable to reload signers for the enclave signer", e);
        failed = true;
      }
    }
    reloadFailed = failed;
  }
}
