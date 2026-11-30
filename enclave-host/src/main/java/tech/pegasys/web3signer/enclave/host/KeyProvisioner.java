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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

/**
 * Loads a bundle into a running enclave signer: get the enclave's evidence, have the broker release
 * the data key to the release key the evidence binds, unwrap it there, load the sealed keys.
 * Additive; never retried once the enclave answers.
 */
public final class KeyProvisioner {
  private static final long RETRY_MILLIS = 1000;

  // KMS checks no nonce, and each GET_EVIDENCE binds a new release key, so a replay gains nothing
  private static final byte[] NO_NONCE = new byte[0];

  /**
   * Provisioning options.
   *
   * @param connectWait how long to retry while the enclave is not reachable
   * @param responseTimeout how long each provisioning response may take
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
   * @param bundleKeys number of keys in the bundle
   * @param enclaveKeyCount keys held by the enclave afterwards
   */
  public record Result(KeyLoadCounts counts, int bundleKeys, long enclaveKeyCount) {}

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

  public KeyProvisioner(
      final KeyReleaseBroker broker, final EnclaveClient client, final Options options) {
    this.broker = broker;
    this.client = client;
    this.options = options;
  }

  /**
   * Provisions {@code bundle}.
   *
   * @throws IllegalArgumentException when the bundle, the enclave's platform or its evidence is not
   *     for this broker
   * @throws EnclaveHostException when the enclave cannot be reached, refuses a step, or does not
   *     load every key
   */
  public Result provision(final KeyBundle bundle) {
    if (bundle.keys().isEmpty()) {
      throw new EnclaveHostException("The key bundle contains no keys; nothing to provision");
    }
    broker.checkProvider(bundle.dek());
    try (Connected connected = connect()) {
      final ProvisioningSession session = connected.session();
      broker.checkPlatform(connected.status().platform());
      if (options.verifyKeyPolicy()) {
        broker.assertEvidenceRequired(bundle.dek());
      }
      final Evidence evidence = session.evidence(NO_NONCE);
      final byte[] blob = broker.release(bundle.dek(), evidence);
      dumpReleaseBlob(blob);
      session.unwrapDek(Protocol.BLOB_FORMAT_CMS, blob);
      final KeyLoadCounts counts = session.loadKeys(bundle.keys());
      checkCounts(counts, bundle.keys().size());
      return new Result(counts, bundle.keys().size(), session.status().keyCount());
    } catch (final PartialLoadException e) {
      throw new EnclaveHostException("Provisioning incomplete: " + e.getMessage(), e);
    } catch (final EnclaveException e) {
      throw new EnclaveHostException(e.getMessage(), e);
    } catch (final EnclaveUnavailableException e) {
      throw new EnclaveHostException("Enclave connection failed: " + e.getMessage(), e);
    }
  }

  private void checkCounts(final KeyLoadCounts counts, final int expected) {
    if (counts.rejected() == expected) {
      throw new EnclaveHostException(
          "The enclave rejected every entry: the data key does not match this bundle ("
              + summary(counts, expected)
              + ")");
    }
    if (counts.rejected() > 0 || counts.loaded() + counts.duplicates() != expected) {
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

  /** Opens a provisioning session, retrying until the enclave answers or the wait expires. */
  private Connected connect() {
    final long deadline = System.nanoTime() + options.connectWait().toNanos();
    while (true) {
      try {
        return open();
      } catch (final EnclaveUnavailableException e) {
        final long remaining = deadline - System.nanoTime();
        if (remaining <= 0) {
          throw e;
        }
        try {
          TimeUnit.NANOSECONDS.sleep(
              Math.min(remaining, TimeUnit.MILLISECONDS.toNanos(RETRY_MILLIS)));
        } catch (final InterruptedException ie) {
          Thread.currentThread().interrupt();
          throw new EnclaveHostException("Interrupted while waiting for the enclave", ie);
        }
      }
    }
  }

  /**
   * Opens a session and asks for its status, since a proxy in front may accept before the enclave
   * is up.
   */
  private Connected open() {
    final ProvisioningSession session = client.openProvisioningSession(options.responseTimeout());
    try {
      return new Connected(session, session.status());
    } catch (final RuntimeException e) {
      session.close();
      throw e;
    }
  }
}
