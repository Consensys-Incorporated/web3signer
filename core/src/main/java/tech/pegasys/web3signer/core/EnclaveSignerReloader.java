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

import tech.pegasys.web3signer.signing.ArtifactSignerProvider;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader.EnclaveSignerStatus;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader.LoadedSigners;

import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.RejectedExecutionException;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Polls the enclave signer and reloads the signers when they no longer match its keys: after a
 * restart, when keys were added, or when no load has succeeded yet. Run at a fixed delay.
 */
public class EnclaveSignerReloader implements Runnable {
  private static final Logger LOG = LogManager.getLogger();

  /** Delay between two polls. */
  public static final long POLL_INTERVAL_MILLIS = 5_000;

  private final BlsEnclaveBulkLoader enclave;
  private final List<ArtifactSignerProvider> providers;
  // only touched by the one poll that runs at a time
  private EnclaveSignerStatus previous;

  public EnclaveSignerReloader(
      final BlsEnclaveBulkLoader enclave, final List<ArtifactSignerProvider> providers) {
    this.enclave = enclave;
    this.providers = providers;
  }

  @Override
  public void run() {
    final EnclaveSignerStatus status;
    try {
      status = enclave.status();
    } catch (final RuntimeException e) {
      // the health check logs the outage
      previous = null;
      return;
    }
    final EnclaveSignerStatus last = previous;
    previous = status;
    if (status.loadedSigners() == LoadedSigners.CURRENT || status.keyCount() == 0) {
      return;
    }
    // provisioning adds keys in batches, so load once the count holds for two polls
    if (last == null
        || !last.bootId().equals(status.bootId())
        || last.keyCount() != status.keyCount()) {
      return;
    }
    LOG.info(
        "Reloading signers: enclave signer holds {} keys, loaded signers {}",
        status.keyCount(),
        status.loadedSigners());
    reload();
  }

  private void reload() {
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
        // a scheduled task that throws is never run again
        LOG.error("Unable to reload signers for the enclave signer", e);
      }
    }
  }
}
