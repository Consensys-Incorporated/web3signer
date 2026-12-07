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

import tech.pegasys.web3signer.signing.SignerUnavailableException;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader.EnclaveSignerStatus;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader.LoadedSigners;

import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

import io.vertx.core.Context;
import io.vertx.core.Future;
import io.vertx.core.Handler;
import io.vertx.core.Promise;
import io.vertx.core.Vertx;
import io.vertx.core.WorkerExecutor;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.healthchecks.Status;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Asks the enclave signer for its status on every check: UP when it answers, holds keys and still
 * holds the key of every loaded signer. Checks that arrive while one is running share its result,
 * so a hung enclave occupies one thread.
 */
public class EnclaveSignerHealthCheck implements Handler<Promise<Status>> {
  private static final Logger LOG = LogManager.getLogger();

  /** Procedure timeout to register with: how long a health check request waits for an answer. */
  public static final long TIMEOUT_MILLIS = 5_000;

  private final BlsEnclaveBulkLoader enclave;
  private final WorkerExecutor executor;
  private final AtomicReference<Future<Status>> running = new AtomicReference<>();
  // only touched by the one probe that runs at a time
  private String lastFailure;

  public EnclaveSignerHealthCheck(
      final BlsEnclaveBulkLoader enclave, final WorkerExecutor executor) {
    this.enclave = enclave;
    this.executor = executor;
  }

  @Override
  public void handle(final Promise<Status> promise) {
    // a shared result arrives on the context of the check that started it
    final Context context = Vertx.currentContext();
    // tryComplete: the procedure timeout may have failed the promise already
    check().onSuccess(status -> context.runOnContext(ignored -> promise.tryComplete(status)));
  }

  private Future<Status> check() {
    final Promise<Status> next = Promise.promise();
    final Future<Status> current = running.compareAndExchange(null, next.future());
    if (current != null) {
      return current;
    }
    Future<Status> probing;
    try {
      probing =
          executor
              .executeBlocking(this::probe, false)
              .otherwise(
                  failure -> {
                    LOG.error("Enclave signer health check failed", failure);
                    return down();
                  });
    } catch (final RuntimeException e) {
      // the executor is closed, at shutdown
      probing = Future.succeededFuture(down());
    }
    probing.onComplete(
        result -> {
          running.compareAndSet(next.future(), null);
          next.handle(result);
        });
    return next.future();
  }

  private Status probe() {
    final EnclaveSignerStatus status;
    try {
      status = enclave.status();
    } catch (final RuntimeException e) {
      // callers see a fixed message, so the cause goes to the log, once per change
      if (!Objects.equals(e.getMessage(), lastFailure)) {
        LOG.warn("Enclave signer health check is down: {}", e.getMessage());
      }
      lastFailure = e.getMessage();
      return down();
    }
    lastFailure = null;
    final JsonObject data =
        new JsonObject()
            .put("keys", status.keyCount())
            .put("boot-id", status.bootId())
            .put("loaded-signers", status.loadedSigners().name());
    return status.keyCount() > 0 && signs(status.loadedSigners())
        ? Status.OK(data)
        : Status.KO(data);
  }

  // added keys wait for a reload, but the loaded ones still sign
  private boolean signs(final LoadedSigners loadedSigners) {
    return loadedSigners == LoadedSigners.CURRENT || loadedSigners == LoadedSigners.KEYS_ADDED;
  }

  private Status down() {
    return Status.KO(new JsonObject().put("error", SignerUnavailableException.MESSAGE));
  }
}
