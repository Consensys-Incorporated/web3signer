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

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import tech.pegasys.web3signer.TrackingLogAppender;
import tech.pegasys.web3signer.core.EnclaveSignerSupervisor.Provisioning;
import tech.pegasys.web3signer.core.EnclaveSignerSupervisor.ProvisioningState;
import tech.pegasys.web3signer.signing.FakeEnclaveSigner;
import tech.pegasys.web3signer.signing.SignerUnavailableException;
import tech.pegasys.web3signer.signing.TestEnclaveSignerParameters;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader.EnclaveSignerStatus;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader.LoadedSigners;

import java.io.IOException;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import io.vertx.core.Promise;
import io.vertx.core.Vertx;
import io.vertx.core.WorkerExecutor;
import io.vertx.ext.healthchecks.Status;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class EnclaveSignerHealthCheckTest {
  private static final Provisioning PROVISIONED =
      new Provisioning(ProvisioningState.PROVISIONED, Optional.empty(), Optional.empty());

  private final Vertx vertx = Vertx.vertx();
  private final WorkerExecutor executor =
      vertx.createSharedWorkerExecutor("enclave-signer-health-check", 1);

  @AfterEach
  void tearDown() throws Exception {
    vertx.close().await(5, TimeUnit.SECONDS);
  }

  @Test
  void upWithKeysAndBootIdWhileTheEnclaveAnswersThenDownOnceItIsStopped() throws Exception {
    final FakeEnclaveSigner enclave = new FakeEnclaveSigner();
    try (BlsEnclaveBulkLoader loader =
        new BlsEnclaveBulkLoader(
            new TestEnclaveSignerParameters(enclave.address().toString()),
            FakeEnclaveSigner.pinnedKey())) {
      enclave.load(FakeEnclaveSigner.randomKeys(2));
      loader.load();
      final EnclaveSignerHealthCheck check =
          new EnclaveSignerHealthCheck(loader, () -> PROVISIONED, executor);

      final Status up = run(check);
      assertThat(up.isOk()).isTrue();
      assertThat(up.getData().getLong("keys")).isEqualTo(2);
      assertThat(up.getData().getString("boot-id")).isEqualTo(enclave.bootId());
      assertThat(up.getData().getString("loaded-signers")).isEqualTo("CURRENT");

      enclave.close();

      final Status down = run(check);
      assertThat(down.isOk()).isFalse();
      // the cause is logged, not shown to callers
      assertThat(down.getData().getString("error")).isEqualTo("Signer unavailable");
    } finally {
      enclave.close();
    }
  }

  @Test
  void downWhileTheEnclaveHoldsNoKeys() throws Exception {
    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        BlsEnclaveBulkLoader loader =
            new BlsEnclaveBulkLoader(
                new TestEnclaveSignerParameters(enclave.address().toString()),
                FakeEnclaveSigner.pinnedKey())) {
      final Status status = run(new EnclaveSignerHealthCheck(loader, () -> PROVISIONED, executor));

      assertThat(status.isOk()).isFalse();
      assertThat(status.getData().getLong("keys")).isZero();
    }
  }

  @ParameterizedTest
  @CsvSource({"CURRENT,true", "KEYS_ADDED,true", "RESTARTED,false", "NOT_LOADED,false"})
  void upOnlyWhileTheLoadedSignersStillSign(final LoadedSigners loadedSigners, final boolean up)
      throws Exception {
    final BlsEnclaveBulkLoader loader = mock(BlsEnclaveBulkLoader.class);
    when(loader.status()).thenReturn(new EnclaveSignerStatus(3, "00", loadedSigners));

    final Status status = run(new EnclaveSignerHealthCheck(loader, () -> PROVISIONED, executor));

    assertThat(status.isOk()).isEqualTo(up);
    assertThat(status.getData().getString("loaded-signers")).isEqualTo(loadedSigners.name());
  }

  @Test
  void downWithTheReasonAndNextAttemptWhileProvisioningFailedThoughTheEnclaveStillSigns()
      throws Exception {
    final BlsEnclaveBulkLoader loader = mock(BlsEnclaveBulkLoader.class);
    when(loader.status()).thenReturn(new EnclaveSignerStatus(3, "00", LoadedSigners.CURRENT));
    final Instant nextAttempt = Instant.parse("2026-12-11T10:00:30Z");
    final Provisioning failed =
        new Provisioning(
            ProvisioningState.FAILED, Optional.of("KMS refused"), Optional.of(nextAttempt));

    final Status status = run(new EnclaveSignerHealthCheck(loader, () -> failed, executor));

    assertThat(status.isOk()).isFalse();
    assertThat(status.getData().getString("provisioning")).isEqualTo("FAILED");
    assertThat(status.getData().getString("last-error")).isEqualTo("KMS refused");
    assertThat(status.getData().getString("next-attempt")).isEqualTo("2026-12-11T10:00:30Z");
    assertThat(status.getData().getLong("keys")).isEqualTo(3);
  }

  @ParameterizedTest
  @CsvSource({"NOT_PROVISIONED", "PROVISIONING"})
  void downUntilProvisioned(final ProvisioningState state) throws Exception {
    final BlsEnclaveBulkLoader loader = mock(BlsEnclaveBulkLoader.class);
    when(loader.status()).thenReturn(new EnclaveSignerStatus(3, "00", LoadedSigners.CURRENT));

    final Status status =
        run(
            new EnclaveSignerHealthCheck(
                loader,
                () -> new Provisioning(state, Optional.empty(), Optional.empty()),
                executor));

    assertThat(status.isOk()).isFalse();
    assertThat(status.getData().getString("provisioning")).isEqualTo(state.name());
    assertThat(status.getData().containsKey("last-error")).isFalse();
  }

  @Test
  void anUnreachableEnclaveStillReportsTheProvisioningOutcome() throws Exception {
    final BlsEnclaveBulkLoader loader = mock(BlsEnclaveBulkLoader.class);
    when(loader.status())
        .thenThrow(new SignerUnavailableException(new IOException("Connection refused")));
    final Provisioning failed =
        new Provisioning(
            ProvisioningState.FAILED,
            Optional.of("Enclave connection failed"),
            Optional.of(Instant.EPOCH));

    final Status status = run(new EnclaveSignerHealthCheck(loader, () -> failed, executor));

    assertThat(status.isOk()).isFalse();
    assertThat(status.getData().getString("error")).isEqualTo("Signer unavailable");
    assertThat(status.getData().getString("provisioning")).isEqualTo("FAILED");
    assertThat(status.getData().getString("last-error")).isEqualTo("Enclave connection failed");
  }

  @Test
  void downWhenTheProbeThrowsThenAnswersTheNextCheck() throws Exception {
    final BlsEnclaveBulkLoader loader = mock(BlsEnclaveBulkLoader.class);
    when(loader.status())
        .thenThrow(new ExceptionInInitializerError("probe failed"))
        .thenReturn(new EnclaveSignerStatus(3, "00", LoadedSigners.CURRENT));
    final EnclaveSignerHealthCheck check =
        new EnclaveSignerHealthCheck(loader, () -> PROVISIONED, executor);

    final Status failed = run(check);
    assertThat(failed.isOk()).isFalse();
    assertThat(failed.getData().getString("error")).isEqualTo("Signer unavailable");

    final Status next = run(check);
    assertThat(next.isOk()).isTrue();
    assertThat(next.getData().getLong("keys")).isEqualTo(3);
  }

  @Test
  void downOnceTheExecutorIsClosed() throws Exception {
    executor.close().await(5, TimeUnit.SECONDS);
    final Status status =
        run(
            new EnclaveSignerHealthCheck(
                mock(BlsEnclaveBulkLoader.class), () -> PROVISIONED, executor));

    assertThat(status.isOk()).isFalse();
    assertThat(status.getData().getString("error")).isEqualTo("Signer unavailable");
  }

  @Test
  void checksThatArriveWhileOneIsRunningShareItsResult() throws Exception {
    final CountDownLatch probing = new CountDownLatch(1);
    final CountDownLatch release = new CountDownLatch(1);
    final BlsEnclaveBulkLoader loader = mock(BlsEnclaveBulkLoader.class);
    when(loader.status())
        .thenAnswer(
            invocation -> {
              probing.countDown();
              release.await();
              return new EnclaveSignerStatus(3, "00", LoadedSigners.CURRENT);
            });
    final EnclaveSignerHealthCheck check =
        new EnclaveSignerHealthCheck(loader, () -> PROVISIONED, executor);

    final CompletableFuture<Status> first = start(check);
    assertThat(probing.await(5, TimeUnit.SECONDS)).isTrue();
    final CompletableFuture<Status> second = start(check);
    assertThat(first.isDone()).isFalse();
    assertThat(second.isDone()).isFalse();
    release.countDown();

    assertThat(first.get(5, TimeUnit.SECONDS).isOk()).isTrue();
    assertThat(second.get(5, TimeUnit.SECONDS).isOk()).isTrue();
    verify(loader, times(1)).status();

    // the shared result is not kept: the next check asks again
    assertThat(run(check).isOk()).isTrue();
    verify(loader, times(2)).status();
  }

  @Test
  void anAnswerAfterTheProcedureTimedOutIsIgnored() throws Exception {
    final CountDownLatch probing = new CountDownLatch(1);
    final CountDownLatch release = new CountDownLatch(1);
    final BlsEnclaveBulkLoader loader = mock(BlsEnclaveBulkLoader.class);
    when(loader.status())
        .thenAnswer(
            invocation -> {
              probing.countDown();
              release.await();
              return new EnclaveSignerStatus(3, "00", LoadedSigners.CURRENT);
            });
    final EnclaveSignerHealthCheck check =
        new EnclaveSignerHealthCheck(loader, () -> PROVISIONED, executor);
    final List<Throwable> uncaught = new CopyOnWriteArrayList<>();
    vertx.exceptionHandler(uncaught::add);

    final Promise<Status> timedOut = Promise.promise();
    vertx.runOnContext(ignored -> check.handle(timedOut));
    assertThat(probing.await(5, TimeUnit.SECONDS)).isTrue();
    // as the health check procedure does when its timeout fires
    timedOut.tryFail("Timeout");
    release.countDown();

    // answered after the late one was handed back on the same event loop
    assertThat(run(check).isOk()).isTrue();
    assertThat(uncaught).isEmpty();
  }

  @Test
  void theCauseIsLoggedOncePerChange() throws Exception {
    final BlsEnclaveBulkLoader loader = mock(BlsEnclaveBulkLoader.class);
    final SignerUnavailableException down =
        new SignerUnavailableException(new IOException("Connection refused"));
    when(loader.status())
        .thenThrow(down, down)
        .thenReturn(new EnclaveSignerStatus(3, "00", LoadedSigners.CURRENT))
        .thenThrow(down);
    final EnclaveSignerHealthCheck check =
        new EnclaveSignerHealthCheck(loader, () -> PROVISIONED, executor);

    final Logger logger = (Logger) LogManager.getLogger(EnclaveSignerHealthCheck.class);
    final Level level = logger.getLevel();
    final TrackingLogAppender appender = new TrackingLogAppender();
    appender.start();
    logger.addAppender(appender);
    // no log4j config in these tests, so the default level would drop warnings
    logger.setLevel(Level.WARN);
    try {
      for (int i = 0; i < 4; i++) {
        run(check);
      }
    } finally {
      logger.removeAppender(appender);
      logger.setLevel(level);
      appender.stop();
    }

    assertThat(appender.getLogMessagesReceived())
        .extracting(event -> event.getMessage().getFormattedMessage())
        .containsExactly(
            "Enclave signer health check is down: " + down.getMessage(),
            "Enclave signer health check is down: " + down.getMessage());
  }

  // on a Vert.x context, as the health check handler calls it
  private CompletableFuture<Status> start(final EnclaveSignerHealthCheck check) {
    final Promise<Status> promise = Promise.promise();
    vertx.runOnContext(ignored -> check.handle(promise));
    return promise.future().toCompletionStage().toCompletableFuture();
  }

  private Status run(final EnclaveSignerHealthCheck check) throws Exception {
    return start(check).get(5, TimeUnit.SECONDS);
  }
}
