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
package tech.pegasys.web3signer.enclave.transport;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

class DeadlineTest {

  @Test
  void aCallThatFinishesInTimeIsNeverEnded() throws InterruptedException {
    final AtomicInteger expired = new AtomicInteger();
    final Deadline deadline = Deadline.start(Duration.ofMillis(100), expired::incrementAndGet);
    assertThat(deadline.finish()).isTrue();
    Thread.sleep(300);
    assertThat(expired).hasValue(0);
  }

  @Test
  void aCallThatOverrunsIsEndedOnceAndToldSo() throws InterruptedException {
    final CountDownLatch expired = new CountDownLatch(1);
    final Deadline deadline = Deadline.start(Duration.ofMillis(10), expired::countDown);
    assertThat(expired.await(5, TimeUnit.SECONDS)).isTrue();
    assertThat(deadline.finish()).isFalse();
  }

  @Test
  void onlyTheFirstFinishSaysTheCallWasInTime() {
    final Deadline deadline = Deadline.start(Duration.ofMinutes(1), () -> {});
    assertThat(deadline.finish()).isTrue();
    assertThat(deadline.finish()).isFalse();
  }

  @Test
  void aDeadlineThatIsRunningWhenTheCallFinishesWins() throws InterruptedException {
    final CountDownLatch running = new CountDownLatch(1);
    final CountDownLatch release = new CountDownLatch(1);
    final Deadline deadline =
        Deadline.start(
            Duration.ZERO,
            () -> {
              running.countDown();
              try {
                release.await(5, TimeUnit.SECONDS);
              } catch (final InterruptedException e) {
                Thread.currentThread().interrupt();
              }
            });
    assertThat(running.await(5, TimeUnit.SECONDS)).isTrue();
    // cancel() would succeed here; finish() must still report the overrun
    assertThat(deadline.finish()).isFalse();
    release.countDown();
  }
}
