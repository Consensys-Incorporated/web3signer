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
package tech.pegasys.web3signer.enclave.signer;

import static org.assertj.core.api.Assertions.assertThat;

import tech.pegasys.web3signer.enclave.protocol.Protocol;

import java.io.OutputStream;
import java.io.PrintStream;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

class WatchdogTest {
  private final AtomicLong clock = new AtomicLong(42);
  private final List<Integer> halts = new ArrayList<>();
  private final Watchdog watchdog = new Watchdog(clock::get, halts::add);

  private void advance(final Duration duration) {
    clock.addAndGet(duration.toNanos());
  }

  @Test
  void aRequestPastThirtySecondsHalts() {
    try (Watchdog.Slot slot = watchdog.register()) {
      slot.begin(Protocol.SIGN_OBJECT_ROOT);
      advance(Duration.ofSeconds(30));
      watchdog.check();
      assertThat(halts).isEmpty();
      advance(Duration.ofMillis(1));
      watchdog.check();
      assertThat(halts).containsExactly(Watchdog.HALT_STATUS);
    }
  }

  @Test
  void aLongLoadKeysWithinFiveMinutesDoesNotHalt() {
    try (Watchdog.Slot slot = watchdog.register()) {
      slot.begin(Protocol.LOAD_KEYS);
      advance(Duration.ofSeconds(299));
      watchdog.check();
      assertThat(halts).isEmpty();
      advance(Duration.ofSeconds(2));
      watchdog.check();
      assertThat(halts).containsExactly(Watchdog.HALT_STATUS);
    }
  }

  @Test
  void anEndedRequestOrAClosedConnectionDoesNotHalt() {
    final Watchdog.Slot ended = watchdog.register();
    ended.begin(Protocol.STATUS);
    ended.end();
    final Watchdog.Slot closed = watchdog.register();
    closed.begin(Protocol.STATUS);
    closed.close();
    advance(Duration.ofHours(1));
    watchdog.check();
    assertThat(halts).isEmpty();
  }

  @Test
  void aBlockedStandardErrorDoesNotDelayTheHalt() throws InterruptedException {
    final CountDownLatch release = new CountDownLatch(1);
    final OutputStream blocking =
        new OutputStream() {
          @Override
          public void write(final int b) {
            try {
              release.await();
            } catch (final InterruptedException e) {
              Thread.currentThread().interrupt();
            }
          }
        };
    final CountDownLatch halted = new CountDownLatch(1);
    final Watchdog halting = new Watchdog(clock::get, status -> halted.countDown());
    final PrintStream err = System.err;
    System.setErr(new PrintStream(blocking, true));
    try (Watchdog.Slot slot = halting.register()) {
      slot.begin(Protocol.SIGN_OBJECT_ROOT);
      advance(Duration.ofMinutes(1));
      Thread.ofPlatform().daemon(true).start(halting::check);
      assertThat(halted.await(5, TimeUnit.SECONDS)).isTrue();
    } finally {
      release.countDown();
      System.setErr(err);
    }
  }
}
