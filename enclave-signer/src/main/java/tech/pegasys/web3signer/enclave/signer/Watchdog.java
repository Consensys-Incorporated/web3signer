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

import tech.pegasys.web3signer.enclave.protocol.Protocol;

import java.time.Duration;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.IntConsumer;
import java.util.function.LongSupplier;

/**
 * Ends the signer, and so its enclave, when a request is stuck: a request that runs longer than
 * {@link Protocol#REQUEST_TIME_LIMIT}, or {@link Protocol#LOAD_KEYS_TIME_LIMIT} for {@code
 * LOAD_KEYS}, halts the process. The enclave unit then starts a new enclave, which Web3Signer
 * provisions again.
 *
 * <p>A request runs from the moment its frame has been read until its answer is ready; writing the
 * answer is not part of it, so a peer that does not read cannot end the signer.
 */
public final class Watchdog {
  static final int HALT_STATUS = 1;
  private static final long CHECK_INTERVAL_MILLIS = 1000;
  private static final long LOG_WAIT_MILLIS = 100;

  private final LongSupplier nanoTime;
  private final IntConsumer halt;
  private final Set<Slot> slots = ConcurrentHashMap.newKeySet();

  /**
   * @param nanoTime a monotonic clock in nanoseconds, as {@link System#nanoTime()}
   * @param halt ends the process with the given status, as {@link Runtime#halt(int)}
   */
  Watchdog(final LongSupplier nanoTime, final IntConsumer halt) {
    this.nanoTime = nanoTime;
    this.halt = halt;
  }

  /** A watchdog on the system clock that halts the JVM; not checking until {@link #start}. */
  public static Watchdog halting() {
    return new Watchdog(System::nanoTime, status -> Runtime.getRuntime().halt(status));
  }

  /** Checks every second, on a daemon thread of its own. */
  public void start() {
    Thread.ofPlatform().name("enclave-signer-watchdog").daemon(true).start(this::watch);
  }

  private void watch() {
    while (true) {
      check();
      try {
        Thread.sleep(CHECK_INTERVAL_MILLIS);
      } catch (final InterruptedException e) {
        Log.warn("watchdog interrupted");
        return;
      }
    }
  }

  /** Halts the process when a request runs longer than its limit. */
  void check() {
    final long now = nanoTime.getAsLong();
    for (final Slot slot : slots) {
      final Running running = slot.running;
      if (running != null && now - running.startNanos() > limit(running.opcode()).toNanos()) {
        warnBriefly(
            Protocol.opcodeName(running.opcode())
                + " has run for more than "
                + limit(running.opcode()).toSeconds()
                + " s: halting the signer");
        halt.accept(HALT_STATUS);
        return;
      }
    }
  }

  /**
   * Logs {@code message} from a thread of its own and waits for it at most {@link
   * #LOG_WAIT_MILLIS}: a thread blocked writing to {@code System.err} holds its lock, and the halt
   * must not wait on it.
   */
  private static void warnBriefly(final String message) {
    try {
      Thread.ofPlatform()
          .name("enclave-signer-watchdog-log")
          .daemon(true)
          .start(() -> Log.warn(message))
          .join(LOG_WAIT_MILLIS);
    } catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
    } catch (final RuntimeException | Error e) {
      // The halt follows regardless
    }
  }

  private static Duration limit(final int opcode) {
    return opcode == Protocol.LOAD_KEYS
        ? Protocol.LOAD_KEYS_TIME_LIMIT
        : Protocol.REQUEST_TIME_LIMIT;
  }

  /** The slot of a new connection; closing it removes it. */
  Slot register() {
    final Slot slot = new Slot();
    slots.add(slot);
    return slot;
  }

  private record Running(int opcode, long startNanos) {}

  /** Records the request that one connection is running, if any. */
  final class Slot implements AutoCloseable {
    private volatile Running running;

    void begin(final int opcode) {
      running = new Running(opcode, nanoTime.getAsLong());
    }

    void end() {
      running = null;
    }

    @Override
    public void close() {
      slots.remove(this);
    }
  }
}
