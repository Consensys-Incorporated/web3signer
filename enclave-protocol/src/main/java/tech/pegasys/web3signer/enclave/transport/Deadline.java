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

import java.time.Duration;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Ends a blocking call that overruns its time, typically by closing its connection from another
 * thread, which wakes the call. The end of the call ({@link #finish()}) and the deadline each try
 * to settle it, and only one can: the deadline acts only if it settles first, and {@link #finish()}
 * tells the caller which one did. {@link ScheduledFuture#cancel} is no witness, since it succeeds
 * on a deadline that is running.
 */
public final class Deadline {
  /**
   * One daemon thread for every deadline, so that deadlines hold whatever else the common pool is
   * busy with; it stops when idle. Cancelled deadlines leave the queue at once, so that they do not
   * keep their connections reachable until their time has passed.
   */
  private static final ScheduledThreadPoolExecutor TIMER = timer();

  private final AtomicBoolean settled;
  private final ScheduledFuture<?> expiry;

  private Deadline(final AtomicBoolean settled, final ScheduledFuture<?> expiry) {
    this.settled = settled;
    this.expiry = expiry;
  }

  /** Runs {@code onExpiry} after {@code timeout}, unless {@link #finish()} comes first. */
  public static Deadline start(final Duration timeout, final Runnable onExpiry) {
    final AtomicBoolean settled = new AtomicBoolean();
    final ScheduledFuture<?> expiry =
        TIMER.schedule(
            () -> {
              if (settled.compareAndSet(false, true)) {
                onExpiry.run();
              }
            },
            timeout.toNanos(),
            TimeUnit.NANOSECONDS);
    return new Deadline(settled, expiry);
  }

  /**
   * Ends the deadline. Only the first call says anything; a later one returns false.
   *
   * @return whether the call finished in time; false when the deadline has run, or is running,
   *     {@code onExpiry}
   */
  public boolean finish() {
    final boolean inTime = settled.compareAndSet(false, true);
    expiry.cancel(false);
    return inTime;
  }

  private static ScheduledThreadPoolExecutor timer() {
    final ScheduledThreadPoolExecutor executor =
        new ScheduledThreadPoolExecutor(
            1,
            runnable ->
                Thread.ofPlatform().name("enclave-deadline").daemon(true).unstarted(runnable));
    executor.setRemoveOnCancelPolicy(true);
    executor.setKeepAliveTime(1, TimeUnit.MINUTES);
    executor.allowCoreThreadTimeOut(true);
    return executor;
  }
}
