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

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

class LogTest {

  @Test
  void errorLogsTheClassesAndFramesOfTheErrorAndItsCausesButNoMessage() {
    final Exception native_ = new IllegalArgumentException("secret of the native call");
    final Exception error = new IllegalStateException("secret of the wrapper", native_);

    final String line = capture(() -> Log.error("sign failed", error));

    assertThat(line)
        .contains(" ERROR sign failed: java.lang.IllegalStateException\n")
        .contains("\n\tat " + LogTest.class.getName() + ".errorLogsTheClassesAndFrames")
        .contains("\nCaused by: java.lang.IllegalArgumentException\n")
        .doesNotContain("secret");
  }

  @Test
  void errorStopsAtACycleOfCauses() {
    final Exception first = new Exception();
    final Exception second = new Exception(first);
    first.initCause(second);

    final String line = capture(() -> Log.error("cycle", first));

    assertThat(line.split("Caused by", -1)).hasSizeBetween(2, 10);
  }

  private static String capture(final Runnable action) {
    final PrintStream original = System.err;
    final ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }
}
