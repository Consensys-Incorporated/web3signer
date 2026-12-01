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

import java.time.Instant;

/**
 * Timestamped lines on {@code System.err}. Callers log counts and error classes only, never a
 * payload, a key or a data key.
 */
public final class Log {
  private static final int MAX_CAUSES = 8;

  private Log() {}

  public static void info(final String message) {
    System.err.println(Instant.now() + " INFO " + message);
  }

  public static void warn(final String message) {
    System.err.println(Instant.now() + " WARN " + message);
  }

  /**
   * Logs the class and the stack frames of {@code error} and of its causes, but not their messages:
   * messages of crypto exceptions can carry data, classes and frames cannot. The line is written in
   * one call so that the lines of two threads do not mix.
   */
  public static void error(final String message, final Throwable error) {
    final StringBuilder line = new StringBuilder();
    line.append(Instant.now()).append(" ERROR ").append(message);
    Throwable current = error;
    for (int depth = 0; current != null && depth < MAX_CAUSES; depth++) {
      line.append(depth == 0 ? ": " : "\nCaused by: ").append(current.getClass().getName());
      for (final StackTraceElement frame : current.getStackTrace()) {
        line.append("\n\tat ").append(frame);
      }
      current = current.getCause();
    }
    System.err.println(line);
  }
}
