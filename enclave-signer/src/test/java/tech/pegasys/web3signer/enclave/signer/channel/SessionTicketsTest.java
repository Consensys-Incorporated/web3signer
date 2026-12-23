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
package tech.pegasys.web3signer.enclave.signer.channel;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;

import org.junit.jupiter.api.Test;

/**
 * The JDK reads the session ticket setting once per JVM, at its first TLS use, and the test JVM has
 * used TLS already, so these tests start a JVM of their own.
 */
class SessionTicketsTest {
  private static final int REFUSED = 3;

  /**
   * Turns session tickets off, creates an enclave channel and checks it, as the signer's main does;
   * with {@code tls-first}, after a TLS use of the JVM.
   */
  public static final class NewJvm {
    public static void main(final String[] args) throws Exception {
      if (args.length > 0 && args[0].equals("tls-first")) {
        SSLContext.getDefault().createSSLEngine();
      }
      EnclaveChannel.turnOffSessionTickets();
      try {
        new EnclaveChannel(new SecureRandom(), new TrustCertificate()).requireNoResumedSessions();
      } catch (final IllegalStateException e) {
        System.out.println(e.getMessage());
        System.exit(REFUSED);
      }
      System.exit(0);
    }
  }

  private record Outcome(int exitCode, String output) {}

  private static Outcome runNewJvm(final String... args) throws Exception {
    final List<String> command = new ArrayList<>();
    command.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
    command.add("-cp");
    command.add(System.getProperty("java.class.path"));
    command.add(NewJvm.class.getName());
    command.addAll(List.of(args));
    // to a file, so that the timed wait below is what bounds the child
    final Path output = Files.createTempFile("session-tickets-jvm", ".log");
    try {
      final Process process =
          new ProcessBuilder(command)
              .redirectErrorStream(true)
              .redirectOutput(output.toFile())
              .start();
      if (!process.waitFor(60, TimeUnit.SECONDS)) {
        process.destroyForcibly();
        throw new AssertionError(
            "The new JVM did not end within 60 s: " + Files.readString(output));
      }
      return new Outcome(process.exitValue(), Files.readString(output));
    } finally {
      Files.deleteIfExists(output);
    }
  }

  @Test
  void aChannelTurnsSessionTicketsOffInANewJvm() throws Exception {
    final Outcome outcome = runNewJvm();
    assertThat(outcome.exitCode()).as(outcome.output()).isZero();
  }

  @Test
  void aChannelIsRefusedInAJvmThatUsedTlsBefore() throws Exception {
    final Outcome outcome = runNewJvm("tls-first");
    assertThat(outcome.exitCode()).as(outcome.output()).isEqualTo(REFUSED);
    assertThat(outcome.output()).contains("TLS sessions can be resumed in this JVM");
  }
}
