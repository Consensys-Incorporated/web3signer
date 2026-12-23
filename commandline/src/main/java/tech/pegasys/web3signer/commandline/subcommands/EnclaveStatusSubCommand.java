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
package tech.pegasys.web3signer.commandline.subcommands;

import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.client.EnclaveUnavailableException;
import tech.pegasys.web3signer.enclave.protocol.Messages.Status;
import tech.pegasys.web3signer.signing.config.EnclaveTlsContexts;

import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParameterException;

@Command(
    name = "status",
    description =
        "Show the enclave signer's status. Exits non-zero unless it answers and holds at least"
            + " --min-keys keys.")
public class EnclaveStatusSubCommand extends EnclaveSubCommand.Tool {
  private static final long RETRY_MILLIS = 1000;

  @Option(
      names = "--address",
      description = "Enclave signer address: vsock:<cid>:<port> or tcp:<host>:<port>.",
      paramLabel = "<ADDRESS>")
  private String address;

  @Option(
      names = "--tls-keystore-file",
      description =
          "PKCS#12 or JKS keystore with a client certificate: the enclave signer admits only"
              + " connections with one, and once provisioned only one its trust certificate"
              + " accepts.",
      paramLabel = "<FILE>")
  private Path tlsKeyStoreFile;

  @Option(
      names = "--tls-keystore-password-file",
      description = "File whose first line is the password of the TLS keystore.",
      paramLabel = "<FILE>")
  private Path tlsKeyStorePasswordFile;

  @Option(
      names = "--wait-seconds",
      description =
          "Keep asking until the condition holds or this many seconds have passed"
              + " (default: ${DEFAULT-VALUE}).",
      paramLabel = "<SECONDS>")
  private int waitSeconds = 0;

  @Option(
      names = "--min-keys",
      description = "Number of keys the enclave must hold (default: ${DEFAULT-VALUE}).",
      paramLabel = "<INTEGER>")
  private long minKeys = 0;

  @Option(
      names = "--response-timeout-seconds",
      description =
          "How long the enclave signer's answer may take, for example while it loads keys"
              + " (default: ${DEFAULT-VALUE}).",
      paramLabel = "<SECONDS>")
  private int responseTimeoutSeconds = 10;

  @Override
  int execute() throws InterruptedException {
    required(address, "--address=<ADDRESS>");
    required(tlsKeyStoreFile, "--tls-keystore-file=<FILE>");
    required(tlsKeyStorePasswordFile, "--tls-keystore-password-file=<FILE>");
    final long deadline = System.nanoTime() + seconds(waitSeconds, "--wait-seconds", 0).toNanos();
    final Duration responseTimeout =
        seconds(responseTimeoutSeconds, "--response-timeout-seconds", 1);
    if (minKeys < 0) {
      // a negative minimum would pass for an empty enclave
      throw new ParameterException(
          spec.commandLine(), "--min-keys must be at least 0, not " + minKeys);
    }
    // the connect keeps its short timeout, so that --wait-seconds holds when packets are dropped
    try (EnclaveClient client =
        EnclaveClient.create(
            address(address),
            // any enclave key: STATUS tells nothing secret
            EnclaveTlsContexts.provisioner(tlsKeyStoreFile, tlsKeyStorePasswordFile),
            new EnclaveClient.Options(1, responseTimeout, CONNECT_TIMEOUT))) {
      // With a wait, the response timeout must not carry a request past the deadline: closing the
      // client there fails the request in flight, or the TLS handshake. Without one, the single
      // request gets the whole response timeout.
      final AtomicBoolean expired = new AtomicBoolean();
      final CompletableFuture<Void> watchdog =
          waitSeconds > 0
              ? CompletableFuture.runAsync(
                  () -> {
                    expired.set(true);
                    client.close();
                  },
                  CompletableFuture.delayedExecutor(waitSeconds, TimeUnit.SECONDS))
              : null;
      try {
        return poll(client, deadline, expired);
      } finally {
        if (watchdog != null) {
          watchdog.cancel(false);
        }
      }
    }
  }

  private int poll(final EnclaveClient client, final long deadline, final AtomicBoolean expired)
      throws InterruptedException {
    String problem = null;
    EnclaveUnavailableException failure = null;
    while (true) {
      try {
        final Status status = client.status();
        if (status.keyCount() >= minKeys) {
          print(status);
          return 0;
        }
        problem = "the enclave holds " + status.keyCount() + " keys, expected at least " + minKeys;
        failure = null;
      } catch (final EnclaveUnavailableException e) {
        if (expired.get()) {
          // failed by the watchdog, so the closed client is not the reason to report
          problem =
              "the enclave did not answer STATUS before the end of the "
                  + waitSeconds
                  + " second wait"
                  + (problem == null ? "" : "; before that: " + problem);
        } else {
          // with its causes: they say why, such as a refused connect or a missing vsock driver
          problem = describe(e);
          failure = e;
        }
      }
      // waiting cannot fix a permanent failure, such as a host name that does not resolve or a
      // missing vsock driver: report it now and not after the whole wait
      final boolean permanent = failure != null && failure.isPermanent();
      final long remaining = deadline - System.nanoTime();
      if (!permanent && remaining > 0) {
        TimeUnit.NANOSECONDS.sleep(
            Math.min(remaining, TimeUnit.MILLISECONDS.toNanos(RETRY_MILLIS)));
      }
      // No request once the wait is over: the watchdog closes the client then, and the last answer
      // says more than a request it cut short.
      if (permanent || deadline - System.nanoTime() <= 0) {
        err().println("Error: " + problem);
        if (failure != null) {
          printStackTraceAtDebug(failure);
        }
        return 1;
      }
    }
  }

  private void print(final Status status) {
    out()
        .printf(
            "address %s%nprotocol version %d%nplatform %s%ncpus %d%nkeys %d%ntrust certificate %s%n"
                + "boot id %s%nversion %s%n",
            address,
            status.protocolVersion(),
            status.platformName(),
            status.cpus(),
            status.keyCount(),
            status.trustInstalled() ? "installed" : "not installed",
            status.bootId(),
            status.version());
  }
}
