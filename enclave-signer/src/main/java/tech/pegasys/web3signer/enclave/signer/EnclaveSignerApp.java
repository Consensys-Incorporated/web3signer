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
import tech.pegasys.web3signer.enclave.signer.aws.KmsDekUnwrapper;
import tech.pegasys.web3signer.enclave.signer.aws.NsmEvidenceProvider;
import tech.pegasys.web3signer.enclave.signer.channel.EnclaveChannel;
import tech.pegasys.web3signer.enclave.signer.dev.DevEvidenceProvider;
import tech.pegasys.web3signer.enclave.signer.keys.Blst;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;

import java.io.IOException;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Entry point of the enclave signer. The command line is baked into the enclave image; nothing on
 * the wire can change the platform.
 */
public final class EnclaveSignerApp {
  private EnclaveSignerApp() {}

  /** Parsed command line. */
  record Arguments(int platform, EnclaveAddress listen, Path blstLibrary) {
    private static final Set<String> OPTIONS = Set.of("platform", "listen", "blst-library");

    static Arguments parse(final String[] args) {
      final Map<String, String> options = new HashMap<>();
      for (final String arg : args) {
        final int equals = arg.indexOf('=');
        if (!arg.startsWith("--") || equals < 0) {
          throw new IllegalArgumentException("Unexpected argument: " + arg);
        }
        final String name = arg.substring("--".length(), equals);
        if (options.put(name, arg.substring(equals + 1)) != null) {
          throw new IllegalArgumentException("Repeated option: --" + name);
        }
      }
      if (!options.keySet().equals(OPTIONS)) {
        throw new IllegalArgumentException(
            "Usage: --platform=<aws-nitro|dev> --listen=<address> --blst-library=<path>, got "
                + new TreeSet<>(options.keySet()));
      }
      return new Arguments(
          Protocol.parsePlatform(options.get("platform")),
          EnclaveAddress.parseListen(options.get("listen")),
          Path.of(options.get("blst-library")));
    }
  }

  static EvidenceProvider evidenceProviderFor(final int platform) {
    return switch (platform) {
      case Protocol.PLATFORM_DEV -> new DevEvidenceProvider();
      case Protocol.PLATFORM_AWS_NITRO -> new NsmEvidenceProvider();
      default ->
          throw new IllegalArgumentException(
              "Unsupported platform: " + Protocol.platformName(platform));
    };
  }

  static String implementationVersion() {
    final String version = EnclaveSignerApp.class.getPackage().getImplementationVersion();
    return version == null ? "unknown" : version;
  }

  /** A signer context with no keys, as {@code main} and tests build it. */
  static SignerContext createContext(
      final Blst blst, final EvidenceProvider evidenceProvider, final int platform) {
    return SignerContext.create(
        blst,
        evidenceProvider,
        Map.of(Protocol.BLOB_FORMAT_CMS, new KmsDekUnwrapper()),
        platform,
        implementationVersion());
  }

  /**
   * Starts a signer on {@code listen} that serves {@code context}, and {@code watchdog}, which
   * halts it when one of its requests is stuck.
   */
  static SignerServer start(
      final SignerContext context, final EnclaveAddress listen, final Watchdog watchdog)
      throws IOException {
    final SignerServer server = new SignerServer(listen.listen(), context, watchdog);
    server.start();
    watchdog.start();
    return server;
  }

  public static void main(final String[] args) throws Exception {
    // before this JVM's first TLS use, else the JDK ignores it
    EnclaveChannel.turnOffSessionTickets();
    final Arguments arguments;
    try {
      arguments = Arguments.parse(args);
    } catch (final IllegalArgumentException e) {
      Log.warn(e.getMessage());
      System.exit(2);
      return;
    }
    final SignerContext context =
        createContext(
            new Blst(arguments.blstLibrary()),
            evidenceProviderFor(arguments.platform()),
            arguments.platform());
    context.channel().requireNoResumedSessions();
    final SignerServer server = start(context, arguments.listen(), Watchdog.halting());
    Log.info(
        "enclave signer "
            + context.version()
            + ", platform "
            + Protocol.platformName(arguments.platform())
            + ", "
            + Runtime.getRuntime().availableProcessors()
            + " cpus, listening on "
            + server.address());
    server.awaitTermination();
    // nothing closes the server in production, so the accept loop ending means that it failed
    Log.warn("accept loop ended");
    System.exit(1);
  }
}
