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
package tech.pegasys.web3signer.signing;

import tech.pegasys.web3signer.enclave.transport.TestChannelPki;
import tech.pegasys.web3signer.signing.config.EnclavePublicKeyFile;
import tech.pegasys.web3signer.signing.config.EnclaveSignerParameters;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Enabled enclave signer settings for tests, with the TLS files of {@link
 * TestChannelPki#clientFiles()} and {@link #enclavePublicKeyFile()}, which the fake enclave signers
 * accept.
 */
public record TestEnclaveSignerParameters(
    String address, int maxConnections, int requestTimeoutMillis)
    implements EnclaveSignerParameters {
  private static Path enclavePublicKeyFile;

  public TestEnclaveSignerParameters(final String address) {
    this(address, 4);
  }

  public TestEnclaveSignerParameters(final String address, final int maxConnections) {
    this(address, maxConnections, 5000);
  }

  @Override
  public boolean isEnabled() {
    return true;
  }

  @Override
  public String getAddress() {
    return address;
  }

  @Override
  public int getMaxConnections() {
    return maxConnections;
  }

  @Override
  public int getRequestTimeoutMillis() {
    return requestTimeoutMillis;
  }

  @Override
  public Path getTlsKeyStoreFile() {
    return TestChannelPki.shared().clientFiles().keyStore();
  }

  @Override
  public Path getTlsKeyStorePasswordFile() {
    return TestChannelPki.shared().clientFiles().keyStorePasswordFile();
  }

  @Override
  public Path getEnclavePublicKeyFile() {
    return enclavePublicKeyFile();
  }

  /**
   * The public key file of {@link TestChannelPki#enclave()}, the key the fake enclave signers
   * present, written once to a temporary directory that is deleted when the JVM exits.
   */
  public static synchronized Path enclavePublicKeyFile() {
    if (enclavePublicKeyFile == null) {
      try {
        final Path directory = Files.createTempDirectory("enclave-pin");
        directory.toFile().deleteOnExit();
        final Path file = directory.resolve("enclave-public-key.pem");
        EnclavePublicKeyFile.write(
            file, TestChannelPki.shared().enclave().certificate().getPublicKey().getEncoded());
        file.toFile().deleteOnExit();
        enclavePublicKeyFile = file;
      } catch (final IOException e) {
        throw new UncheckedIOException(e);
      }
    }
    return enclavePublicKeyFile;
  }
}
