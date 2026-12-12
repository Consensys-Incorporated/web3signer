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
import tech.pegasys.web3signer.signing.config.EnclaveSignerParameters;

import java.nio.file.Path;
import java.util.Optional;

/**
 * Enabled enclave signer settings for tests, with the TLS files of {@link
 * TestChannelPki#clientFiles()}, which the fake enclave signers accept, and the bundle and dev
 * master key files that provisioning uses, null where the test does not provision.
 */
public record TestEnclaveSignerParameters(
    String address,
    int maxConnections,
    int requestTimeoutMillis,
    Path bundleFile,
    Path devMasterKeyFile)
    implements EnclaveSignerParameters {
  public TestEnclaveSignerParameters(final String address) {
    this(address, 4);
  }

  public TestEnclaveSignerParameters(final String address, final int maxConnections) {
    this(address, maxConnections, 5000);
  }

  public TestEnclaveSignerParameters(
      final String address, final int maxConnections, final int requestTimeoutMillis) {
    this(address, maxConnections, requestTimeoutMillis, null, null);
  }

  /** Settings that provision {@code bundleFile}, sealed with the dev master key in its file. */
  public TestEnclaveSignerParameters(
      final String address, final Path bundleFile, final Path devMasterKeyFile) {
    this(address, 4, 5000, bundleFile, devMasterKeyFile);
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
  public Path getBundleFile() {
    return bundleFile;
  }

  @Override
  public Optional<Boolean> getVerifyKeyPolicy() {
    return Optional.empty();
  }

  @Override
  public Path getDevMasterKeyFile() {
    return devMasterKeyFile;
  }
}
