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
package tech.pegasys.web3signer.commandline.config;

import tech.pegasys.web3signer.core.EnclaveBundleSource;
import tech.pegasys.web3signer.signing.config.EnclaveSignerParameters;

import java.nio.file.Path;
import java.util.Optional;

import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParameterException;
import picocli.CommandLine.Spec;

/** Experimental: BLS keys held by an enclave signer. All options are hidden. */
public class PicoCliEnclaveSignerParameters implements EnclaveSignerParameters {
  public static final String ENCLAVE_SIGNER_ENABLED_OPTION = "--Xenclave-signer-enabled";
  public static final String ENCLAVE_SIGNER_ADDRESS_OPTION = "--Xenclave-signer-address";
  private static final String MAX_CONNECTIONS_OPTION = "--Xenclave-signer-max-connections";
  private static final String REQUEST_TIMEOUT_OPTION = "--Xenclave-signer-request-timeout-ms";
  public static final String TLS_KEYSTORE_FILE_OPTION = "--Xenclave-signer-tls-keystore-file";
  public static final String TLS_KEYSTORE_PASSWORD_FILE_OPTION =
      "--Xenclave-signer-tls-keystore-password-file";
  public static final String BUNDLE_FILE_OPTION = "--Xenclave-signer-bundle-file";
  public static final String VERIFY_KEY_POLICY_OPTION = "--Xenclave-signer-verify-key-policy";
  public static final String DEV_MASTER_KEY_FILE_OPTION = "--Xenclave-signer-dev-master-key-file";

  @Spec private CommandSpec commandSpec; // injected by picocli

  @Option(
      names = ENCLAVE_SIGNER_ENABLED_OPTION,
      description = "Load BLS keys from an enclave signer (default: ${DEFAULT-VALUE}).",
      paramLabel = "<BOOL>",
      arity = "1",
      hidden = true)
  private boolean enabled = false;

  @Option(
      names = ENCLAVE_SIGNER_ADDRESS_OPTION,
      description = "Address of the enclave signer: vsock:<cid>:<port> or tcp:<host>:<port>.",
      paramLabel = "<ADDRESS>",
      arity = "1",
      hidden = true)
  private String address;

  @Option(
      names = MAX_CONNECTIONS_OPTION,
      description =
          "Largest number of connections to the enclave signer, opened on demand. One is kept"
              + " for the health check, so at least 2 and at most "
              + MAX_CONNECTIONS_LIMIT
              + " (default: ${DEFAULT-VALUE}).",
      paramLabel = "<INTEGER>",
      arity = "1",
      hidden = true)
  private int maxConnections = DEFAULT_MAX_CONNECTIONS;

  @Option(
      names = REQUEST_TIMEOUT_OPTION,
      description =
          "How long an enclave signer request waits for a free connection, and the timeout of"
              + " each connect, write and read. One request can take several times this"
              + " (default: ${DEFAULT-VALUE}).",
      paramLabel = "<MILLISECONDS>",
      arity = "1",
      hidden = true)
  private int requestTimeoutMillis = DEFAULT_REQUEST_TIMEOUT_MILLIS;

  @Option(
      names = TLS_KEYSTORE_FILE_OPTION,
      description =
          "PKCS#12 or JKS keystore with the TLS client certificate that the key bundle's trust"
              + " certificate accepts.",
      paramLabel = "<FILE>",
      arity = "1",
      hidden = true)
  private Path tlsKeyStoreFile;

  @Option(
      names = TLS_KEYSTORE_PASSWORD_FILE_OPTION,
      description = "File whose first line is the password of the TLS keystore.",
      paramLabel = "<FILE>",
      arity = "1",
      hidden = true)
  private Path tlsKeyStorePasswordFile;

  @Option(
      names = BUNDLE_FILE_OPTION,
      description =
          "Key bundle written by `web3signer enclave seal`. Web3Signer provisions the enclave"
              + " signer with it whenever the enclave signer starts, and again on each reload,"
              + " which reads the file again.",
      paramLabel = "<FILE>",
      arity = "1",
      hidden = true)
  private Path bundleFile;

  @Option(
      names = VERIFY_KEY_POLICY_OPTION,
      description =
          "Before each release of the data key, check that this principal cannot decrypt it"
              + " without the enclave's evidence (default: true for bundles sealed with AWS KMS;"
              + " the dev platform has no key policy).",
      paramLabel = "<BOOL>",
      arity = "1",
      hidden = true)
  private Boolean verifyKeyPolicy;

  @Option(
      names = DEV_MASTER_KEY_FILE_OPTION,
      description =
          "File with the master key, for a bundle sealed with the dev platform, which has no KMS:"
              + " Web3Signer releases the data key itself. Insecure, for tests and local runs.",
      paramLabel = "<FILE>",
      arity = "1",
      hidden = true)
  private Path devMasterKeyFile;

  @Override
  public boolean isEnabled() {
    return enabled;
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
    return tlsKeyStoreFile;
  }

  @Override
  public Path getTlsKeyStorePasswordFile() {
    return tlsKeyStorePasswordFile;
  }

  @Override
  public Path getBundleFile() {
    return bundleFile;
  }

  @Override
  public Optional<Boolean> getVerifyKeyPolicy() {
    return Optional.ofNullable(verifyKeyPolicy);
  }

  @Override
  public Path getDevMasterKeyFile() {
    return devMasterKeyFile;
  }

  /** Fails the command line when the enclave signer is enabled with invalid options. */
  public void validateParameters() throws ParameterException {
    if (!enabled) {
      return;
    }
    if (address == null) {
      throw new ParameterException(
          commandSpec.commandLine(),
          ENCLAVE_SIGNER_ENABLED_OPTION + "=true requires " + ENCLAVE_SIGNER_ADDRESS_OPTION);
    }
    check(ENCLAVE_SIGNER_ADDRESS_OPTION, this::validateAddress);
    requireOption(tlsKeyStoreFile, TLS_KEYSTORE_FILE_OPTION);
    requireOption(tlsKeyStorePasswordFile, TLS_KEYSTORE_PASSWORD_FILE_OPTION);
    requireOption(bundleFile, BUNDLE_FILE_OPTION);
    check(MAX_CONNECTIONS_OPTION, this::validateMaxConnections);
    check(REQUEST_TIMEOUT_OPTION, this::validateRequestTimeout);
    check(TLS_KEYSTORE_FILE_OPTION, this::validateTls);
    // reads the bundle, and the dev master key file of a dev bundle; KMS is not asked
    check(BUNDLE_FILE_OPTION, () -> EnclaveBundleSource.of(this).validate());
  }

  private void requireOption(final Object value, final String option) {
    if (value == null) {
      throw new ParameterException(
          commandSpec.commandLine(), ENCLAVE_SIGNER_ENABLED_OPTION + "=true requires " + option);
    }
  }

  private void check(final String option, final Runnable validation) {
    try {
      validation.run();
    } catch (final IllegalArgumentException e) {
      throw new ParameterException(commandSpec.commandLine(), option + ": " + e.getMessage());
    }
  }
}
