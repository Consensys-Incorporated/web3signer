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

import tech.pegasys.web3signer.signing.config.EnclaveSignerParameters;

import java.nio.file.Path;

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
  public static final String PUBLIC_KEY_FILE_OPTION = "--Xenclave-signer-public-key-file";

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
      names = PUBLIC_KEY_FILE_OPTION,
      description =
          "File with the enclave signer's TLS public key, written by `web3signer enclave"
              + " provision`; read again for every new connection.",
      paramLabel = "<FILE>",
      arity = "1",
      hidden = true)
  private Path enclavePublicKeyFile;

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
  public Path getEnclavePublicKeyFile() {
    return enclavePublicKeyFile;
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
    requireOption(enclavePublicKeyFile, PUBLIC_KEY_FILE_OPTION);
    check(MAX_CONNECTIONS_OPTION, this::validateMaxConnections);
    check(REQUEST_TIMEOUT_OPTION, this::validateRequestTimeout);
    check(TLS_KEYSTORE_FILE_OPTION, this::validateTls);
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
