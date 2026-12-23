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
package tech.pegasys.web3signer.core;

import tech.pegasys.web3signer.enclave.host.DevKeyReleaseBroker;
import tech.pegasys.web3signer.enclave.host.KeyBundle;
import tech.pegasys.web3signer.enclave.host.KeyBundleFile;
import tech.pegasys.web3signer.enclave.host.KeyReleaseBroker;
import tech.pegasys.web3signer.enclave.host.aws.AwsKmsKeyReleaseBroker;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.signing.config.EnclaveSignerParameters;

import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Optional;

/**
 * The key bundle that Web3Signer provisions into the enclave signer, and how its data key is
 * released: through AWS KMS for a bundle sealed with AWS KMS, with the dev master key for one
 * sealed with the dev platform.
 */
public final class EnclaveBundleSource {
  private final Path bundleFile;
  private final Optional<Boolean> verifyKeyPolicy;
  private final Path devMasterKeyFile;

  private EnclaveBundleSource(
      final Path bundleFile, final Optional<Boolean> verifyKeyPolicy, final Path devMasterKeyFile) {
    this.bundleFile = bundleFile;
    this.verifyKeyPolicy = verifyKeyPolicy;
    this.devMasterKeyFile = devMasterKeyFile;
  }

  public static EnclaveBundleSource of(final EnclaveSignerParameters parameters) {
    return new EnclaveBundleSource(
        parameters.getBundleFile(),
        parameters.getVerifyKeyPolicy(),
        parameters.getDevMasterKeyFile());
  }

  /**
   * Checks what can be checked without the enclave or KMS: the bundle reads, the dev master key
   * file is given (and reads) exactly for a dev bundle, and the key policy check is not asked for a
   * dev bundle, which has no key policy.
   *
   * @throws IllegalArgumentException naming the problem
   */
  public void validate() {
    final KeyBundle bundle = read();
    if (isAwsKms(bundle)) {
      return;
    }
    if (verifyKeyPolicy.orElse(false)) {
      throw new IllegalArgumentException(
          "The key policy check is for bundles sealed with AWS KMS; "
              + bundleFile
              + " was sealed with the dev platform");
    }
    devBroker().close();
  }

  /**
   * Reads the bundle file again.
   *
   * @throws IllegalArgumentException when it cannot be read or parsed, or the dev master key file
   *     is missing for a dev bundle or given for an AWS KMS one, or it holds no keys or more than
   *     the enclave signer holds
   */
  public KeyBundle read() {
    final KeyBundle bundle;
    try {
      bundle = KeyBundleFile.read(bundleFile);
    } catch (final IOException e) {
      throw new IllegalArgumentException(
          "Cannot read key bundle " + bundleFile + ": " + reason(e), e);
    } catch (final IllegalArgumentException e) {
      // names the file already
      throw new IllegalArgumentException("Invalid key bundle " + e.getMessage(), e);
    }
    if (bundle.keys().isEmpty()) {
      throw new IllegalArgumentException("Key bundle " + bundleFile + " holds no keys");
    }
    if (bundle.keys().size() > Protocol.MAX_KEYS) {
      throw new IllegalArgumentException(
          "Key bundle " + bundleFile + " holds more than " + Protocol.MAX_KEYS + " keys");
    }
    if (isAwsKms(bundle) && devMasterKeyFile != null) {
      throw new IllegalArgumentException(
          "A dev master key file is not used for "
              + bundleFile
              + ", which was sealed with AWS KMS");
    }
    if (!isAwsKms(bundle) && devMasterKeyFile == null) {
      throw new IllegalArgumentException(
          "Key bundle "
              + bundleFile
              + " was sealed with the dev platform, which needs the dev master key file");
    }
    return bundle;
  }

  /** Whether to run the negative key policy check before each release of {@code bundle}. */
  public boolean verifyKeyPolicy(final KeyBundle bundle) {
    return verifyKeyPolicy.orElse(isAwsKms(bundle));
  }

  /**
   * A broker for {@code bundle}, which the caller closes. The KMS region comes from the bundle's
   * key, so it cannot disagree with the key.
   *
   * @throws IllegalArgumentException when the dev master key file does not read
   */
  public KeyReleaseBroker broker(final KeyBundle bundle) {
    return isAwsKms(bundle) ? AwsKmsKeyReleaseBroker.forRelease(bundle.dek()) : devBroker();
  }

  private DevKeyReleaseBroker devBroker() {
    try {
      return DevKeyReleaseBroker.fromFile(devMasterKeyFile);
    } catch (final IOException e) {
      throw new IllegalArgumentException(
          "Cannot read dev master key file " + devMasterKeyFile + ": " + reason(e), e);
    } catch (final IllegalArgumentException e) {
      throw new IllegalArgumentException(
          "Invalid dev master key file " + devMasterKeyFile + ": " + e.getMessage(), e);
    }
  }

  private static boolean isAwsKms(final KeyBundle bundle) {
    return bundle.dek().provider() == KeyBundle.Provider.AWS_KMS;
  }

  private static String reason(final IOException e) {
    if (e instanceof NoSuchFileException) {
      return "no such file";
    }
    if (e instanceof AccessDeniedException) {
      return "permission denied";
    }
    return e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
  }
}
