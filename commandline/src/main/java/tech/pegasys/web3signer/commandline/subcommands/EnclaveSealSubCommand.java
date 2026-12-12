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

import tech.pegasys.web3signer.enclave.host.KeyReleaseBroker;
import tech.pegasys.web3signer.enclave.host.KeySealer;
import tech.pegasys.web3signer.enclave.host.aws.AwsKmsKeyReleaseBroker;
import tech.pegasys.web3signer.enclave.protocol.Protocol;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.Optional;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParameterException;

@Command(
    name = "seal",
    description =
        "Encrypt BLS keys into a key bundle for the enclave signer. Runs on the operator's machine.")
public class EnclaveSealSubCommand extends EnclaveSubCommand.Tool {

  @Option(
      names = "--platform",
      description =
          "Enclave platform the bundle is for: aws-nitro or dev (default: ${DEFAULT-VALUE}).",
      paramLabel = "<PLATFORM>")
  private String platform = "aws-nitro";

  @Option(
      names = "--aws-region",
      description =
          "AWS region of the KMS key, for --platform=aws-nitro. Not needed when --aws-kms-key-id"
              + " is an ARN.",
      paramLabel = "<REGION>")
  private String awsRegion;

  @Option(
      names = "--aws-kms-key-id",
      description = "KMS key id, ARN or alias that wraps the data key, for --platform=aws-nitro.",
      paramLabel = "<KEY_ID>")
  private String awsKmsKeyId;

  @Option(
      names = "--dev-master-key-file",
      description = "File with a 64 hex character master key, for --platform=dev (insecure).",
      paramLabel = "<FILE>")
  private Path devMasterKeyFile;

  @Option(
      names = "--keystores-path",
      description = "Directory of EIP-2335 keystores (*.json) to seal.",
      paramLabel = "<DIRECTORY>")
  private Path keystoresPath;

  @Option(
      names = "--keystores-password-file",
      description = "File with the password of every keystore.",
      paramLabel = "<FILE>")
  private Path keystoresPasswordFile;

  @Option(
      names = "--keystores-passwords-path",
      description = "Directory with one <keystore name>.txt password file per keystore.",
      paramLabel = "<DIRECTORY>")
  private Path keystoresPasswordsPath;

  @Option(
      names = "--raw-keys-file",
      description = "File with one hex encoded 32-byte BLS secret per line. For test keys.",
      paramLabel = "<FILE>")
  private Path rawKeysFile;

  @Option(
      names = "--trust-certificate-file",
      description =
          "Certificate that grants access to the sealed keys: a CA certificate whose client"
              + " certificates (extended key usage clientAuth) may use them, or the one client"
              + " certificate that may. PEM or DER.",
      paramLabel = "<FILE>")
  private Path trustCertificateFile;

  @Option(
      names = "--output",
      description = "Key bundle file to write, replacing any file there.",
      paramLabel = "<FILE>")
  private Path output;

  @Override
  int execute() throws Exception {
    final int target;
    try {
      target = Protocol.parsePlatform(platform);
    } catch (final IllegalArgumentException e) {
      throw new ParameterException(spec.commandLine(), "--platform: " + e.getMessage());
    }
    required(output, "--output=<FILE>");
    required(trustCertificateFile, "--trust-certificate-file=<FILE>");
    checkKeySources();
    final X509Certificate trustCertificate = trustCertificate();
    try (KeyReleaseBroker broker = broker(target)) {
      final KeySealer.Result result =
          new KeySealer(broker)
              .sealToFile(
                  new KeySealer.Sources(
                      keystoresPath, keystoresPasswordFile, keystoresPasswordsPath, rawKeysFile),
                  trustCertificate,
                  output);
      out().printf("Sealed %d keys under %s into %s%n", result.keyCount(), result.keyId(), output);
      return 0;
    }
  }

  /** The one certificate in {@code --trust-certificate-file}, PEM or DER. */
  private X509Certificate trustCertificate() throws IOException {
    final Collection<? extends Certificate> certificates;
    try (InputStream in = Files.newInputStream(trustCertificateFile)) {
      certificates = CertificateFactory.getInstance("X.509").generateCertificates(in);
    } catch (final CertificateException e) {
      throw oneCertificate();
    }
    if (certificates.size() != 1
        || !(certificates.iterator().next() instanceof X509Certificate certificate)) {
      throw oneCertificate();
    }
    return certificate;
  }

  private ParameterException oneCertificate() {
    return new ParameterException(
        spec.commandLine(), "--trust-certificate-file must hold exactly one certificate");
  }

  private KeyReleaseBroker broker(final int target) throws IOException {
    // an option of the other platform is refused, so that a leftover one cannot change the key
    return switch (target) {
      case Protocol.PLATFORM_AWS_NITRO -> {
        rejectIfGiven(devMasterKeyFile, "--dev-master-key-file", "with --platform=aws-nitro");
        yield awsBroker(require(awsKmsKeyId, "--aws-kms-key-id", "for --platform=aws-nitro"));
      }
      case Protocol.PLATFORM_DEV -> {
        rejectIfGiven(awsKmsKeyId, "--aws-kms-key-id", "with --platform=dev");
        rejectIfGiven(awsRegion, "--aws-region", "with --platform=dev");
        yield devBroker(devMasterKeyFile, "for --platform=dev");
      }
      default -> throw new IllegalStateException("No broker for platform " + target);
    };
  }

  private void checkKeySources() {
    final boolean passwordGiven = keystoresPasswordFile != null || keystoresPasswordsPath != null;
    if (keystoresPath == null && rawKeysFile == null) {
      throw new ParameterException(
          spec.commandLine(), "One of --keystores-path or --raw-keys-file is required");
    }
    if (keystoresPath == null && passwordGiven) {
      throw new ParameterException(
          spec.commandLine(),
          "--keystores-password-file and --keystores-passwords-path need --keystores-path");
    }
    if (keystoresPath != null
        && (keystoresPasswordFile == null) == (keystoresPasswordsPath == null)) {
      throw new ParameterException(
          spec.commandLine(),
          "--keystores-path needs exactly one of --keystores-password-file or"
              + " --keystores-passwords-path");
    }
  }

  /** A key ARN names its region, so --aws-region is only needed for a bare key id or alias. */
  private KeyReleaseBroker awsBroker(final String keyId) {
    final Optional<String> arnRegion;
    try {
      arnRegion = AwsKmsKeyReleaseBroker.arnRegion(keyId);
    } catch (final IllegalArgumentException e) {
      throw new ParameterException(spec.commandLine(), "--aws-kms-key-id: " + e.getMessage());
    }
    if (arnRegion.isPresent() && awsRegion != null && !awsRegion.equals(arnRegion.get())) {
      throw new ParameterException(
          spec.commandLine(),
          "--aws-region "
              + awsRegion
              + " does not match the region "
              + arnRegion.get()
              + " of --aws-kms-key-id");
    }
    final String region =
        arnRegion.orElseGet(
            () -> require(awsRegion, "--aws-region", "unless --aws-kms-key-id is an ARN"));
    return AwsKmsKeyReleaseBroker.create(region, keyId);
  }
}
