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

import tech.pegasys.teku.networks.Eth2NetworkConfiguration;
import tech.pegasys.web3signer.enclave.host.KeyBundle;
import tech.pegasys.web3signer.enclave.host.KeyReleaseBroker;
import tech.pegasys.web3signer.enclave.host.KeySealer;
import tech.pegasys.web3signer.enclave.host.aws.AwsKmsKeyReleaseBroker;
import tech.pegasys.web3signer.enclave.protocol.Protocol;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.tuweni.bytes.Bytes;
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
      names = "--network",
      description =
          "Network the keys are for. Possible values: [${COMPLETION-CANDIDATES}], file path or URL"
              + " to a YAML configuration file. The enclave only signs for this network.",
      completionCandidates = Eth2SubCommand.NetworkCliCompletionCandidates.class,
      paramLabel = "<NETWORK>")
  private String network;

  @Option(
      names = "--genesis-validators-root",
      description = "Genesis validators root of the network, 32 bytes in hex.",
      paramLabel = "<ROOT>")
  private String genesisValidatorsRoot;

  @Option(
      names = "--allow-voluntary-exits",
      description = "Let the enclave sign voluntary exits for these keys (default: false).")
  private boolean allowVoluntaryExits;

  @Option(
      names = "--allow-deposits",
      description = "Let the enclave sign deposits for these keys (default: false).")
  private boolean allowDeposits;

  @Option(
      names = "--fee-recipients-file",
      description =
          "JSON file mapping a public key to the fee recipient address its registrations must use."
              + " A key without an entry gets none.",
      paramLabel = "<FILE>")
  private Path feeRecipientsFile;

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
    checkKeySources();
    final KeySealer.Settings settings = settings();
    try (KeyReleaseBroker broker = broker(target)) {
      final KeySealer.Result result =
          new KeySealer(broker)
              .sealToFile(
                  new KeySealer.Sources(
                      keystoresPath, keystoresPasswordFile, keystoresPasswordsPath, rawKeysFile),
                  settings,
                  output);
      out().printf("Sealed %d keys under %s into %s%n", result.keyCount(), result.keyId(), output);
      return 0;
    }
  }

  private KeySealer.Settings settings() {
    required(network, "--network=<NETWORK>");
    required(genesisValidatorsRoot, "--genesis-validators-root=<ROOT>");
    final byte[] root = hex("--genesis-validators-root", genesisValidatorsRoot, 32);
    final KeyBundle.Network bundleNetwork = new KeyBundle.Network(root, genesisForkVersion());
    return new KeySealer.Settings(
        bundleNetwork,
        allowVoluntaryExits,
        allowDeposits,
        feeRecipientsFile != null ? readFeeRecipients() : Map.of());
  }

  private byte[] genesisForkVersion() {
    try {
      return Eth2NetworkConfiguration.builder()
          .applyNetworkDefaults(network)
          .build()
          .getSpec()
          .getGenesisSpecConfig()
          .getGenesisForkVersion()
          .getWrappedBytes()
          .toArray();
    } catch (final IllegalArgumentException e) {
      throw new ParameterException(
          spec.commandLine(),
          "--network: failed to load network " + network + " due to " + e.getMessage(),
          e);
    }
  }

  /** A public key to address object; refuses anything else, so a typo cannot drop an entry. */
  private Map<Bytes, Bytes> readFeeRecipients() {
    final JsonNode root;
    try {
      root =
          new ObjectMapper()
              .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
              .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
              .readTree(Files.readString(feeRecipientsFile));
    } catch (final IOException | RuntimeException e) {
      throw new ParameterException(
          spec.commandLine(),
          "--fee-recipients-file: cannot read " + feeRecipientsFile + ": " + shortReason(e));
    }
    if (root == null || !root.isObject()) {
      throw new ParameterException(
          spec.commandLine(),
          "--fee-recipients-file: " + feeRecipientsFile + " must hold a JSON object");
    }
    final Map<Bytes, Bytes> feeRecipients = new LinkedHashMap<>();
    for (final Map.Entry<String, JsonNode> entry : root.properties()) {
      final String where = "--fee-recipients-file entry " + shown(entry.getKey());
      final Bytes pubKey = Bytes.wrap(hex(where + " public key", entry.getKey(), 48));
      if (!entry.getValue().isTextual()) {
        throw new ParameterException(
            spec.commandLine(), where + ": the fee recipient must be a hex string");
      }
      final Bytes address =
          Bytes.wrap(hex(where + " fee recipient", entry.getValue().asText(), 20));
      if (address.isZero()) {
        throw new ParameterException(
            spec.commandLine(),
            where
                + ": the fee recipient must not be the zero address, which means any."
                + " Leave the key out to allow any.");
      }
      if (feeRecipients.put(pubKey, address) != null) {
        throw new ParameterException(
            spec.commandLine(),
            "--fee-recipients-file: " + pubKey.toHexString() + " appears twice");
      }
    }
    return feeRecipients;
  }

  /** {@code value} as {@code size} bytes of hex, with or without 0x. */
  private byte[] hex(final String what, final String value, final int size) {
    final String digits =
        value.startsWith("0x") || value.startsWith("0X") ? value.substring(2) : value;
    if (digits.length() != 2 * size) {
      throw new ParameterException(
          spec.commandLine(),
          what
              + ": expected "
              + size
              + " bytes ("
              + 2 * size
              + " hex characters), not "
              + shown(value));
    }
    try {
      return HexFormat.of().parseHex(digits);
    } catch (final IllegalArgumentException e) {
      throw new ParameterException(spec.commandLine(), what + ": not hex: " + shown(value));
    }
  }

  /** Cut short and escaped, since it comes from a file. */
  private String shown(final String value) {
    final String printable = value.replaceAll("[^\\x20-\\x7e]", "?");
    return printable.length() > 64 ? printable.substring(0, 64) + "..." : printable;
  }

  private String shortReason(final Exception e) {
    return e instanceof JsonProcessingException json
        ? json.getOriginalMessage()
        : e.getClass().getSimpleName();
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
