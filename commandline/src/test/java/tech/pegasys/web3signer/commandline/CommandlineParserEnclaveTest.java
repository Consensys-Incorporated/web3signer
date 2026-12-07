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
package tech.pegasys.web3signer.commandline;

import static org.assertj.core.api.Assertions.assertThat;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.commandline.CommandlineParserTest.MockEth2SubCommand;
import tech.pegasys.web3signer.enclave.host.FakeEnclaveSigner;
import tech.pegasys.web3signer.enclave.host.KeyBundle;
import tech.pegasys.web3signer.enclave.host.KeyBundleFile;
import tech.pegasys.web3signer.enclave.protocol.ByteVector;
import tech.pegasys.web3signer.enclave.protocol.KeySettings;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class CommandlineParserEnclaveTest {
  private static final String GENESIS_VALIDATORS_ROOT = "0x" + "11".repeat(32);

  private final StringWriter commandOutput = new StringWriter();
  private final StringWriter commandError = new StringWriter();
  private final FakeEnclaveSigner enclave = new FakeEnclaveSigner();
  private CommandlineParser parser;

  @TempDir Path dir;

  @BeforeEach
  void setup() {
    parser =
        new CommandlineParser(
            new MockWeb3SignerBaseCommand(),
            new PrintWriter(commandOutput, true),
            new PrintWriter(commandError, true),
            Collections.emptyMap());
    parser.registerSubCommands(new MockEth2SubCommand());
  }

  @AfterEach
  void stop() {
    enclave.close();
  }

  private String address() {
    return "--address=" + enclave.address();
  }

  private Path masterKeyFile() throws IOException {
    return Files.writeString(dir.resolve("master.hex"), "ab".repeat(32));
  }

  private Path sealDev(final List<BLSKeyPair> keys) throws IOException {
    final StringBuilder lines = new StringBuilder();
    keys.forEach(key -> lines.append(key.getSecretKey().toBytes().toHexString()).append('\n'));
    final Path raw = Files.writeString(dir.resolve("raw.txt"), lines);
    final Path bundle = dir.resolve("keys.bundle.json");
    assertThat(
            parser.parseCommandLine(
                "enclave",
                "seal",
                "--network=mainnet",
                "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
                "--platform=dev",
                "--dev-master-key-file=" + masterKeyFile(),
                "--raw-keys-file=" + raw,
                "--output=" + bundle))
        .as(commandError.toString())
        .isZero();
    return bundle;
  }

  @Test
  void sealsProvisionsAndReportsTheKeys() throws IOException {
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(2);
    final Path bundle = sealDev(keys);
    assertThat(commandOutput.toString()).contains("Sealed 2 keys under dev into " + bundle);

    final int provisioned =
        parser.parseCommandLine(
            "enclave",
            "provision",
            address(),
            "--bundle=" + bundle,
            "--dev-master-key-file=" + masterKeyFile());
    assertThat(provisioned).as(commandError.toString()).isZero();
    assertThat(commandOutput.toString())
        .contains("0 duplicates, 0 rejected of 2; the enclave holds 2 keys");
    assertThat(keys).allMatch(enclave::holds);

    assertThat(parser.parseCommandLine("enclave", "status", address(), "--min-keys=2")).isZero();
    assertThat(commandOutput.toString())
        .contains("platform dev")
        .contains("keys 2")
        .doesNotContain("Starting Web3Signer version");
  }

  @Test
  void provisioningADevBundleWithTheKeyPolicyCheckFails() throws IOException {
    final Path bundle = sealDev(FakeEnclaveSigner.randomKeys(1));
    final int result =
        parser.parseCommandLine(
            "enclave",
            "provision",
            address(),
            "--bundle=" + bundle,
            "--dev-master-key-file=" + masterKeyFile(),
            "--verify-key-policy=true");
    assertThat(result).isEqualTo(1);
    assertThat(commandError.toString()).contains("it has no key policy to check");
    assertThat(enclave.keyCount()).isZero();
  }

  @Test
  void provisioningADevBundleNeedsTheMasterKey() throws IOException {
    final Path bundle = sealDev(FakeEnclaveSigner.randomKeys(1));
    final int result =
        parser.parseCommandLine("enclave", "provision", address(), "--bundle=" + bundle);
    assertThat(result).isNotZero();
    assertThat(commandError.toString())
        .contains("--dev-master-key-file is required for a bundle sealed with --platform=dev");
  }

  private List<String> sealArgs(final String... extra) throws IOException {
    final Path raw = Files.writeString(dir.resolve("raw-for-args.txt"), "11".repeat(32));
    final List<String> args =
        new ArrayList<>(
            List.of(
                "enclave",
                "seal",
                "--platform=dev",
                "--dev-master-key-file=" + masterKeyFile(),
                "--raw-keys-file=" + raw,
                "--output=" + dir.resolve("args.bundle.json")));
    args.addAll(List.of(extra));
    return args;
  }

  @Test
  void sealRequiresNetworkAndGenesisValidatorsRoot() throws IOException {
    assertThat(
            parser.parseCommandLine(
                sealArgs("--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT)
                    .toArray(String[]::new)))
        .isNotZero();
    assertThat(commandError.toString()).contains("Missing required option: '--network=<NETWORK>'");

    assertThat(parser.parseCommandLine(sealArgs("--network=mainnet").toArray(String[]::new)))
        .isNotZero();
    assertThat(commandError.toString())
        .contains("Missing required option: '--genesis-validators-root=<ROOT>'");
    assertThat(dir.resolve("args.bundle.json")).doesNotExist();
  }

  @ParameterizedTest
  @CsvSource({"mainnet,00000000", "hoodi,10000910"})
  void sealTakesGenesisForkVersionFromNetwork(final String network, final String forkVersion)
      throws IOException {
    assertThat(
            parser.parseCommandLine(
                sealArgs(
                        "--network=" + network,
                        "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT)
                    .toArray(String[]::new)))
        .as(commandError.toString())
        .isZero();
    final KeyBundle bundle = KeyBundleFile.read(dir.resolve("args.bundle.json"));
    assertThat(bundle.network().genesisForkVersion())
        .isEqualTo(HexFormat.of().parseHex(forkVersion));
    assertThat(bundle.network().genesisValidatorsRoot())
        .isEqualTo(HexFormat.of().parseHex("11".repeat(32)));
  }

  @Test
  void sealFlagsDefaultToFalse() throws IOException {
    assertThat(
            parser.parseCommandLine(
                sealArgs(
                        "--network=mainnet", "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT)
                    .toArray(String[]::new)))
        .as(commandError.toString())
        .isZero();
    final KeySettings settings =
        KeyBundleFile.read(dir.resolve("args.bundle.json")).keys().getFirst().settings();
    assertThat(settings.allowsVoluntaryExits()).isFalse();
    assertThat(settings.allowsDeposits()).isFalse();
    assertThat(settings.pinnedFeeRecipient()).isEmpty();
  }

  @Test
  void sealFlagsAndFeeRecipientsAreSealed() throws IOException {
    final BLSKeyPair key = FakeEnclaveSigner.randomKeys(1).getFirst();
    final String pubKey = key.getPublicKey().toBytesCompressed().toHexString();
    final Path raw =
        Files.writeString(dir.resolve("one.txt"), key.getSecretKey().toBytes().toHexString());
    final Path fees =
        Files.writeString(
            dir.resolve("fees.json"), "{\"" + pubKey + "\":\"0x" + "0a".repeat(20) + "\"}");
    final Path output = dir.resolve("fees.bundle.json");
    assertThat(
            parser.parseCommandLine(
                "enclave",
                "seal",
                "--platform=dev",
                "--dev-master-key-file=" + masterKeyFile(),
                "--raw-keys-file=" + raw,
                "--network=mainnet",
                "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
                "--allow-voluntary-exits",
                "--allow-deposits",
                "--fee-recipients-file=" + fees,
                "--output=" + output))
        .as(commandError.toString())
        .isZero();
    final KeySettings settings = KeyBundleFile.read(output).keys().getFirst().settings();
    assertThat(settings.allowsVoluntaryExits()).isTrue();
    assertThat(settings.allowsDeposits()).isTrue();
    assertThat(settings.pinnedFeeRecipient())
        .hasValue(ByteVector.of(HexFormat.of().parseHex("0a".repeat(20))));
  }

  private static Stream<Arguments> malformedFeeRecipientsFiles() {
    final String pubKey = "0x" + "01".repeat(48);
    final String address = "0x" + "0a".repeat(20);
    return Stream.of(
        Arguments.of("{\"0x01\":\"" + address + "\"}", "public key: expected 48 bytes"),
        Arguments.of("{\"" + pubKey + "\":\"0x0a\"}", "fee recipient: expected 20 bytes"),
        Arguments.of("{\"0x" + "zz".repeat(48) + "\":\"" + address + "\"}", "not hex"),
        Arguments.of("{\"" + pubKey + "\":12}", "must be a hex string"),
        Arguments.of("{\"" + pubKey + "\":\"0x" + "00".repeat(20) + "\"}", "zero address"),
        Arguments.of("[]", "must hold a JSON object"),
        Arguments.of("not json", "cannot read"));
  }

  @ParameterizedTest
  @MethodSource("malformedFeeRecipientsFiles")
  void sealRefusesAMalformedFeeRecipientsFile(final String content, final String message)
      throws IOException {
    final Path fees = Files.writeString(dir.resolve("fees.json"), content);
    assertThat(
            parser.parseCommandLine(
                sealArgs(
                        "--network=mainnet",
                        "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
                        "--fee-recipients-file=" + fees)
                    .toArray(String[]::new)))
        .isNotZero();
    assertThat(commandError.toString()).contains("--fee-recipients-file").contains(message);
    assertThat(dir.resolve("args.bundle.json")).doesNotExist();
  }

  @Test
  void sealRefusesAFeeRecipientForAKeyThatIsNotSealed() throws IOException {
    final Path fees =
        Files.writeString(
            dir.resolve("fees.json"),
            "{\"0x" + "01".repeat(48) + "\":\"0x" + "0a".repeat(20) + "\"}");
    assertThat(
            parser.parseCommandLine(
                sealArgs(
                        "--network=mainnet",
                        "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
                        "--fee-recipients-file=" + fees)
                    .toArray(String[]::new)))
        .isNotZero();
    assertThat(commandError.toString()).contains("not one of the keys being sealed");
    assertThat(dir.resolve("args.bundle.json")).doesNotExist();
  }

  @Test
  void sealRefusesAMalformedGenesisValidatorsRoot() throws IOException {
    assertThat(
            parser.parseCommandLine(
                sealArgs("--network=mainnet", "--genesis-validators-root=0x1234")
                    .toArray(String[]::new)))
        .isNotZero();
    assertThat(commandError.toString()).contains("--genesis-validators-root: expected 32 bytes");
  }

  @Test
  void sealForTheDevPlatformNeedsAMasterKey() {
    final int result =
        parser.parseCommandLine(
            "enclave",
            "seal",
            "--network=mainnet",
            "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
            "--platform=dev",
            "--raw-keys-file=" + dir.resolve("keys.txt"),
            "--output=" + dir.resolve("out.json"));
    assertThat(result).isNotZero();
    assertThat(commandError.toString())
        .contains("--dev-master-key-file is required for --platform=dev");
  }

  @Test
  void sealNeedsARegionForAKmsAlias() {
    final int result =
        parser.parseCommandLine(
            "enclave",
            "seal",
            "--network=mainnet",
            "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
            "--aws-kms-key-id=alias/validators",
            "--raw-keys-file=" + dir.resolve("keys.txt"),
            "--output=" + dir.resolve("out.json"));
    assertThat(result).isNotZero();
    assertThat(commandError.toString())
        .contains("--aws-region is required unless --aws-kms-key-id is an ARN");
  }

  @Test
  void sealRefusesARegionThatDoesNotMatchTheKeyArn() {
    final int result =
        parser.parseCommandLine(
            "enclave",
            "seal",
            "--network=mainnet",
            "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
            "--aws-kms-key-id=arn:aws:kms:eu-west-1:111122223333:key/abc",
            "--aws-region=us-east-1",
            "--raw-keys-file=" + dir.resolve("keys.txt"),
            "--output=" + dir.resolve("out.json"));
    assertThat(result).isNotZero();
    assertThat(commandError.toString())
        .contains("--aws-region us-east-1 does not match the region eu-west-1 of --aws-kms-key-id");
  }

  @Test
  void sealRefusesAMalformedKeyArn() {
    final int result =
        parser.parseCommandLine(
            "enclave",
            "seal",
            "--network=mainnet",
            "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
            "--aws-kms-key-id=arn:aws:s3:eu-west-1:111122223333:bucket/x",
            "--raw-keys-file=" + dir.resolve("keys.txt"),
            "--output=" + dir.resolve("out.json"));
    assertThat(result).isNotZero();
    assertThat(commandError.toString())
        .contains("--aws-kms-key-id: Not a KMS key ARN: arn:aws:s3:eu-west-1");
  }

  @Test
  void sealNeedsAKeySource() {
    final int result =
        parser.parseCommandLine(
            "enclave",
            "seal",
            "--network=mainnet",
            "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
            "--platform=dev",
            "--dev-master-key-file=" + dir.resolve("m"),
            "--output=" + dir.resolve("out.json"));
    assertThat(result).isNotZero();
    assertThat(commandError.toString())
        .contains("One of --keystores-path or --raw-keys-file is required");
  }

  @Test
  void sealForTheDevPlatformRefusesAKmsKey() throws IOException {
    final int result =
        parser.parseCommandLine(
            "enclave",
            "seal",
            "--network=mainnet",
            "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
            "--platform=dev",
            "--dev-master-key-file=" + masterKeyFile(),
            "--aws-kms-key-id=arn:aws:kms:eu-west-1:111122223333:key/abc",
            "--raw-keys-file=" + dir.resolve("keys.txt"),
            "--output=" + dir.resolve("out.json"));
    assertThat(result).isNotZero();
    assertThat(commandError.toString())
        .contains("--aws-kms-key-id is not used with --platform=dev");
    assertThat(dir.resolve("out.json")).doesNotExist();
  }

  @Test
  void sealForAwsNitroRefusesADevMasterKey() throws IOException {
    final int result =
        parser.parseCommandLine(
            "enclave",
            "seal",
            "--network=mainnet",
            "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
            "--aws-kms-key-id=arn:aws:kms:eu-west-1:111122223333:key/abc",
            "--dev-master-key-file=" + masterKeyFile(),
            "--raw-keys-file=" + dir.resolve("keys.txt"),
            "--output=" + dir.resolve("out.json"));
    assertThat(result).isNotZero();
    assertThat(commandError.toString())
        .contains("--dev-master-key-file is not used with --platform=aws-nitro");
  }

  @Test
  void usageErrorsOfTheEnclaveToolsKeepStdoutEmpty() {
    final int result = parser.parseCommandLine("enclave", "status", "--address=bad");
    assertThat(result).isNotZero();
    assertThat(commandOutput.toString()).isEmpty();
    assertThat(commandError.toString()).contains("Error parsing parameters").contains("Usage:");
  }

  @Test
  void configFileErrorsOfTheEnclaveToolsKeepStdoutEmpty() throws IOException {
    final int missing =
        parser.parseCommandLine(
            "--config-file=" + dir.resolve("missing.yaml"), "enclave", "status", address());
    assertThat(missing).isNotZero();
    assertThat(commandOutput.toString()).isEmpty();
    assertThat(commandError.toString()).contains("File not found").contains("Usage:");

    final Path typo =
        Files.writeString(dir.resolve("typo.yaml"), "enclave.status.adress: \"tcp:h:1\"\n");
    final int unknownKey =
        parser.parseCommandLine("--config-file=" + typo, "enclave", "status", address());
    assertThat(unknownKey).isNotZero();
    assertThat(commandOutput.toString()).isEmpty();
    assertThat(commandError.toString()).contains("enclave.status.adress");
  }

  @Test
  void refusesATimeoutTheClientCannotTakeBeforeDoingAnyWork() throws IOException {
    final Path bundle = sealDev(FakeEnclaveSigner.randomKeys(1));
    final int result =
        parser.parseCommandLine(
            "enclave",
            "provision",
            address(),
            "--bundle=" + bundle,
            "--dev-master-key-file=" + masterKeyFile(),
            "--response-timeout-seconds=3000000");
    assertThat(result).isNotZero();
    assertThat(commandError.toString())
        .contains("--response-timeout-seconds must be at most 2147483, not 3000000");
    assertThat(enclave.keyCount()).isZero();
  }

  @Test
  void statusRefusesANegativeMinimumKeyCount() {
    final int result = parser.parseCommandLine("enclave", "status", address(), "--min-keys=-1");
    assertThat(result).isNotZero();
    assertThat(commandError.toString()).contains("--min-keys must be at least 0, not -1");
    assertThat(commandOutput.toString()).isEmpty();
  }

  @Test
  void statusKeepsToTheWaitWhenTheEnclaveNeverAnswers() {
    enclave.setSilent(true);
    final long start = System.nanoTime();
    final int result =
        parser.parseCommandLine(
            "enclave", "status", address(), "--wait-seconds=1", "--response-timeout-seconds=60");
    assertThat(result).isEqualTo(1);
    // the 60 second response timeout does not carry the request past the wait
    assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(10));
    assertThat(commandError.toString())
        .isEqualToNormalizingNewlines(
            "Error: the enclave did not answer STATUS before the end of the 1 second wait\n");
  }

  @Test
  void statusWaitsForASlowAnswerUpToTheResponseTimeout() {
    enclave.setSilent(true);
    final long start = System.nanoTime();
    final int result =
        parser.parseCommandLine("enclave", "status", address(), "--response-timeout-seconds=3");
    assertThat(result).isEqualTo(1);
    // longer than the 2 second connect timeout: the answer is given the response timeout
    assertThat(Duration.ofNanos(System.nanoTime() - start)).isGreaterThan(Duration.ofMillis(2900));
    assertThat(commandError.toString()).contains("did not answer within 3000 ms");
  }

  @Test
  void sealNeedsKeystoresForAPasswordOption() {
    final int result =
        parser.parseCommandLine(
            "enclave",
            "seal",
            "--network=mainnet",
            "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
            "--raw-keys-file=" + dir.resolve("keys.txt"),
            "--keystores-password-file=" + dir.resolve("pw.txt"),
            "--output=" + dir.resolve("out.json"));
    assertThat(result).isNotZero();
    assertThat(commandError.toString())
        .contains("--keystores-password-file and --keystores-passwords-path need --keystores-path");
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void sealNeedsExactlyOnePasswordOptionForKeystores(final boolean both) {
    final List<String> args =
        new ArrayList<>(
            List.of(
                "enclave",
                "seal",
                "--network=mainnet",
                "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
                "--keystores-path=" + dir.resolve("keys"),
                "--output=" + dir.resolve("out.json")));
    if (both) {
      args.add("--keystores-password-file=" + dir.resolve("pw.txt"));
      args.add("--keystores-passwords-path=" + dir.resolve("pw"));
    }
    final int result = parser.parseCommandLine(args.toArray(String[]::new));
    assertThat(result).isNotZero();
    assertThat(commandError.toString())
        .contains(
            "--keystores-path needs exactly one of --keystores-password-file or"
                + " --keystores-passwords-path");
  }

  @Test
  void sealRefusesAnUnknownPlatform() {
    final int result =
        parser.parseCommandLine(
            "enclave",
            "seal",
            "--network=mainnet",
            "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
            "--platform=sgx",
            "--raw-keys-file=" + dir.resolve("keys.txt"),
            "--output=" + dir.resolve("out.json"));
    assertThat(result).isNotZero();
    assertThat(commandError.toString()).contains("--platform: Unknown platform: sgx");
  }

  @Test
  void statusFailsWhenTooFewKeysAreLoaded() {
    final int result = parser.parseCommandLine("enclave", "status", address(), "--min-keys=1");
    assertThat(result).isEqualTo(1);
    assertThat(commandError.toString())
        .contains("Error: the enclave holds 0 keys, expected at least 1");
  }

  @RepeatedTest(3)
  void statusReportsTheLastAnswerWhenTheWaitEnds() {
    final int result =
        parser.parseCommandLine("enclave", "status", address(), "--min-keys=1", "--wait-seconds=1");
    assertThat(result).isEqualTo(1);
    // not "did not answer STATUS": the enclave answered, it just holds too few keys
    assertThat(commandError.toString())
        .isEqualToNormalizingNewlines("Error: the enclave holds 0 keys, expected at least 1\n");
  }

  @Test
  void statusWaitsUntilEnoughKeysAreLoaded() {
    final BLSKeyPair key = FakeEnclaveSigner.randomKeys(1).get(0);
    CompletableFuture.runAsync(
        () -> enclave.hold(key), CompletableFuture.delayedExecutor(1, TimeUnit.SECONDS));
    final int result =
        parser.parseCommandLine(
            "enclave", "status", address(), "--min-keys=1", "--wait-seconds=10");
    assertThat(result).as(commandError.toString()).isZero();
    assertThat(commandOutput.toString()).contains("keys 1");
  }

  @Test
  void provisionChecksTheAddressBeforeReadingTheBundle() {
    final int result =
        parser.parseCommandLine(
            "enclave", "provision", "--address=nowhere", "--bundle=" + dir.resolve("missing"));
    assertThat(result).isNotZero();
    assertThat(commandError.toString())
        .startsWith("Error parsing parameters: ")
        .doesNotContain("missing");
  }

  @Test
  void sealAtDebugLevelLogsToStderrWithoutTheDataKey() throws IOException {
    final byte[] dataKey = new byte[32];
    Arrays.fill(dataKey, (byte) 0x5a);
    final String plaintext = Base64.getEncoder().encodeToString(dataKey);
    final String keyArn = "arn:aws:kms:us-east-1:111122223333:key/test";
    // stands in for KMS GenerateDataKey, whose answer carries the plaintext data key
    final HttpServer kms =
        HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    kms.createContext(
        "/",
        exchange -> {
          exchange.getRequestBody().readAllBytes();
          final byte[] body =
              ("{\"KeyId\":\""
                      + keyArn
                      + "\",\"Plaintext\":\""
                      + plaintext
                      + "\",\"CiphertextBlob\":\"AQID\"}")
                  .getBytes(StandardCharsets.UTF_8);
          exchange.getResponseHeaders().add("Content-Type", "application/x-amz-json-1.1");
          exchange.sendResponseHeaders(200, body.length);
          exchange.getResponseBody().write(body);
          exchange.close();
        });
    kms.start();
    final Map<String, String> properties =
        Map.of(
            "aws.endpointUrlKms", "http://127.0.0.1:" + kms.getAddress().getPort(),
            "aws.accessKeyId", "test",
            "aws.secretAccessKey", "test");
    properties.forEach(System::setProperty);
    try {
      final Path raw =
          Files.writeString(
              dir.resolve("raw.txt"),
              FakeEnclaveSigner.randomKeys(1).get(0).getSecretKey().toBytes().toHexString());
      final int result =
          parser.parseCommandLine(
              "--logging=DEBUG",
              "enclave",
              "seal",
              "--network=mainnet",
              "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
              "--aws-kms-key-id=" + keyArn,
              "--raw-keys-file=" + raw,
              "--output=" + dir.resolve("out.json"));
      assertThat(result).as(commandError.toString()).isZero();
      assertThat(commandOutput.toString()).startsWith("Sealed 1 keys").doesNotContain("DEBUG");
      assertThat(commandError.toString()).contains("DEBUG").doesNotContain(plaintext);
    } finally {
      properties.keySet().forEach(System::clearProperty);
      kms.stop(0);
    }
  }

  @Test
  void saysWhatIsWrongWithAMissingFile() {
    final Path missing = dir.resolve("missing.json");
    final int result =
        parser.parseCommandLine("enclave", "provision", address(), "--bundle=" + missing);
    assertThat(result).isEqualTo(1);
    assertThat(commandError.toString())
        .isEqualToNormalizingNewlines("Error: no such file " + missing + "\n");
  }

  @Test
  void aConfigFileCanSupplyTheRequiredOptions() throws IOException {
    final Path raw =
        Files.writeString(
            dir.resolve("raw.txt"),
            FakeEnclaveSigner.randomKeys(1).get(0).getSecretKey().toBytes().toHexString());
    final Path bundle = dir.resolve("from-config.bundle.json");
    final Path config =
        Files.writeString(
            dir.resolve("config.yaml"),
            "enclave.seal.output: \""
                + bundle
                + "\"\nenclave.status.address: \""
                + enclave.address()
                + "\"\n");
    final int sealed =
        parser.parseCommandLine(
            "--config-file=" + config,
            "enclave",
            "seal",
            "--network=mainnet",
            "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
            "--platform=dev",
            "--dev-master-key-file=" + masterKeyFile(),
            "--raw-keys-file=" + raw);
    assertThat(sealed).as(commandError.toString()).isZero();
    assertThat(bundle).exists();

    final int status = parser.parseCommandLine("--config-file=" + config, "enclave", "status");
    assertThat(status).as(commandError.toString()).isZero();
    assertThat(commandOutput.toString()).contains("platform dev");
  }

  @Test
  void requiredOptionsAreStillRequired() {
    assertThat(parser.parseCommandLine("enclave", "status")).isNotZero();
    assertThat(commandError.toString()).contains("Missing required option: '--address=<ADDRESS>'");
    assertThat(parser.parseCommandLine("enclave", "provision", address())).isNotZero();
    assertThat(commandError.toString()).contains("Missing required option: '--bundle=<FILE>'");
    assertThat(
            parser.parseCommandLine(
                "enclave", "seal", "--platform=dev", "--raw-keys-file=" + dir.resolve("k")))
        .isNotZero();
    assertThat(commandError.toString()).contains("Missing required option: '--output=<FILE>'");
    assertThat(commandOutput.toString()).isEmpty();
  }

  @Test
  void statusSaysWhyTheEnclaveIsUnreachable() {
    final int result = parser.parseCommandLine("enclave", "status", "--address=tcp:127.0.0.1:1");
    assertThat(result).isEqualTo(1);
    assertThat(commandError.toString())
        .startsWith("Error: Enclave signer unavailable: ")
        .containsIgnoringCase("refused");
  }

  @Test
  void statusDoesNotWaitOnAHostNameThatDoesNotResolve() {
    final long start = System.nanoTime();
    // .invalid never resolves (RFC 6761)
    final int result =
        parser.parseCommandLine(
            "enclave", "status", "--address=tcp:no-such-host.invalid:5000", "--wait-seconds=120");
    assertThat(result).isEqualTo(1);
    // well short of the wait, which cannot fix the name
    assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(60));
    assertThat(commandError.toString())
        .startsWith("Error: Enclave signer unavailable: ")
        .contains("no-such-host.invalid");
  }

  @Test
  void statusKeepsWaitingWhileNothingListens() {
    final long start = System.nanoTime();
    final int result =
        parser.parseCommandLine(
            "enclave", "status", "--address=tcp:127.0.0.1:1", "--wait-seconds=2");
    assertThat(result).isEqualTo(1);
    // a refused connect may succeed later, so the whole wait is used
    assertThat(Duration.ofNanos(System.nanoTime() - start)).isGreaterThan(Duration.ofMillis(1900));
    assertThat(commandError.toString()).containsIgnoringCase("refused");
  }

  @Test
  void sealChecksTheOutputDirectoryBeforeReadingTheKeys() throws IOException {
    final Path output = dir.resolve("no-such-directory").resolve("out.json");
    final int result =
        parser.parseCommandLine(
            "enclave",
            "seal",
            "--network=mainnet",
            "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
            "--platform=dev",
            "--dev-master-key-file=" + masterKeyFile(),
            "--raw-keys-file=" + Files.writeString(dir.resolve("bad-keys.txt"), "not a key\n"),
            "--output=" + output);
    assertThat(result).isEqualTo(1);
    // not the bad keys file, which is only read afterwards
    assertThat(commandError.toString())
        .isEqualToNormalizingNewlines(
            "Error: Cannot write bundle "
                + output
                + ": no such directory "
                + output.getParent()
                + "\n");
  }

  @Test
  void sealSaysWhichKeySourceIsMissing() throws IOException {
    final Path typo = dir.resolve("keystorse");
    final int result =
        parser.parseCommandLine(
            "enclave",
            "seal",
            "--network=mainnet",
            "--genesis-validators-root=" + GENESIS_VALIDATORS_ROOT,
            "--platform=dev",
            "--dev-master-key-file=" + masterKeyFile(),
            "--keystores-path=" + typo,
            "--keystores-password-file=" + masterKeyFile(),
            "--output=" + dir.resolve("out.json"));
    assertThat(result).isEqualTo(1);
    assertThat(commandError.toString())
        .isEqualToNormalizingNewlines(
            "Error: Keystores directory " + typo + " does not exist or is not a directory\n");
  }

  @Test
  void printsTheStackTraceWhenDebugging() {
    final int result =
        parser.parseCommandLine(
            "--logging=DEBUG",
            "enclave",
            "provision",
            address(),
            "--bundle=" + dir.resolve("missing.json"));
    assertThat(result).isEqualTo(1);
    assertThat(commandError.toString()).contains("java.nio.file.NoSuchFileException");
  }

  @Test
  void toolsPrintTheVersionAndHelp() {
    assertThat(parser.parseCommandLine("enclave", "seal", "--version")).isZero();
    assertThat(commandOutput.toString()).isNotBlank();
    assertThat(parser.parseCommandLine("enclave", "status", "help")).isZero();
    assertThat(commandOutput.toString()).contains("Usage: web3signer enclave status");
  }

  @Test
  void enclaveWithoutAToolFails() {
    assertThat(parser.parseCommandLine("enclave")).isNotZero();
    assertThat(commandError.toString()).contains("Missing required subcommand");
  }

  @Test
  void statusFailsWhenNothingListens() {
    final int result = parser.parseCommandLine("enclave", "status", "--address=tcp:127.0.0.1:1");
    assertThat(result).isEqualTo(1);
    assertThat(commandError.toString()).contains("Error:");
  }

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      value = {
        "--wait-seconds=-1|--wait-seconds must be at least 0, not -1",
        "--response-timeout-seconds=0|--response-timeout-seconds must be at least 1, not 0"
      })
  void provisionRefusesAnInvalidTimeout(final String option, final String error) {
    final int result =
        parser.parseCommandLine(
            "enclave", "provision", address(), "--bundle=" + dir.resolve("b.json"), option);
    assertThat(result).isNotZero();
    assertThat(commandError.toString()).contains(error);
  }

  @Test
  void statusRefusesANegativeWait() {
    final int result = parser.parseCommandLine("enclave", "status", address(), "--wait-seconds=-1");
    assertThat(result).isNotZero();
    assertThat(commandError.toString()).contains("--wait-seconds must be at least 0, not -1");
  }
}
