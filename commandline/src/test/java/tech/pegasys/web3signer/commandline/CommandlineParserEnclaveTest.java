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
import tech.pegasys.web3signer.commandline.subcommands.EnclaveProvisionSubCommand;
import tech.pegasys.web3signer.enclave.host.FakeEnclaveSigner;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.enclave.transport.Listener;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki.ClientFiles;
import tech.pegasys.web3signer.signing.config.EnclavePublicKeyFile;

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
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import com.sun.net.httpserver.HttpServer;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import picocli.CommandLine;

class CommandlineParserEnclaveTest {
  private static final String TRUST_OPTION =
      "--trust-certificate-file=" + TestChannelPki.shared().clientFiles().caCertificate();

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

  private Path enclavePublicKeyFile() {
    return dir.resolve("enclave-public-key.pem");
  }

  /**
   * {@code args}, then the TLS options that provision requires: the test PKI's client, and {@link
   * #enclavePublicKeyFile()}.
   */
  private String[] withTls(final String... args) {
    final ClientFiles files = TestChannelPki.shared().clientFiles();
    return Stream.concat(
            Arrays.stream(args),
            Stream.of(
                "--tls-keystore-file=" + files.keyStore(),
                "--tls-keystore-password-file=" + files.keyStorePasswordFile(),
                "--enclave-public-key-file=" + enclavePublicKeyFile()))
        .toArray(String[]::new);
  }

  /** {@code args}, then the TLS keystore options that status requires: the test PKI's client. */
  private static String[] withKeystore(final String... args) {
    final ClientFiles files = TestChannelPki.shared().clientFiles();
    return Stream.concat(
            Arrays.stream(args),
            Stream.of(
                "--tls-keystore-file=" + files.keyStore(),
                "--tls-keystore-password-file=" + files.keyStorePasswordFile()))
        .toArray(String[]::new);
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
                TRUST_OPTION,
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
            withTls(
                "enclave",
                "provision",
                address(),
                "--bundle=" + bundle,
                "--dev-master-key-file=" + masterKeyFile()));
    assertThat(provisioned).as(commandError.toString()).isZero();
    assertThat(commandOutput.toString())
        .contains(
            "0 duplicates, 0 rejected of 2; the enclave holds 2 keys; the enclave's TLS public key"
                + " is in "
                + enclavePublicKeyFile());
    assertThat(keys).allMatch(enclave::holds);
    assertThat(EnclavePublicKeyFile.read(enclavePublicKeyFile())).isEqualTo(enclave.tlsPublicKey());
    assertThat(enclave.trustCertificate()).contains(TestChannelPki.shared().ca());

    assertThat(
            parser.parseCommandLine(withKeystore("enclave", "status", address(), "--min-keys=2")))
        .isZero();
    assertThat(commandOutput.toString())
        .contains("platform dev")
        .contains("keys 2")
        .contains("trust certificate installed")
        .doesNotContain("Starting Web3Signer version");
  }

  @Test
  void provisioningADevBundleWithTheKeyPolicyCheckFails() throws IOException {
    final Path bundle = sealDev(FakeEnclaveSigner.randomKeys(1));
    final int result =
        parser.parseCommandLine(
            withTls(
                "enclave",
                "provision",
                address(),
                "--bundle=" + bundle,
                "--dev-master-key-file=" + masterKeyFile(),
                "--verify-key-policy=true"));
    assertThat(result).isEqualTo(1);
    assertThat(commandError.toString()).contains("it has no key policy to check");
    assertThat(enclave.keyCount()).isZero();
    assertThat(enclavePublicKeyFile()).doesNotExist();
  }

  @Test
  void aPublicKeyFileThatCannotBeWrittenFailsBeforeTheKeyRelease() throws IOException {
    final Path bundle = sealDev(FakeEnclaveSigner.randomKeys(1));
    final ClientFiles files = TestChannelPki.shared().clientFiles();
    final Path unwritable = dir.resolve("missing").resolve("enclave-public-key.pem");
    final int result =
        parser.parseCommandLine(
            "enclave",
            "provision",
            address(),
            "--bundle=" + bundle,
            "--dev-master-key-file=" + masterKeyFile(),
            "--tls-keystore-file=" + files.keyStore(),
            "--tls-keystore-password-file=" + files.keyStorePasswordFile(),
            "--enclave-public-key-file=" + unwritable);
    assertThat(result).isEqualTo(1);
    assertThat(commandError.toString())
        .contains("Cannot write " + unwritable + ": no such directory " + dir.resolve("missing"));
    assertThat(enclave.unwrapRequests()).isZero();
    assertThat(enclave.keyCount()).isZero();
  }

  @Test
  void aClientCertificateTheTrustCertificateRefusesFailsBeforeTheKeyRelease() throws IOException {
    final Path bundle = sealDev(FakeEnclaveSigner.randomKeys(1));
    // issued by another CA than the bundle's trust certificate
    final ClientFiles other = TestChannelPki.create().clientFiles();
    final int result =
        parser.parseCommandLine(
            "enclave",
            "provision",
            address(),
            "--bundle=" + bundle,
            "--dev-master-key-file=" + masterKeyFile(),
            "--tls-keystore-file=" + other.keyStore(),
            "--tls-keystore-password-file=" + other.keyStorePasswordFile(),
            "--enclave-public-key-file=" + enclavePublicKeyFile());
    assertThat(result).isEqualTo(1);
    assertThat(commandError.toString())
        .contains(
            "The enclave would refuse the trust certificate in "
                + bundle
                + " for the client certificate in "
                + other.keyStore()
                + ": PKIX path");
    assertThat(enclave.unwrapRequests()).isZero();
    assertThat(enclave.trustCertificate()).isEmpty();
  }

  /**
   * The bundle's trust certificate is a CA certificate, and the client presents that certificate
   * itself, with the CA's key: accepted, as by the JDK, although its key usage allows certificate
   * signing only.
   */
  @Test
  void aCaCertificateProvisionsAsItsOwnTrustCertificate() throws IOException {
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(1);
    final Path bundle = sealDev(keys);
    final Path keyStore =
        TestChannelPki.shared()
            .writeKeyStore(TestChannelPki.shared().caIdentity(), dir.resolve("ca.p12"));
    final int result =
        parser.parseCommandLine(
            "enclave",
            "provision",
            address(),
            "--bundle=" + bundle,
            "--dev-master-key-file=" + masterKeyFile(),
            "--tls-keystore-file=" + keyStore,
            "--tls-keystore-password-file=" + keyStore.resolveSibling("ca.p12.password"),
            "--enclave-public-key-file=" + enclavePublicKeyFile());
    assertThat(result).as(commandError.toString()).isZero();
    assertThat(keys).allMatch(enclave::holds);
    assertThat(enclave.trustCertificate()).contains(TestChannelPki.shared().ca());
  }

  @Test
  void provisioningADevBundleNeedsTheMasterKey() throws IOException {
    final Path bundle = sealDev(FakeEnclaveSigner.randomKeys(1));
    final int result =
        parser.parseCommandLine(withTls("enclave", "provision", address(), "--bundle=" + bundle));
    assertThat(result).isNotZero();
    assertThat(commandError.toString())
        .contains("--dev-master-key-file is required for a bundle sealed with --platform=dev");
  }

  @Test
  void sealForTheDevPlatformNeedsAMasterKey() {
    final int result =
        parser.parseCommandLine(
            "enclave",
            "seal",
            TRUST_OPTION,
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
            TRUST_OPTION,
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
            TRUST_OPTION,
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
            TRUST_OPTION,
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
            TRUST_OPTION,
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
            TRUST_OPTION,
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
            TRUST_OPTION,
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
    final int result = parser.parseCommandLine(withKeystore("enclave", "status", "--address=bad"));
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
            withTls(
                "enclave",
                "provision",
                address(),
                "--bundle=" + bundle,
                "--dev-master-key-file=" + masterKeyFile(),
                "--response-timeout-seconds=3000000"));
    assertThat(result).isNotZero();
    assertThat(commandError.toString())
        .contains("--response-timeout-seconds must be at most 2147483, not 3000000");
    assertThat(enclave.keyCount()).isZero();
  }

  @Test
  void provisionWaitsLongerByDefaultThanTheEnclaveMayTakeToLoadKeys() {
    final int responseTimeoutSeconds =
        new CommandLine(new EnclaveProvisionSubCommand())
            .getCommandSpec()
            .findOption("--response-timeout-seconds")
            .getValue();
    // a slow LOAD_KEYS that the enclave still finishes must not time out on the host first
    assertThat(Duration.ofSeconds(responseTimeoutSeconds))
        .isGreaterThan(Protocol.LOAD_KEYS_TIME_LIMIT);
  }

  @Test
  void statusRefusesANegativeMinimumKeyCount() {
    final int result =
        parser.parseCommandLine(withKeystore("enclave", "status", address(), "--min-keys=-1"));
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
            withKeystore(
                "enclave",
                "status",
                address(),
                "--wait-seconds=1",
                "--response-timeout-seconds=60"));
    assertThat(result).isEqualTo(1);
    // the 60 second response timeout does not carry the request past the wait
    assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(10));
    assertThat(commandError.toString())
        .isEqualToNormalizingNewlines(
            "Error: the enclave did not answer STATUS before the end of the 1 second wait\n");
  }

  @Test
  void statusKeepsToTheWaitWhenTheTlsHandshakeNeverEnds() throws IOException {
    // listens and never accepts: the connect succeeds, the TLS handshake never gets an answer
    try (Listener silent = EnclaveAddress.tcp("127.0.0.1", 0).listen()) {
      final long start = System.nanoTime();
      final int result =
          parser.parseCommandLine(
              withKeystore(
                  "enclave",
                  "status",
                  "--address=" + silent.address(),
                  "--wait-seconds=1",
                  "--response-timeout-seconds=60"));
      assertThat(result).isEqualTo(1);
      // the 60 second response timeout does not carry the handshake past the wait
      assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(10));
      assertThat(commandError.toString())
          .isEqualToNormalizingNewlines(
              "Error: the enclave did not answer STATUS before the end of the 1 second wait\n");
    }
  }

  @Test
  void statusShowsWhetherATrustCertificateIsInstalled() {
    assertThat(parser.parseCommandLine(withKeystore("enclave", "status", address()))).isZero();
    assertThat(commandOutput.toString()).contains("trust certificate not installed");

    enclave.installTrust(TestChannelPki.shared().ca());
    assertThat(parser.parseCommandLine(withKeystore("enclave", "status", address()))).isZero();
    assertThat(commandOutput.toString()).contains("trust certificate installed");
  }

  @Test
  void statusFailsAtOnceWhenTheEnclaveRefusesTheClientCertificate() {
    enclave.installTrust(TestChannelPki.create().ca());
    final long start = System.nanoTime();
    final int result =
        parser.parseCommandLine(withKeystore("enclave", "status", address(), "--wait-seconds=60"));
    assertThat(result).isEqualTo(1);
    // waiting cannot help
    assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(30));
    assertThat(commandError.toString())
        .startsWith("Error: The enclave signer does not accept this client certificate");
  }

  @Test
  void statusNeedsTheTlsKeystoreAndItsPassword() {
    final ClientFiles files = TestChannelPki.shared().clientFiles();
    assertThat(parser.parseCommandLine("enclave", "status", address())).isNotZero();
    assertThat(commandError.toString())
        .contains("Missing required option: '--tls-keystore-file=<FILE>'");
    assertThat(
            parser.parseCommandLine(
                "enclave", "status", address(), "--tls-keystore-file=" + files.keyStore()))
        .isNotZero();
    assertThat(commandError.toString())
        .contains("Missing required option: '--tls-keystore-password-file=<FILE>'");
    assertThat(commandOutput.toString()).isEmpty();
  }

  @Test
  void statusWaitsForASlowAnswerUpToTheResponseTimeout() {
    enclave.setSilent(true);
    final long start = System.nanoTime();
    final int result =
        parser.parseCommandLine(
            withKeystore("enclave", "status", address(), "--response-timeout-seconds=3"));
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
            TRUST_OPTION,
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
                TRUST_OPTION,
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
            TRUST_OPTION,
            "--platform=sgx",
            "--raw-keys-file=" + dir.resolve("keys.txt"),
            "--output=" + dir.resolve("out.json"));
    assertThat(result).isNotZero();
    assertThat(commandError.toString()).contains("--platform: Unknown platform: sgx");
  }

  @Test
  void statusFailsWhenTooFewKeysAreLoaded() {
    final int result =
        parser.parseCommandLine(withKeystore("enclave", "status", address(), "--min-keys=1"));
    assertThat(result).isEqualTo(1);
    assertThat(commandError.toString())
        .contains("Error: the enclave holds 0 keys, expected at least 1");
  }

  @RepeatedTest(3)
  void statusReportsTheLastAnswerWhenTheWaitEnds() {
    final int result =
        parser.parseCommandLine(
            withKeystore("enclave", "status", address(), "--min-keys=1", "--wait-seconds=1"));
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
            withKeystore("enclave", "status", address(), "--min-keys=1", "--wait-seconds=10"));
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
  void sealAtDebugLevelLogsToStderrWithoutTheDataKeyOrSessionToken() throws IOException {
    final byte[] dataKey = new byte[32];
    Arrays.fill(dataKey, (byte) 0x5a);
    final String plaintext = Base64.getEncoder().encodeToString(dataKey);
    final String keyArn = "arn:aws:kms:us-east-1:111122223333:key/test";
    final String sessionToken = "sessiontokendeadbeefsessiontoken";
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
            "aws.endpointUrlKms",
            "http://127.0.0.1:" + kms.getAddress().getPort(),
            "aws.accessKeyId",
            "test",
            "aws.secretAccessKey",
            "test",
            "aws.sessionToken",
            sessionToken);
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
              TRUST_OPTION,
              "--aws-kms-key-id=" + keyArn,
              "--raw-keys-file=" + raw,
              "--output=" + dir.resolve("out.json"));
      assertThat(result).as(commandError.toString()).isZero();
      assertThat(commandOutput.toString()).startsWith("Sealed 1 keys").doesNotContain("DEBUG");
      assertThat(commandError.toString())
          .contains("DEBUG")
          .doesNotContain(plaintext)
          .doesNotContain(sessionToken);
    } finally {
      properties.keySet().forEach(System::clearProperty);
      kms.stop(0);
    }
  }

  @Test
  void saysWhatIsWrongWithAMissingFile() {
    final Path missing = dir.resolve("missing.json");
    final int result =
        parser.parseCommandLine(withTls("enclave", "provision", address(), "--bundle=" + missing));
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
    final ClientFiles files = TestChannelPki.shared().clientFiles();
    final Path config =
        Files.writeString(
            dir.resolve("config.yaml"),
            "enclave.seal.output: \""
                + bundle
                + "\"\nenclave.status.address: \""
                + enclave.address()
                + "\"\nenclave.status.tls-keystore-file: \""
                + files.keyStore()
                + "\"\nenclave.status.tls-keystore-password-file: \""
                + files.keyStorePasswordFile()
                + "\"\n");
    final int sealed =
        parser.parseCommandLine(
            "--config-file=" + config,
            "enclave",
            "seal",
            TRUST_OPTION,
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
  void sealNeedsExactlyOneTrustCertificate() throws IOException {
    final Path raw = Files.writeString(dir.resolve("raw.txt"), "");
    final String[] seal = {
      "enclave",
      "seal",
      "--platform=dev",
      "--dev-master-key-file=" + masterKeyFile(),
      "--raw-keys-file=" + raw,
      "--output=" + dir.resolve("out.json")
    };
    assertThat(parser.parseCommandLine(seal)).isNotZero();
    assertThat(commandError.toString())
        .contains("Missing required option: '--trust-certificate-file=<FILE>'");

    final Path ca = TestChannelPki.shared().clientFiles().caCertificate();
    final Path two =
        Files.writeString(dir.resolve("two.pem"), Files.readString(ca) + Files.readString(ca));
    final Path none = Files.writeString(dir.resolve("none.pem"), "");
    for (final Path file : List.of(two, none)) {
      final String[] withFile = Arrays.copyOf(seal, seal.length + 1);
      withFile[seal.length] = "--trust-certificate-file=" + file;
      assertThat(parser.parseCommandLine(withFile)).isNotZero();
      assertThat(commandError.toString())
          .contains("--trust-certificate-file must hold exactly one certificate");
    }
    assertThat(dir.resolve("out.json")).doesNotExist();
  }

  @Test
  void provisionNeedsTheTlsKeystoreAndItsPassword() {
    final ClientFiles files = TestChannelPki.shared().clientFiles();
    final String bundle = "--bundle=" + dir.resolve("b.json");
    assertThat(parser.parseCommandLine("enclave", "provision", address(), bundle)).isNotZero();
    assertThat(commandError.toString())
        .contains("Missing required option: '--tls-keystore-file=<FILE>'");
    assertThat(
            parser.parseCommandLine(
                "enclave",
                "provision",
                address(),
                bundle,
                "--tls-keystore-file=" + files.keyStore()))
        .isNotZero();
    assertThat(commandError.toString())
        .contains("Missing required option: '--tls-keystore-password-file=<FILE>'");
    assertThat(
            parser.parseCommandLine(
                "enclave",
                "provision",
                address(),
                bundle,
                "--tls-keystore-file=" + files.keyStore(),
                "--tls-keystore-password-file=" + files.keyStorePasswordFile()))
        .isNotZero();
    assertThat(commandError.toString())
        .contains("Missing required option: '--enclave-public-key-file=<FILE>'");
    assertThat(commandOutput.toString()).isEmpty();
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
    final int result =
        parser.parseCommandLine(withKeystore("enclave", "status", "--address=tcp:127.0.0.1:1"));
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
            withKeystore(
                "enclave",
                "status",
                "--address=tcp:no-such-host.invalid:5000",
                "--wait-seconds=120"));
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
            withKeystore("enclave", "status", "--address=tcp:127.0.0.1:1", "--wait-seconds=2"));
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
            TRUST_OPTION,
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
            TRUST_OPTION,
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
            withTls(
                "--logging=DEBUG",
                "enclave",
                "provision",
                address(),
                "--bundle=" + dir.resolve("missing.json")));
    assertThat(result).isEqualTo(1);
    assertThat(commandError.toString()).contains("java.nio.file.NoSuchFileException");
  }

  @Test
  void debugLeavesTheLoggersThatShowAwsSecretsAtInfo() {
    parser.parseCommandLine(
        "--logging=DEBUG",
        "enclave",
        "provision",
        address(),
        "--bundle=" + dir.resolve("missing.json"));
    assertThat(LogManager.getRootLogger().getLevel()).isEqualTo(Level.DEBUG);
    // the AWS SDK's HTTP client logs the data key and the session token at DEBUG, and its request
    // signers log the session token in each canonical request (seen on a Nitro instance)
    for (final String logger :
        List.of(
            "org.apache.hc.client5.http.wire",
            "org.apache.hc.client5.http.headers",
            "org.apache.http.wire",
            "org.apache.http.headers",
            "software.amazon.awssdk.http.auth.aws.internal.signer.DefaultV4RequestSigner",
            "software.amazon.awssdk.auth.signer.internal.AbstractAws4Signer")) {
      assertThat(LogManager.getLogger(logger).getLevel()).as(logger).isEqualTo(Level.INFO);
    }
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
    final int result =
        parser.parseCommandLine(withKeystore("enclave", "status", "--address=tcp:127.0.0.1:1"));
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
            withTls(
                "enclave", "provision", address(), "--bundle=" + dir.resolve("b.json"), option));
    assertThat(result).isNotZero();
    assertThat(commandError.toString()).contains(error);
  }

  @Test
  void statusRefusesANegativeWait() {
    final int result =
        parser.parseCommandLine(withKeystore("enclave", "status", address(), "--wait-seconds=-1"));
    assertThat(result).isNotZero();
    assertThat(commandError.toString()).contains("--wait-seconds must be at least 0, not -1");
  }
}
