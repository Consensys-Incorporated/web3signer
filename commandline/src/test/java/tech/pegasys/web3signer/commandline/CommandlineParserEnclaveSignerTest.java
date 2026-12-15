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
import static tech.pegasys.web3signer.CmdlineHelpers.validBaseCommandOptions;

import tech.pegasys.web3signer.CmdlineHelpers;
import tech.pegasys.web3signer.commandline.CommandlineParserTest.MockEth2SubCommand;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki.ClientFiles;
import tech.pegasys.web3signer.signing.FakeEnclaveSigner;
import tech.pegasys.web3signer.signing.TestKeyBundles;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class CommandlineParserEnclaveSignerTest {
  private static final ClientFiles FILES = TestChannelPki.shared().clientFiles();
  private static final String KEYSTORE_OPTION =
      " --Xenclave-signer-tls-keystore-file=" + FILES.keyStore();
  private static final String PASSWORD_OPTION =
      " --Xenclave-signer-tls-keystore-password-file=" + FILES.keyStorePasswordFile();
  private static final String TLS_OPTIONS = KEYSTORE_OPTION + PASSWORD_OPTION;
  private static final String AWS_KMS_KEY_ARN =
      "arn:aws:kms:eu-west-1:123456789012:key/0b1d4c8e-1f2a-4b3c-9d4e-5f6a7b8c9d0e";

  @TempDir static Path bundles;
  private static Path devBundle;
  private static Path devMasterKey;
  private static Path awsKmsBundle;
  // a dev bundle and its master key: what the options below need besides TLS
  private static String bundleOptions;

  private final StringWriter commandOutput = new StringWriter();
  private final StringWriter commandError = new StringWriter();
  private CommandlineParser parser;
  private MockEth2SubCommand eth2;

  @BeforeAll
  static void sealBundles() {
    devMasterKey = TestKeyBundles.writeMasterKey(bundles.resolve("master.key"));
    devBundle =
        TestKeyBundles.seal(
            devMasterKey, FakeEnclaveSigner.randomKeys(1), bundles.resolve("dev-bundle.json"));
    awsKmsBundle =
        TestKeyBundles.writeAwsKmsBundle(AWS_KMS_KEY_ARN, bundles.resolve("kms-bundle.json"));
    bundleOptions =
        " --Xenclave-signer-bundle-file="
            + devBundle
            + " --Xenclave-signer-dev-master-key-file="
            + devMasterKey;
  }

  @BeforeEach
  void setup() {
    createParser(Collections.emptyMap());
  }

  private void createParser(final Map<String, String> environment) {
    parser =
        new CommandlineParser(
            new MockWeb3SignerBaseCommand(),
            new PrintWriter(commandOutput, true),
            new PrintWriter(commandError, true),
            environment);
    eth2 = new MockEth2SubCommand();
    parser.registerSubCommands(eth2);
  }

  private int parse(final String eth2Options) {
    return parser.parseCommandLine(
        (validBaseCommandOptions() + "eth2 --slashing-protection-enabled=false " + eth2Options)
            .trim()
            .split(" "));
  }

  @Test
  void enclaveSignerIsDisabledByDefault() {
    assertThat(parse("")).isZero();
    assertThat(eth2.getEnclaveSignerParameters().isEnabled()).isFalse();
  }

  @Test
  void validOptionsAreParsed() {
    assertThat(
            parse(
                "--Xenclave-signer-enabled=true --Xenclave-signer-address=vsock:16:5000"
                    + " --Xenclave-signer-max-connections=2"
                    + " --Xenclave-signer-request-timeout-ms=500"
                    + TLS_OPTIONS
                    + bundleOptions))
        .as(commandError.toString())
        .isZero();
    final var parameters = eth2.getEnclaveSignerParameters();
    assertThat(parameters.isEnabled()).isTrue();
    assertThat(parameters.getAddress()).isEqualTo("vsock:16:5000");
    assertThat(parameters.getMaxConnections()).isEqualTo(2);
    assertThat(parameters.getRequestTimeoutMillis()).isEqualTo(500);
    assertThat(parameters.getTlsKeyStoreFile()).isEqualTo(FILES.keyStore());
    assertThat(parameters.getTlsKeyStorePasswordFile()).isEqualTo(FILES.keyStorePasswordFile());
    assertThat(parameters.getBundleFile()).isEqualTo(devBundle);
    assertThat(parameters.getDevMasterKeyFile()).isEqualTo(devMasterKey);
    assertThat(parameters.getVerifyKeyPolicy()).isEmpty();
  }

  @Test
  void defaultsApplyWhenOnlyTheAddressIsGiven() {
    assertThat(
            parse(
                "--Xenclave-signer-enabled=true --Xenclave-signer-address=tcp:127.0.0.1:5000"
                    + TLS_OPTIONS
                    + bundleOptions))
        .isZero();
    final var parameters = eth2.getEnclaveSignerParameters();
    assertThat(parameters.getMaxConnections()).isEqualTo(32);
    assertThat(parameters.getRequestTimeoutMillis()).isEqualTo(2000);
  }

  @Test
  void optionsAreReadFromAYamlConfigFile(@TempDir final Path tempDir) throws IOException {
    final Path configFile =
        Files.writeString(
            tempDir.resolve("config.yaml"),
            CmdlineHelpers.validBaseYamlOptions()
                + """
                eth2.slashing-protection-enabled: false
                eth2.Xenclave-signer-enabled: true
                eth2.Xenclave-signer-address: "vsock:16:5000"
                eth2.Xenclave-signer-max-connections: 4
                eth2.Xenclave-signer-request-timeout-ms: 750
                """
                + "eth2.Xenclave-signer-tls-keystore-file: \""
                + FILES.keyStore()
                + "\"\neth2.Xenclave-signer-tls-keystore-password-file: \""
                + FILES.keyStorePasswordFile()
                + "\"\neth2.Xenclave-signer-bundle-file: \""
                + awsKmsBundle
                + "\"\neth2.Xenclave-signer-verify-key-policy: false\n");

    assertThat(
            parser.parseCommandLine(
                DefaultCommandValues.CONFIG_FILE_OPTION_NAME, configFile.toString(), "eth2"))
        .isZero();
    final var parameters = eth2.getEnclaveSignerParameters();
    assertThat(parameters.isEnabled()).isTrue();
    assertThat(parameters.getAddress()).isEqualTo("vsock:16:5000");
    assertThat(parameters.getMaxConnections()).isEqualTo(4);
    assertThat(parameters.getRequestTimeoutMillis()).isEqualTo(750);
    assertThat(parameters.getTlsKeyStoreFile()).isEqualTo(FILES.keyStore());
    assertThat(parameters.getTlsKeyStorePasswordFile()).isEqualTo(FILES.keyStorePasswordFile());
    assertThat(parameters.getBundleFile()).isEqualTo(awsKmsBundle);
    assertThat(parameters.getVerifyKeyPolicy()).contains(false);
  }

  @Test
  void optionsAreReadFromEnvironmentVariables() {
    createParser(
        Map.of(
            "WEB3SIGNER_ETH2_XENCLAVE_SIGNER_ENABLED", "true",
            "WEB3SIGNER_ETH2_XENCLAVE_SIGNER_ADDRESS", "tcp:127.0.0.1:5000",
            "WEB3SIGNER_ETH2_XENCLAVE_SIGNER_MAX_CONNECTIONS", "4",
            "WEB3SIGNER_ETH2_XENCLAVE_SIGNER_REQUEST_TIMEOUT_MS", "750",
            "WEB3SIGNER_ETH2_XENCLAVE_SIGNER_TLS_KEYSTORE_FILE", FILES.keyStore().toString(),
            "WEB3SIGNER_ETH2_XENCLAVE_SIGNER_TLS_KEYSTORE_PASSWORD_FILE",
                FILES.keyStorePasswordFile().toString(),
            "WEB3SIGNER_ETH2_XENCLAVE_SIGNER_BUNDLE_FILE", devBundle.toString(),
            "WEB3SIGNER_ETH2_XENCLAVE_SIGNER_DEV_MASTER_KEY_FILE", devMasterKey.toString(),
            "WEB3SIGNER_ETH2_XENCLAVE_SIGNER_VERIFY_KEY_POLICY", "false"));

    assertThat(parse("")).isZero();
    final var parameters = eth2.getEnclaveSignerParameters();
    assertThat(parameters.isEnabled()).isTrue();
    assertThat(parameters.getAddress()).isEqualTo("tcp:127.0.0.1:5000");
    assertThat(parameters.getMaxConnections()).isEqualTo(4);
    assertThat(parameters.getRequestTimeoutMillis()).isEqualTo(750);
    assertThat(parameters.getBundleFile()).isEqualTo(devBundle);
    assertThat(parameters.getDevMasterKeyFile()).isEqualTo(devMasterKey);
    assertThat(parameters.getVerifyKeyPolicy()).isEqualTo(Optional.of(false));
  }

  @Test
  void invalidValuesAreIgnoredWhileTheEnclaveSignerIsDisabled() {
    assertThat(
            parse(
                "--Xenclave-signer-address=udp:host:1 --Xenclave-signer-max-connections=0"
                    + " --Xenclave-signer-request-timeout-ms=0"))
        .isZero();
    assertThat(eth2.getEnclaveSignerParameters().isEnabled()).isFalse();
  }

  @Test
  void enabledWithoutAnAddressIsAnError() {
    assertThat(parse("--Xenclave-signer-enabled=true")).isNotZero();
    assertThat(commandError.toString())
        .contains("--Xenclave-signer-enabled=true requires --Xenclave-signer-address");
  }

  @ParameterizedTest
  @ValueSource(strings = {"vsock:16", "vsock:4294967295:5000", "tcp:host", "udp:host:1", "16:5000"})
  void anAddressThatDoesNotParseIsAnError(final String address) {
    assertThat(parse("--Xenclave-signer-enabled=true --Xenclave-signer-address=" + address))
        .isNotZero();
    assertThat(commandError.toString())
        .contains("--Xenclave-signer-address: Invalid enclave address");
  }

  @ParameterizedTest
  @ValueSource(ints = {-1, 0, 1})
  void fewerThanTwoConnectionsIsAnError(final int connections) {
    assertThat(
            parse(
                "--Xenclave-signer-enabled=true --Xenclave-signer-address=vsock:16:5000"
                    + " --Xenclave-signer-max-connections="
                    + connections
                    + TLS_OPTIONS
                    + bundleOptions))
        .isNotZero();
    assertThat(commandError.toString())
        .contains(
            "--Xenclave-signer-max-connections: Enclave signer max connections must be at"
                + " least 2");
  }

  @Test
  void sixtyFourOrMoreConnectionsIsAnError() {
    assertThat(
            parse(
                "--Xenclave-signer-enabled=true --Xenclave-signer-address=vsock:16:5000"
                    + " --Xenclave-signer-max-connections=64"
                    + TLS_OPTIONS
                    + bundleOptions))
        .isNotZero();
    assertThat(commandError.toString())
        .contains(
            "--Xenclave-signer-max-connections: Enclave signer max connections must be at"
                + " most 63");
  }

  @Test
  void sixtyThreeConnectionsIsAccepted() {
    assertThat(
            parse(
                "--Xenclave-signer-enabled=true --Xenclave-signer-address=vsock:16:5000"
                    + " --Xenclave-signer-max-connections=63"
                    + TLS_OPTIONS
                    + bundleOptions))
        .isZero();
    assertThat(eth2.getEnclaveSignerParameters().getMaxConnections()).isEqualTo(63);
  }

  @ParameterizedTest
  @ValueSource(ints = {-1, 0})
  void aRequestTimeoutUnderOneMillisecondIsAnError(final int timeout) {
    assertThat(
            parse(
                "--Xenclave-signer-enabled=true --Xenclave-signer-address=vsock:16:5000"
                    + " --Xenclave-signer-request-timeout-ms="
                    + timeout
                    + TLS_OPTIONS
                    + bundleOptions))
        .isNotZero();
    assertThat(commandError.toString())
        .contains(
            "--Xenclave-signer-request-timeout-ms: Enclave signer request timeout must be"
                + " at least 1 ms");
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "--Xenclave-signer-tls-keystore-file",
        "--Xenclave-signer-tls-keystore-password-file",
        "--Xenclave-signer-bundle-file"
      })
  void theTlsAndBundleOptionsAreRequired(final String missing) {
    final String others = (TLS_OPTIONS + bundleOptions).replaceAll(" " + missing + "=[^ ]*", "");
    assertThat(
            parse(
                "--Xenclave-signer-enabled=true --Xenclave-signer-address=vsock:16:5000" + others))
        .isNotZero();
    assertThat(commandError.toString())
        .contains("--Xenclave-signer-enabled=true requires " + missing);
  }

  @Test
  void anUnreadableKeystoreIsAnError(@TempDir final Path tempDir) throws IOException {
    final Path notAKeystore = Files.writeString(tempDir.resolve("client.p12"), "not a keystore");
    assertThat(
            parse(
                "--Xenclave-signer-enabled=true --Xenclave-signer-address=vsock:16:5000"
                    + " --Xenclave-signer-tls-keystore-file="
                    + notAKeystore
                    + PASSWORD_OPTION
                    + bundleOptions))
        .isNotZero();
    assertThat(commandError.toString())
        .contains("--Xenclave-signer-tls-keystore-file: Cannot load TLS keystore " + notAKeystore);
  }

  @Test
  void anUnreadableBundleIsAnError() {
    final Path missing = bundles.resolve("missing.json");
    assertThat(parse(enabled() + " --Xenclave-signer-bundle-file=" + missing)).isNotZero();
    assertThat(commandError.toString())
        .contains(
            "--Xenclave-signer-bundle-file: Cannot read key bundle " + missing + ": no such file");
  }

  @Test
  void aFileThatIsNotABundleIsAnError() throws IOException {
    final Path notABundle = Files.writeString(bundles.resolve("not-a-bundle.json"), "{}");
    assertThat(parse(enabled() + " --Xenclave-signer-bundle-file=" + notABundle)).isNotZero();
    assertThat(commandError.toString())
        .contains("--Xenclave-signer-bundle-file: Invalid key bundle " + notABundle);
  }

  @Test
  void aDevBundleNeedsTheDevMasterKeyFile() {
    assertThat(parse(enabled() + " --Xenclave-signer-bundle-file=" + devBundle)).isNotZero();
    assertThat(commandError.toString())
        .contains(
            "--Xenclave-signer-bundle-file: Key bundle "
                + devBundle
                + " was sealed with the dev platform, which needs the dev master key file");
  }

  @Test
  void aDevMasterKeyFileThatDoesNotReadIsAnError() throws IOException {
    final Path notAKey = Files.writeString(bundles.resolve("not-a-key"), "nope");
    assertThat(
            parse(
                enabled()
                    + " --Xenclave-signer-bundle-file="
                    + devBundle
                    + " --Xenclave-signer-dev-master-key-file="
                    + notAKey))
        .isNotZero();
    assertThat(commandError.toString())
        .contains("--Xenclave-signer-bundle-file: Invalid dev master key file " + notAKey);
  }

  @Test
  void aDevMasterKeyFileWithAnAwsKmsBundleIsAnError() {
    assertThat(
            parse(
                enabled()
                    + " --Xenclave-signer-bundle-file="
                    + awsKmsBundle
                    + " --Xenclave-signer-dev-master-key-file="
                    + devMasterKey))
        .isNotZero();
    assertThat(commandError.toString())
        .contains(
            "--Xenclave-signer-bundle-file: A dev master key file is not used for "
                + awsKmsBundle
                + ", which was sealed with AWS KMS");
  }

  @Test
  void theKeyPolicyCheckWithADevBundleIsAnError() {
    assertThat(parse(enabled() + bundleOptions + " --Xenclave-signer-verify-key-policy=true"))
        .isNotZero();
    assertThat(commandError.toString())
        .contains(
            "--Xenclave-signer-bundle-file: The key policy check is for bundles sealed with AWS"
                + " KMS");
  }

  @Test
  void anAwsKmsBundleIsAcceptedWithoutAskingKms() {
    assertThat(parse(enabled() + " --Xenclave-signer-bundle-file=" + awsKmsBundle))
        .as(commandError.toString())
        .isZero();
    assertThat(eth2.getEnclaveSignerParameters().getVerifyKeyPolicy()).isEmpty();
  }

  private static String enabled() {
    return "--Xenclave-signer-enabled=true --Xenclave-signer-address=vsock:16:5000" + TLS_OPTIONS;
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void theHttpClientWireLoggersStayAtInfoWithTheEnclaveSignerAtDebug(final boolean enabled) {
    final String args =
        validBaseCommandOptions().replace("--logging=INFO", "--logging=DEBUG")
            + "eth2 --slashing-protection-enabled=false "
            + (enabled ? enabled() + bundleOptions : "");
    assertThat(parser.parseCommandLine(args.trim().split(" ")))
        .as(commandError.toString())
        .isZero();
    // the AWS SDK's HTTP client logs STS credentials and session tokens at DEBUG, and its request
    // signers log the session token in each canonical request (seen on a Nitro instance)
    for (final String logger :
        List.of(
            "org.apache.hc.client5.http.wire",
            "org.apache.hc.client5.http.headers",
            "org.apache.http.wire",
            "org.apache.http.headers",
            "software.amazon.awssdk.http.auth.aws.internal.signer.DefaultV4RequestSigner",
            "software.amazon.awssdk.auth.signer.internal.AbstractAws4Signer")) {
      assertThat(LogManager.getLogger(logger).getLevel())
          .as(logger)
          .isEqualTo(enabled ? Level.INFO : Level.DEBUG);
    }
  }

  @Test
  void optionsAreHiddenFromHelp() {
    parser.parseCommandLine("eth2", "--help");
    assertThat(commandOutput.toString()).doesNotContain("--Xenclave-signer");
  }
}
