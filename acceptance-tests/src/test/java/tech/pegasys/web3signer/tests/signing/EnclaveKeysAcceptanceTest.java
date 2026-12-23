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
package tech.pegasys.web3signer.tests.signing;

import static io.restassured.http.ContentType.JSON;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;

import tech.pegasys.teku.bls.BLS;
import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.teku.infrastructure.unsigned.UInt64;
import tech.pegasys.teku.spec.SpecMilestone;
import tech.pegasys.teku.spec.networks.Eth2Network;
import tech.pegasys.web3signer.BLSTestUtil;
import tech.pegasys.web3signer.core.config.HealthCheckNames;
import tech.pegasys.web3signer.core.service.http.ArtifactType;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.Eth2SigningRequestBody;
import tech.pegasys.web3signer.dsl.signer.SignerConfigurationBuilder;
import tech.pegasys.web3signer.dsl.utils.Eth2RequestUtils;
import tech.pegasys.web3signer.dsl.utils.HealthCheckResultUtil;
import tech.pegasys.web3signer.dsl.utils.MetadataFileHelpers;
import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.host.DevKeyReleaseBroker;
import tech.pegasys.web3signer.enclave.host.KeyBundleFile;
import tech.pegasys.web3signer.enclave.host.KeyProvisioner;
import tech.pegasys.web3signer.enclave.protocol.Messages.Status;
import tech.pegasys.web3signer.enclave.signer.InProcessEnclaveSigner;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki.ClientFiles;
import tech.pegasys.web3signer.signing.EnclaveProxy;
import tech.pegasys.web3signer.signing.FakeEnclaveSigner;
import tech.pegasys.web3signer.signing.KeyType;
import tech.pegasys.web3signer.signing.TestKeyBundles;
import tech.pegasys.web3signer.signing.config.EnclaveTlsContexts;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.restassured.response.Response;
import org.apache.commons.lang3.tuple.Pair;
import org.apache.tuweni.bytes.Bytes32;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * Web3Signer with enclave keys, against the real enclave signer on the dev platform in the test
 * JVM, behind a proxy so that a restarted enclave keeps its address. Web3Signer provisions it from
 * a dev bundle.
 */
public class EnclaveKeysAcceptanceTest extends SigningAcceptanceTestBase {
  private static final String KEYS_CHECK = HealthCheckNames.KEYS_CHECK_ENCLAVE_BULK_LOADING;
  private static final String ENCLAVE_CHECK = HealthCheckNames.ENCLAVE_SIGNER;
  private static final String UNAVAILABLE_METRIC = "signing_bls_signer_unavailable_count_total";
  private static final int SLASHING_PROTECTION_ENFORCED = 412;
  private static final ClientFiles CLIENT = TestChannelPki.shared().clientFiles();

  private static final Set<ArtifactType> ALTAIR_TYPES =
      Set.of(
          ArtifactType.BLOCK_V2,
          ArtifactType.SYNC_COMMITTEE_MESSAGE,
          ArtifactType.SYNC_COMMITTEE_SELECTION_PROOF,
          ArtifactType.SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF);
  private static final Set<ArtifactType> GLOAS_TYPES =
      Set.of(
          ArtifactType.PAYLOAD_ATTESTATION_MESSAGE,
          ArtifactType.PROPOSER_PREFERENCES,
          ArtifactType.BUILDER_REQUEST_AUTH,
          ArtifactType.EXECUTION_PAYLOAD_BID,
          ArtifactType.EXECUTION_PAYLOAD_ENVELOPE);

  private final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(3);
  private final BLSKeyPair fileKey = BLSTestUtil.randomKeyPair(0);
  private final EnclaveProxy proxy = new EnclaveProxy();
  private InProcessEnclaveSigner enclave;
  private Path masterKeyFile;
  private Path bundleFile;

  @TempDir private Path enclaveFiles;
  @TempDir private Path commitBoostKeystoresPath;
  @TempDir private Path commitBoostPasswordDir;

  @BeforeEach
  void setup() {
    startEnclave();
    masterKeyFile = TestKeyBundles.writeMasterKey(enclaveFiles.resolve("master.key"));
    bundleFile = TestKeyBundles.seal(masterKeyFile, keys, enclaveFiles.resolve("bundle.json"));
    new MetadataFileHelpers()
        .createUnencryptedYamlFileAt(
            testDirectory.resolve("file-key.yaml"),
            fileKey.getSecretKey().toBytes().toUnprefixedHexString(),
            KeyType.BLS);
  }

  @AfterEach
  void stopEnclave() {
    proxy.close();
    enclave.close();
  }

  private void startEnclave() {
    enclave = new InProcessEnclaveSigner();
    proxy.target(enclave.address());
  }

  private void startWeb3Signer() throws Exception {
    startWeb3Signer(UnaryOperator.identity());
  }

  private void startWeb3Signer(final UnaryOperator<SignerConfigurationBuilder> configure)
      throws Exception {
    startWeb3Signer(configure, SpecMilestone.PHASE0);
  }

  private void startWeb3Signer(
      final UnaryOperator<SignerConfigurationBuilder> configure, final SpecMilestone milestone)
      throws Exception {
    final SignerConfigurationBuilder builder =
        new SignerConfigurationBuilder()
            .withMetricsCategories("SIGNING", "ETH2_SLASHING_PROTECTION")
            .withMetricsEnabled(true)
            .withKeyStoreDirectory(testDirectory)
            .withMode("eth2")
            .withNetwork(Eth2Network.MINIMAL.configName())
            .withEnclaveSignerAddress(proxy.address().toString())
            .withEnclaveSignerFiles(
                CLIENT.keyStore(), CLIENT.keyStorePasswordFile(), bundleFile, masterKeyFile)
            .withSigningExtEnabled(true)
            .withCommitBoostParameters(
                Pair.of(
                    commitBoostKeystoresPath,
                    Files.writeString(commitBoostPasswordDir.resolve("password.txt"), "password")));
    setForkEpochsAndStartSigner(configure.apply(builder), milestone);
  }

  /**
   * Starts Web3Signer and waits until it has provisioned the enclave signer and loaded its keys.
   */
  private void startWeb3SignerAndAwaitProvisioning(
      final UnaryOperator<SignerConfigurationBuilder> configure) throws Exception {
    startWeb3Signer(configure);
    awaitSignsWith(keys.get(0), Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK));
  }

  private void startWeb3SignerAndAwaitProvisioning() throws Exception {
    startWeb3SignerAndAwaitProvisioning(UnaryOperator.identity());
  }

  @Test
  void web3SignerProvisionsTheEnclaveAndItsKeysAreListedAndSignAlongsideTheFileKeys()
      throws Exception {
    startWeb3SignerAndAwaitProvisioning();

    final List<BLSKeyPair> allKeys = Stream.concat(keys.stream(), Stream.of(fileKey)).toList();
    signer
        .callApiPublicKeys(KeyType.BLS)
        .then()
        .statusCode(200)
        .body("", containsInAnyOrder(publicKeys(allKeys)));
    final Eth2SigningRequestBody request = Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK);
    for (final BLSKeyPair key : allKeys) {
      assertSignsWith(key, request);
    }
    assertThat(enclaveStatus().keyCount()).isEqualTo(3);
  }

  // Each type needs its fork scheduled, and the phase 0 requests don't fit once Gloas is, so one
  // Web3Signer per milestone signs every type that needs it.
  @ParameterizedTest
  @EnumSource(
      value = SpecMilestone.class,
      names = {"PHASE0", "ALTAIR", "GLOAS"})
  void everyMessageTypeSignsThroughTheEnclave(final SpecMilestone milestone) throws Exception {
    startWeb3Signer(UnaryOperator.identity(), milestone);

    for (final ArtifactType type : ArtifactType.values()) {
      if (milestoneFor(type) == milestone) {
        try {
          assertSignsWith(keys.get(0), Eth2RequestUtils.createCannedRequest(type));
        } catch (final AssertionError e) {
          throw new AssertionError(type + " did not sign through the enclave", e);
        }
      }
    }
  }

  private SpecMilestone milestoneFor(final ArtifactType type) {
    if (GLOAS_TYPES.contains(type)) {
      return SpecMilestone.GLOAS;
    }
    return ALTAIR_TYPES.contains(type) ? SpecMilestone.ALTAIR : SpecMilestone.PHASE0;
  }

  @Test
  void enclaveOptionsAreReadFromAConfigFile() throws Exception {
    startWeb3SignerAndAwaitProvisioning(builder -> builder.withUseConfigFile(true));

    assertThat(signer.listPublicKeys(KeyType.BLS)).contains(publicKeys(keys));
  }

  @Test
  void slashingProtectionRefusesASecondBlockForTheSameSlot() throws Exception {
    startWeb3SignerAndAwaitProvisioning(
        builder ->
            builder
                .withSlashingEnabled(true)
                .withSlashingProtectionDbUsername("postgres")
                .withSlashingProtectionDbPassword("postgres"));
    // a fresh key: the canned request that provisioning was awaited with is no block of slot 3
    final String publicKey = keys.get(1).getPublicKey().toString();

    signer
        .eth2Sign(publicKey, Eth2RequestUtils.createBlockRequest(UInt64.valueOf(3), Bytes32.ZERO))
        .then()
        .statusCode(200);
    signer
        .eth2Sign(
            publicKey,
            Eth2RequestUtils.createBlockRequest(
                UInt64.valueOf(3), Bytes32.fromHexStringLenient("0x01")))
        .then()
        .statusCode(SLASHING_PROTECTION_ENFORCED);

    assertThat(signer.getMetricsMatching(ETH2_SLASHINGPROTECTION_METRICS))
        .containsEntry(ETH_2_SLASHINGPROTECTION_PREVENTED_SIGNINGS, "1.0");
  }

  @Test
  void healthcheckReportsTheProvisionedEnclave() throws Exception {
    startWeb3SignerAndAwaitProvisioning();

    final String body = awaitEnclaveCheckUp();
    assertThat(HealthCheckResultUtil.getHealthcheckStatusValue(body)).isEqualTo("UP");
    assertThat(HealthCheckResultUtil.getHealtcheckKeysLoaded(body, KEYS_CHECK)).isEqualTo(3);
    assertThat(HealthCheckResultUtil.getHealthcheckErrorCount(body, KEYS_CHECK)).isZero();
    final JsonNode data = enclaveCheck(body).get("data");
    assertThat(data.get("keys").asLong()).isEqualTo(3);
    assertThat(data.get("boot-id").asText()).isEqualTo(enclaveStatus().bootId());
    assertThat(data.get("loaded-signers").asText()).isEqualTo("CURRENT");
    assertThat(data.get("provisioning").asText()).isEqualTo("PROVISIONED");
    assertThat(data.has("last-error")).isFalse();
  }

  @Test
  void anEnclaveThatIsNotReachableAtStartIsProvisionedOnceItIs() throws Exception {
    proxy.target(null);
    startWeb3Signer();

    final JsonNode notProvisioned = enclaveCheck(signer.healthcheck().body().asString());
    assertThat(notProvisioned.get("status").asText()).isEqualTo("DOWN");
    assertThat(notProvisioned.get("data").get("provisioning").asText())
        .isEqualTo("NOT_PROVISIONED");

    proxy.target(enclave.address());

    awaitSignsWith(keys.get(0), Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK));
    assertThat(HealthCheckResultUtil.getHealthcheckStatusValue(awaitEnclaveCheckUp()))
        .isEqualTo("UP");
  }

  @Test
  void aRefusedProvisioningIsReportedAndNothingIsRestarted() throws Exception {
    // a valid master key, but not the one the bundle was sealed with
    TestKeyBundles.writeMasterKey(masterKeyFile);
    final String bootId = enclaveStatus().bootId();
    startWeb3Signer();

    final JsonNode failed =
        Awaitility.await()
            .atMost(30, TimeUnit.SECONDS)
            .until(
                () -> enclaveCheck(signer.healthcheck().body().asString()),
                check -> "FAILED".equals(check.get("data").get("provisioning").asText()));
    assertThat(failed.get("status").asText()).isEqualTo("DOWN");
    assertThat(failed.get("data").get("last-error").asText()).isNotEmpty();
    assertThat(failed.get("data").get("next-attempt").asText()).isNotEmpty();
    signer
        .eth2Sign(
            keys.get(0).getPublicKey().toString(),
            Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK),
            JSON)
        .then()
        .statusCode(404);
    assertThat(enclaveStatus().bootId()).isEqualTo(bootId);
    assertThat(enclaveStatus().keyCount()).isZero();
  }

  @Test
  void keysAddedToTheEnclaveBySomeoneElseAreLoadedWithoutAReloadRequest() throws Exception {
    startWeb3SignerAndAwaitProvisioning();
    final BLSKeyPair addedKey = FakeEnclaveSigner.randomKeys(1).get(0);
    final Eth2SigningRequestBody request = Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK);
    signer.eth2Sign(addedKey.getPublicKey().toString(), request, JSON).then().statusCode(404);

    provisionDirectly(
        TestKeyBundles.seal(masterKeyFile, List.of(addedKey), enclaveFiles.resolve("other.json")));

    awaitSignsWith(addedKey, request);
    final String body = awaitEnclaveCheckUp();
    assertThat(HealthCheckResultUtil.getHealtcheckKeysLoaded(body, KEYS_CHECK)).isEqualTo(4);
    assertThat(enclaveCheck(body).get("data").get("loaded-signers").asText()).isEqualTo("CURRENT");
  }

  @Test
  void keysAddedToTheBundleAreProvisionedAndLoadedByAReload() throws Exception {
    startWeb3SignerAndAwaitProvisioning();
    final BLSKeyPair addedKey = FakeEnclaveSigner.randomKeys(1).get(0);
    TestKeyBundles.seal(
        masterKeyFile, Stream.concat(keys.stream(), Stream.of(addedKey)).toList(), bundleFile);

    reloadAndAwait("completed");

    assertSignsWith(addedKey, Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK));
    assertThat(enclaveStatus().keyCount()).isEqualTo(4);
  }

  @Test
  void anEnclaveThatRestartsIsProvisionedAgainByWeb3Signer() throws Exception {
    startWeb3SignerAndAwaitProvisioning();
    final String firstBootId = enclaveStatus().bootId();

    enclave.close();
    startEnclave();

    final Eth2SigningRequestBody request = Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK);
    awaitSignsWith(keys.get(2), request);
    final JsonNode provisioned = enclaveCheck(awaitEnclaveCheckUp()).get("data");
    assertThat(provisioned.get("boot-id").asText())
        .isEqualTo(enclaveStatus().bootId())
        .isNotEqualTo(firstBootId);
    assertThat(provisioned.get("provisioning").asText()).isEqualTo("PROVISIONED");
    assertThat(provisioned.get("loaded-signers").asText()).isEqualTo("CURRENT");
    assertThat(enclaveStatus().keyCount()).isEqualTo(3);
  }

  @Test
  void signingExtensionRefusesEnclaveKeys() throws Exception {
    startWeb3SignerAndAwaitProvisioning();
    signer
        .signExtensionPayload(
            keys.get(0).getPublicKey().toString(),
            "{\"type\":\"PROOF_OF_VALIDATION\",\"platform\":\"AT\",\"timestamp\":\"1\"}",
            JSON)
        .then()
        .statusCode(400)
        .body("message", containsString("typed eth2 signing requests only"));
  }

  @Test
  void commitBoostLeavesOutEnclaveKeys() throws Exception {
    startWeb3Signer();
    final String publicKey = keys.get(0).getPublicKey().toString();

    signer
        .callCommitBoostGetPubKeys()
        .then()
        .statusCode(200)
        .body("keys.consensus", containsInAnyOrder(fileKey.getPublicKey().toString()));
    signer
        .callCommitBoostRequestForSignature("consensus", publicKey, Bytes32.ZERO)
        .then()
        .statusCode(404)
        .body("message", equalTo("Unknown pubkey"));
    signer
        .callCommitBoostGenerateProxyKey(publicKey, "ECDSA")
        .then()
        .statusCode(404)
        .body("message", equalTo("Unknown pubkey"));
    assertThat(commitBoostKeystoresPath.resolve(publicKey)).doesNotExist();
  }

  @Test
  void aStoppedEnclaveMakesSigningFailAsUnavailableAndTheHealthcheckDown() throws Exception {
    startWeb3SignerAndAwaitProvisioning();
    final String publicKey = keys.get(0).getPublicKey().toString();
    assertThat(signer.getMetricsMatching(Set.of(UNAVAILABLE_METRIC)))
        .containsEntry(UNAVAILABLE_METRIC, "0.0");
    stopEnclaveSigner();

    signer
        .eth2Sign(publicKey, Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK), JSON)
        .then()
        .statusCode(503)
        .body("code", equalTo(503))
        .body("message", equalTo("Signer unavailable"));
    assertThat(signer.getMetricsMatching(Set.of(UNAVAILABLE_METRIC)))
        .containsEntry(UNAVAILABLE_METRIC, "1.0");

    final String body = signer.healthcheck().body().asString();
    assertThat(HealthCheckResultUtil.getHealthcheckStatusValue(body)).isEqualTo("DOWN");
    assertThat(enclaveCheck(body).get("status").asText()).isEqualTo("DOWN");
  }

  @Test
  void aReloadWhileTheEnclaveIsStoppedKeepsItsKeys() throws Exception {
    startWeb3SignerAndAwaitProvisioning();
    stopEnclaveSigner();

    reloadAndAwait("completed_with_errors");

    assertThat(signer.listPublicKeys(KeyType.BLS)).contains(publicKeys(keys));
    // still known, so signing reports the enclave rather than an unknown key
    signer
        .eth2Sign(
            keys.get(0).getPublicKey().toString(),
            Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK),
            JSON)
        .then()
        .statusCode(503)
        .body("message", equalTo("Signer unavailable"));

    final String body = signer.healthcheck().body().asString();
    assertThat(HealthCheckResultUtil.getHealthcheckStatusValue(body)).isEqualTo("DOWN");
    assertThat(HealthCheckResultUtil.getHealtcheckKeysLoaded(body, KEYS_CHECK)).isEqualTo(3);
    assertThat(HealthCheckResultUtil.getHealthcheckErrorCount(body, KEYS_CHECK)).isEqualTo(1);
    assertThat(enclaveCheck(body).get("data").get("provisioning").asText()).isEqualTo("FAILED");
  }

  /** Stops the enclave signer, as a stopped enclave whose proxy still accepts. */
  private void stopEnclaveSigner() {
    enclave.close();
    proxy.dropConnections();
  }

  /** {@code STATUS} with the client certificate, accepting any enclave key. */
  private Status enclaveStatus() {
    try (EnclaveClient client =
        EnclaveClient.create(
            proxy.address(),
            EnclaveTlsContexts.provisioner(CLIENT.keyStore(), CLIENT.keyStorePasswordFile()),
            new EnclaveClient.Options(1, Duration.ofSeconds(5)))) {
      return client.status();
    }
  }

  /** Provisions {@code bundle} from the test, as an operator with {@code enclave provision}. */
  private void provisionDirectly(final Path bundle) throws Exception {
    try (DevKeyReleaseBroker broker = DevKeyReleaseBroker.fromFile(masterKeyFile);
        EnclaveClient client =
            EnclaveClient.create(
                proxy.address(),
                EnclaveTlsContexts.provisioner(CLIENT.keyStore(), CLIENT.keyStorePasswordFile()),
                new EnclaveClient.Options(1, Duration.ofSeconds(5)))) {
      new KeyProvisioner(
              broker,
              client,
              new KeyProvisioner.Options(
                  Duration.ofSeconds(10), Duration.ofSeconds(30), false, null))
          .provision(KeyBundleFile.read(bundle));
    }
  }

  private void assertSignsWith(final BLSKeyPair key, final Eth2SigningRequestBody request)
      throws Exception {
    final Response response = signer.eth2Sign(key.getPublicKey().toString(), request, JSON);
    assertThat(verifyAndGetSignatureResponse(response, JSON))
        .isEqualTo(BLS.sign(key.getSecretKey(), request.signingRoot()).toBytesCompressed());
  }

  /** Web3Signer polls the enclave signer every 5 s. */
  private void awaitSignsWith(final BLSKeyPair key, final Eth2SigningRequestBody request) {
    Awaitility.await()
        .atMost(30, TimeUnit.SECONDS)
        .ignoreExceptions()
        .untilAsserted(() -> assertSignsWith(key, request));
  }

  /** The health check body, once the enclave signer check is UP. */
  private String awaitEnclaveCheckUp() {
    return Awaitility.await()
        .atMost(30, TimeUnit.SECONDS)
        .until(
            () -> signer.healthcheck().body().asString(),
            body -> "UP".equals(enclaveCheck(body).get("status").asText()));
  }

  private void reloadAndAwait(final String status) {
    signer.callReload().then().statusCode(202);
    Awaitility.await()
        .atMost(30, TimeUnit.SECONDS)
        .until(() -> status.equals(signer.getReloadStatus().then().extract().path("status")));
  }

  private String[] publicKeys(final List<BLSKeyPair> keyPairs) {
    return keyPairs.stream().map(key -> key.getPublicKey().toString()).toArray(String[]::new);
  }

  private JsonNode enclaveCheck(final String healthcheckBody) {
    try {
      final JsonNode checks = new ObjectMapper().readTree(healthcheckBody).get("checks");
      return StreamSupport.stream(checks.spliterator(), false)
          .filter(check -> ENCLAVE_CHECK.equals(check.get("id").asText()))
          .findFirst()
          .orElseThrow(() -> new AssertionError("No " + ENCLAVE_CHECK + " check in " + checks));
    } catch (final JsonProcessingException e) {
      throw new AssertionError("Not JSON: " + healthcheckBody, e);
    }
  }
}
