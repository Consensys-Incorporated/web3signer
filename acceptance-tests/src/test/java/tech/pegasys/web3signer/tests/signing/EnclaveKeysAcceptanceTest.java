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
import static org.hamcrest.Matchers.empty;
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
import tech.pegasys.web3signer.enclave.protocol.KeySettings;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.signing.FakeEnclaveSigner;
import tech.pegasys.web3signer.signing.KeyType;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;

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
import org.junit.jupiter.params.provider.ValueSource;

/** Web3Signer with enclave keys, against the fake enclave signer. */
public class EnclaveKeysAcceptanceTest extends SigningAcceptanceTestBase {
  private static final String KEYS_CHECK = HealthCheckNames.KEYS_CHECK_ENCLAVE_BULK_LOADING;
  private static final String ENCLAVE_CHECK = HealthCheckNames.ENCLAVE_SIGNER;
  private static final String UNAVAILABLE_METRIC = "signing_bls_signer_unavailable_count_total";
  private static final int SLASHING_PROTECTION_ENFORCED = 412;

  // The canned requests use the minimal network's genesis fork version and this root.
  private static final KeySettings KEY_SETTINGS =
      KeySettings.of(
          Bytes32.fromHexString(Eth2RequestUtils.GENESIS_VALIDATORS_ROOT).toArrayUnsafe(),
          new byte[] {0, 0, 0, 1},
          true,
          true,
          null);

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
          ArtifactType.BUILDER_REQUEST_AUTH);

  private final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(3);
  private final BLSKeyPair fileKey = BLSTestUtil.randomKeyPair(0);
  private FakeEnclaveSigner enclave;

  @TempDir private Path commitBoostKeystoresPath;
  @TempDir private Path commitBoostPasswordDir;

  @BeforeEach
  void setup() {
    enclave = new FakeEnclaveSigner();
    enclave.load(keys, KEY_SETTINGS);
    new MetadataFileHelpers()
        .createUnencryptedYamlFileAt(
            testDirectory.resolve("file-key.yaml"),
            fileKey.getSecretKey().toBytes().toUnprefixedHexString(),
            KeyType.BLS);
  }

  @AfterEach
  void stopEnclave() {
    enclave.close();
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
            .withEnclaveSignerAddress(enclave.address().toString())
            .withSigningExtEnabled(true)
            .withCommitBoostParameters(
                Pair.of(
                    commitBoostKeystoresPath,
                    Files.writeString(commitBoostPasswordDir.resolve("password.txt"), "password")));
    setForkEpochsAndStartSigner(configure.apply(builder), milestone);
  }

  @Test
  void enclaveAndFileKeysAreListedAndSignTheSigningRoot() throws Exception {
    startWeb3Signer();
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
  }

  @ParameterizedTest
  @EnumSource(
      value = ArtifactType.class,
      mode = EnumSource.Mode.EXCLUDE,
      names = {"EXECUTION_PAYLOAD_BID", "EXECUTION_PAYLOAD_ENVELOPE"})
  void everyMessageTypeSignsThroughTheEnclave(final ArtifactType type) throws Exception {
    // Each type needs its fork scheduled, and the phase 0 requests don't fit once Gloas is.
    startWeb3Signer(UnaryOperator.identity(), milestoneFor(type));

    assertSignsWith(keys.get(0), Eth2RequestUtils.createCannedRequest(type));
  }

  private SpecMilestone milestoneFor(final ArtifactType type) {
    if (GLOAS_TYPES.contains(type)) {
      return SpecMilestone.GLOAS;
    }
    return ALTAIR_TYPES.contains(type) ? SpecMilestone.ALTAIR : SpecMilestone.PHASE0;
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void exitRefusedByEnclaveIs403WithReason(final boolean slashingProtection) throws Exception {
    startWeb3Signer(
        builder ->
            slashingProtection
                ? builder
                    .withSlashingEnabled(true)
                    .withSlashingProtectionDbUsername("postgres")
                    .withSlashingProtectionDbPassword("postgres")
                : builder);
    enclave.refuseNext(Protocol.NOT_ALLOWED, "voluntary exits are not allowed for this key");

    signer
        .eth2Sign(
            keys.get(0).getPublicKey().toString(),
            Eth2RequestUtils.createCannedRequest(ArtifactType.VOLUNTARY_EXIT),
            JSON)
        .then()
        .statusCode(403)
        .body(
            "message",
            equalTo("Enclave signer refused: voluntary exits are not allowed for this key"));
  }

  @Test
  void signingRootMismatchIs500() throws Exception {
    startWeb3Signer();
    enclave.refuseNext(
        Protocol.SIGNING_ROOT_MISMATCH,
        "the signing root differs from the one the enclave computed");

    signer
        .eth2Sign(
            keys.get(0).getPublicKey().toString(),
            Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK),
            JSON)
        .then()
        .statusCode(500);
  }

  @Test
  void builderBidIsRefusedForEnclaveKeys() throws Exception {
    startWeb3Signer(UnaryOperator.identity(), SpecMilestone.GLOAS);

    final Response response =
        signer.eth2Sign(
            keys.get(0).getPublicKey().toString(),
            Eth2RequestUtils.createCannedRequest(ArtifactType.EXECUTION_PAYLOAD_BID),
            JSON);

    response
        .then()
        .statusCode(400)
        .body("message", equalTo("Enclave keys do not sign EXECUTION_PAYLOAD_BID"));
    assertThat(response.body().asString()).doesNotContain("signature");
  }

  @Test
  void enclaveOptionsAreReadFromAConfigFile() throws Exception {
    startWeb3Signer(builder -> builder.withUseConfigFile(true));

    assertThat(signer.listPublicKeys(KeyType.BLS)).contains(publicKeys(keys));
  }

  @Test
  void slashingProtectionRefusesASecondBlockForTheSameSlot() throws Exception {
    startWeb3Signer(
        builder ->
            builder
                .withSlashingEnabled(true)
                .withSlashingProtectionDbUsername("postgres")
                .withSlashingProtectionDbPassword("postgres"));
    final String publicKey = keys.get(0).getPublicKey().toString();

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
        .containsAllEntriesOf(
            Map.of(
                ETH_2_SLASHINGPROTECTION_PERMITTED_SIGNINGS,
                "1.0",
                ETH_2_SLASHINGPROTECTION_PREVENTED_SIGNINGS,
                "1.0"));
  }

  @Test
  void healthcheckReportsTheEnclaveKeys() throws Exception {
    startWeb3Signer();
    final String body = signer.healthcheck().body().asString();
    assertThat(HealthCheckResultUtil.getHealthcheckStatusValue(body)).isEqualTo("UP");
    assertThat(HealthCheckResultUtil.getHealtcheckKeysLoaded(body, KEYS_CHECK)).isEqualTo(3);
    assertThat(HealthCheckResultUtil.getHealthcheckErrorCount(body, KEYS_CHECK)).isZero();

    final JsonNode enclaveCheck = enclaveCheck(body);
    assertThat(enclaveCheck.get("status").asText()).isEqualTo("UP");
    assertThat(enclaveCheck.get("data").get("keys").asLong()).isEqualTo(3);
    assertThat(enclaveCheck.get("data").get("boot-id").asText()).isEqualTo(enclave.bootId());
    assertThat(enclaveCheck.get("data").get("loaded-signers").asText()).isEqualTo("CURRENT");
  }

  @Test
  void keysAddedToTheEnclaveAreLoadedWithoutAReloadRequest() throws Exception {
    startWeb3Signer();
    final BLSKeyPair addedKey = FakeEnclaveSigner.randomKeys(1).get(0);
    enclave.load(List.of(addedKey));

    final JsonNode enclaveCheck = enclaveCheck(signer.healthcheck().body().asString());
    assertThat(enclaveCheck.get("status").asText()).isEqualTo("UP");
    assertThat(enclaveCheck.get("data").get("keys").asLong()).isEqualTo(4);
    assertThat(enclaveCheck.get("data").get("loaded-signers").asText()).isEqualTo("KEYS_ADDED");
    final Eth2SigningRequestBody request = Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK);
    signer.eth2Sign(addedKey.getPublicKey().toString(), request, JSON).then().statusCode(404);

    awaitSignsWith(addedKey, request);
    final String body = signer.healthcheck().body().asString();
    assertThat(HealthCheckResultUtil.getHealtcheckKeysLoaded(body, KEYS_CHECK)).isEqualTo(4);
    assertThat(enclaveCheck(body).get("data").get("loaded-signers").asText()).isEqualTo("CURRENT");
  }

  @Test
  void anEnclaveThatRestartsIsUnavailableUntilItIsProvisionedAgainThenReloaded() throws Exception {
    startWeb3Signer();
    final String loadedBootId = enclave.bootId();
    final Eth2SigningRequestBody request = Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK);
    enclave.restart();

    signer
        .eth2Sign(keys.get(0).getPublicKey().toString(), request, JSON)
        .then()
        .statusCode(503)
        .body("message", equalTo("Signer unavailable"));
    final JsonNode unprovisioned = enclaveCheck(signer.healthcheck().body().asString());
    assertThat(unprovisioned.get("status").asText()).isEqualTo("DOWN");
    assertThat(unprovisioned.get("data").get("keys").asLong()).isZero();
    assertThat(unprovisioned.get("data").get("loaded-signers").asText()).isEqualTo("RESTARTED");

    final BLSKeyPair newKey = FakeEnclaveSigner.randomKeys(1).get(0);
    enclave.load(List.of(keys.get(0), newKey));

    assertSignsWith(keys.get(0), request);
    final JsonNode provisioned = enclaveCheck(signer.healthcheck().body().asString());
    assertThat(provisioned.get("status").asText()).isEqualTo("DOWN");
    assertThat(provisioned.get("data").get("loaded-signers").asText()).isEqualTo("RESTARTED");

    awaitSignsWith(newKey, request);
    final JsonNode reloaded = enclaveCheck(signer.healthcheck().body().asString());
    assertThat(reloaded.get("status").asText()).isEqualTo("UP");
    assertThat(reloaded.get("data").get("boot-id").asText())
        .isEqualTo(enclave.bootId())
        .isNotEqualTo(loadedBootId);
    assertThat(reloaded.get("data").get("loaded-signers").asText()).isEqualTo("CURRENT");
    signer.eth2Sign(keys.get(1).getPublicKey().toString(), request, JSON).then().statusCode(404);
  }

  @Test
  void anEnclaveThatIsNotProvisionedAtStartIsLoadedOnceItIs() throws Exception {
    enclave.restart();
    startWeb3Signer();
    final JsonNode notLoaded = enclaveCheck(signer.healthcheck().body().asString());
    assertThat(notLoaded.get("status").asText()).isEqualTo("DOWN");
    assertThat(notLoaded.get("data").get("loaded-signers").asText()).isEqualTo("NOT_LOADED");

    enclave.load(keys);

    awaitSignsWith(keys.get(0), Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK));
    final String body = signer.healthcheck().body().asString();
    assertThat(HealthCheckResultUtil.getHealthcheckStatusValue(body)).isEqualTo("UP");
    assertThat(enclaveCheck(body).get("data").get("loaded-signers").asText()).isEqualTo("CURRENT");
  }

  @Test
  void signingExtensionRefusesEnclaveKeys() throws Exception {
    startWeb3Signer();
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
  void aStoppedEnclaveMakesSigningFailAsUnavailableAndTheHealthcheckDown() throws Exception {
    startWeb3Signer();
    final String publicKey = keys.get(0).getPublicKey().toString();
    assertThat(signer.getMetricsMatching(Set.of(UNAVAILABLE_METRIC)))
        .containsEntry(UNAVAILABLE_METRIC, "0.0");
    enclave.close();

    signer
        .eth2Sign(publicKey, Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK), JSON)
        .then()
        .statusCode(503)
        .body("code", equalTo(503))
        .body("message", equalTo("Signer unavailable"));
    assertThat(signer.getMetricsMatching(Set.of(UNAVAILABLE_METRIC)))
        .containsEntry(UNAVAILABLE_METRIC, "1.0");
    signer
        .callCommitBoostRequestForSignature("consensus", publicKey, Bytes32.ZERO)
        .then()
        .statusCode(400)
        .body("message", containsString("typed eth2 signing requests only"));
    // refused before it reaches the enclave, so it is not counted as unavailable
    assertThat(signer.getMetricsMatching(Set.of(UNAVAILABLE_METRIC)))
        .containsEntry(UNAVAILABLE_METRIC, "1.0");

    final String body = signer.healthcheck().body().asString();
    assertThat(HealthCheckResultUtil.getHealthcheckStatusValue(body)).isEqualTo("DOWN");
    assertThat(enclaveCheck(body).get("status").asText()).isEqualTo("DOWN");
  }

  @Test
  void aProxyKeyRequestForAnEnclaveKeyIsRefusedAndLeavesNoProxyKey() throws Exception {
    startWeb3Signer();
    final String publicKey = keys.get(0).getPublicKey().toString();

    signer
        .callCommitBoostGenerateProxyKey(publicKey, "ECDSA")
        .then()
        .statusCode(400)
        .body("message", containsString("typed eth2 signing requests only"));

    signer
        .callCommitBoostGetPubKeys()
        .then()
        .statusCode(200)
        .body("keys.find { it.consensus == '" + publicKey + "' }.proxy_ecdsa", empty());
    assertThat(commitBoostKeystoresPath.resolve(publicKey)).doesNotExist();
  }

  @Test
  void aReloadWhileTheEnclaveIsStoppedKeepsItsKeys() throws Exception {
    startWeb3Signer();
    enclave.close();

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
  }

  private void assertSignsWith(final BLSKeyPair key, final Eth2SigningRequestBody request)
      throws Exception {
    final Response response = signer.eth2Sign(key.getPublicKey().toString(), request, JSON);
    assertThat(verifyAndGetSignatureResponse(response, JSON))
        .isEqualTo(BLS.sign(key.getSecretKey(), request.signingRoot()).toBytesCompressed());
  }

  /**
   * The enclave signer is polled every 5 s, and reloaded once its key count holds for two polls.
   */
  private void awaitSignsWith(final BLSKeyPair key, final Eth2SigningRequestBody request) {
    Awaitility.await()
        .atMost(30, TimeUnit.SECONDS)
        .ignoreExceptions()
        .untilAsserted(() -> assertSignsWith(key, request));
  }

  private void reloadAndAwait(final String status) {
    signer.callReload().then().statusCode(202);
    Awaitility.await()
        .atMost(10, TimeUnit.SECONDS)
        .until(() -> status.equals(signer.getReloadStatus().then().extract().path("status")));
  }

  private String[] publicKeys(final List<BLSKeyPair> keyPairs) {
    return keyPairs.stream().map(key -> key.getPublicKey().toString()).toArray(String[]::new);
  }

  private JsonNode enclaveCheck(final String healthcheckBody) throws Exception {
    final JsonNode checks = new ObjectMapper().readTree(healthcheckBody).get("checks");
    return StreamSupport.stream(checks.spliterator(), false)
        .filter(check -> ENCLAVE_CHECK.equals(check.get("id").asText()))
        .findFirst()
        .orElseThrow(() -> new AssertionError("No " + ENCLAVE_CHECK + " check in " + checks));
  }
}
