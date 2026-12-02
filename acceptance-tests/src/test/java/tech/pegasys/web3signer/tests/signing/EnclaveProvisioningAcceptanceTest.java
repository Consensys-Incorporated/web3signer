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

import tech.pegasys.teku.bls.BLS;
import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.teku.spec.SpecMilestone;
import tech.pegasys.teku.spec.networks.Eth2Network;
import tech.pegasys.web3signer.KeystoreUtil;
import tech.pegasys.web3signer.core.config.HealthCheckNames;
import tech.pegasys.web3signer.core.service.http.ArtifactType;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.Eth2SigningRequestBody;
import tech.pegasys.web3signer.dsl.enclave.EnclaveTool;
import tech.pegasys.web3signer.dsl.signer.SignerConfigurationBuilder;
import tech.pegasys.web3signer.dsl.utils.Eth2RequestUtils;
import tech.pegasys.web3signer.dsl.utils.HealthCheckResultUtil;
import tech.pegasys.web3signer.enclave.signer.InProcessEnclaveSigner;
import tech.pegasys.web3signer.signing.FakeEnclaveSigner;
import tech.pegasys.web3signer.signing.KeyType;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.StreamSupport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.restassured.response.Response;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Seals keystores with {@code web3signer enclave seal}, provisions them into the real enclave
 * signer with {@code enclave provision}, and signs with them through Web3Signer.
 */
public class EnclaveProvisioningAcceptanceTest extends SigningAcceptanceTestBase {
  private static final String KEYS_CHECK = HealthCheckNames.KEYS_CHECK_ENCLAVE_BULK_LOADING;
  private static final String ENCLAVE_CHECK = HealthCheckNames.ENCLAVE_SIGNER;
  private static final Pattern BOOT_ID = Pattern.compile("(?m)^boot id (\\S+)$");

  private final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(3);

  @TempDir private Path keystoresPath;
  @TempDir private Path passwordsPath;
  @TempDir private Path workDirectory;

  private EnclaveTool tool;
  private Path masterKeyFile;
  private Path bundle;
  private InProcessEnclaveSigner enclave;

  @BeforeEach
  void setup() throws Exception {
    keys.forEach(key -> KeystoreUtil.createKeystore(key, keystoresPath, passwordsPath, "password"));
    final byte[] masterKey = new byte[32];
    new SecureRandom().nextBytes(masterKey);
    masterKeyFile =
        Files.writeString(workDirectory.resolve("master.key"), HexFormat.of().formatHex(masterKey));
    bundle = workDirectory.resolve("bundle.json");
    tool = new EnclaveTool(workDirectory);
    enclave = new InProcessEnclaveSigner();
  }

  @AfterEach
  void stopEnclave() {
    enclave.close();
  }

  @Test
  void sealedKeysProvisionedIntoTheEnclaveAreListedAndSignTheSigningRoot() throws Exception {
    seal();
    assertProvisioned("3 loaded, 0 duplicates, 0 rejected of 3; the enclave holds 3 keys");
    final EnclaveTool.Result status = tool.status("--address", address(), "--min-keys", "3");
    assertThat(status.exitCode()).as(status.stderr()).isZero();
    assertThat(status.stdout()).contains("platform dev", "keys 3");

    startWeb3Signer();

    signer
        .callApiPublicKeys(KeyType.BLS)
        .then()
        .statusCode(200)
        .body("", containsInAnyOrder(publicKeys()));
    final Eth2SigningRequestBody request = Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK);
    for (final BLSKeyPair key : keys) {
      assertSignsWith(key, request);
    }

    final String body = signer.healthcheck().body().asString();
    assertThat(HealthCheckResultUtil.getHealthcheckStatusValue(body)).isEqualTo("UP");
    assertThat(HealthCheckResultUtil.getHealtcheckKeysLoaded(body, KEYS_CHECK)).isEqualTo(3);
    assertThat(HealthCheckResultUtil.getHealthcheckErrorCount(body, KEYS_CHECK)).isZero();
    final JsonNode enclaveCheck = enclaveCheck(body);
    assertThat(enclaveCheck.get("status").asText()).isEqualTo("UP");
    assertThat(enclaveCheck.get("data").get("keys").asLong()).isEqualTo(3);
    assertThat(enclaveCheck.get("data").get("boot-id").asText()).isEqualTo(bootId(status));
    assertThat(enclaveCheck.get("data").get("loaded-signers").asText()).isEqualTo("CURRENT");
  }

  @Test
  void keysProvisionedAfterWeb3SignerStartsAreLoadedWithoutAReload() throws Exception {
    seal();
    startWeb3Signer();
    final JsonNode notLoaded = enclaveCheck(signer.healthcheck().body().asString());
    assertThat(notLoaded.get("status").asText()).isEqualTo("DOWN");
    assertThat(notLoaded.get("data").get("loaded-signers").asText()).isEqualTo("NOT_LOADED");

    assertProvisioned("3 loaded, 0 duplicates, 0 rejected of 3; the enclave holds 3 keys");

    final Eth2SigningRequestBody request = Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK);
    for (final BLSKeyPair key : keys) {
      awaitSignsWith(key, request);
    }
    final String body = signer.healthcheck().body().asString();
    assertThat(HealthCheckResultUtil.getHealthcheckStatusValue(body)).isEqualTo("UP");
    assertThat(HealthCheckResultUtil.getHealtcheckKeysLoaded(body, KEYS_CHECK)).isEqualTo(3);
    assertThat(enclaveCheck(body).get("data").get("loaded-signers").asText()).isEqualTo("CURRENT");
  }

  @Test
  void provisioningTheSameBundleAgainAddsNoKeys() throws Exception {
    seal();
    assertProvisioned("3 loaded, 0 duplicates, 0 rejected of 3; the enclave holds 3 keys");

    assertProvisioned("0 loaded, 3 duplicates, 0 rejected of 3; the enclave holds 3 keys");

    startWeb3Signer();
    assertThat(signer.listPublicKeys(KeyType.BLS)).containsExactlyInAnyOrder(publicKeys());
    assertSignsWith(keys.get(0), Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK));
  }

  private void seal() {
    final EnclaveTool.Result result =
        tool.seal(
            "--platform",
            "dev",
            "--dev-master-key-file",
            masterKeyFile.toString(),
            "--keystores-path",
            keystoresPath.toString(),
            "--keystores-passwords-path",
            passwordsPath.toString(),
            "--output",
            bundle.toString());
    assertThat(result.exitCode()).as(result.stderr()).isZero();
    assertThat(result.stdout()).startsWith("Sealed 3 keys");
  }

  private void assertProvisioned(final String counts) {
    final EnclaveTool.Result result =
        tool.provision(
            "--address",
            address(),
            "--bundle",
            bundle.toString(),
            "--dev-master-key-file",
            masterKeyFile.toString());
    assertThat(result.exitCode()).as(result.stderr()).isZero();
    assertThat(result.stdout()).contains(counts);
  }

  private void startWeb3Signer() throws Exception {
    final SignerConfigurationBuilder builder =
        new SignerConfigurationBuilder()
            .withKeyStoreDirectory(testDirectory)
            .withMode("eth2")
            .withNetwork(Eth2Network.MINIMAL.configName())
            .withEnclaveSignerAddress(address());
    setForkEpochsAndStartSigner(builder, SpecMilestone.PHASE0);
  }

  private String address() {
    return enclave.address().toString();
  }

  private void assertSignsWith(final BLSKeyPair key, final Eth2SigningRequestBody request)
      throws Exception {
    final Response response = signer.eth2Sign(key.getPublicKey().toString(), request, JSON);
    assertThat(verifyAndGetSignatureResponse(response, JSON))
        .isEqualTo(BLS.sign(key.getSecretKey(), request.signingRoot()).toBytesCompressed());
  }

  // Web3Signer polls the enclave signer every 5 s and reloads once its key count holds for two
  // polls
  private void awaitSignsWith(final BLSKeyPair key, final Eth2SigningRequestBody request) {
    Awaitility.await()
        .atMost(30, TimeUnit.SECONDS)
        .ignoreExceptions()
        .untilAsserted(() -> assertSignsWith(key, request));
  }

  private String[] publicKeys() {
    return keys.stream().map(key -> key.getPublicKey().toString()).toArray(String[]::new);
  }

  private String bootId(final EnclaveTool.Result status) {
    final Matcher matcher = BOOT_ID.matcher(status.stdout());
    assertThat(matcher.find()).as(status.stdout()).isTrue();
    return matcher.group(1);
  }

  private JsonNode enclaveCheck(final String healthcheckBody) throws Exception {
    final JsonNode checks = new ObjectMapper().readTree(healthcheckBody).get("checks");
    return StreamSupport.stream(checks.spliterator(), false)
        .filter(check -> ENCLAVE_CHECK.equals(check.get("id").asText()))
        .findFirst()
        .orElseThrow(() -> new AssertionError("No " + ENCLAVE_CHECK + " check in " + checks));
  }
}
