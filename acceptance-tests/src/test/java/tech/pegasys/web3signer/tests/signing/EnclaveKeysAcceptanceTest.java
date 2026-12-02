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
import static org.hamcrest.Matchers.startsWith;

import tech.pegasys.teku.bls.BLS;
import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.teku.spec.SpecMilestone;
import tech.pegasys.teku.spec.networks.Eth2Network;
import tech.pegasys.web3signer.core.service.http.ArtifactType;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.Eth2SigningRequestBody;
import tech.pegasys.web3signer.dsl.signer.SignerConfigurationBuilder;
import tech.pegasys.web3signer.dsl.utils.Eth2RequestUtils;
import tech.pegasys.web3signer.dsl.utils.HealthCheckResultUtil;
import tech.pegasys.web3signer.signing.FakeEnclaveSigner;
import tech.pegasys.web3signer.signing.KeyType;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.StreamSupport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.restassured.response.Response;
import org.apache.commons.lang3.tuple.Pair;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Web3Signer with enclave keys, against the fake enclave signer. */
public class EnclaveKeysAcceptanceTest extends SigningAcceptanceTestBase {
  private static final String KEYS_CHECK = "keys-check/enclave-bulk-loading";
  private static final String ENCLAVE_CHECK = "enclave-signer";

  private final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(3);
  private FakeEnclaveSigner enclave;

  @TempDir private Path commitBoostKeystoresPath;
  @TempDir private Path commitBoostPasswordDir;

  @BeforeEach
  void startEnclave() throws Exception {
    enclave = new FakeEnclaveSigner();
    enclave.load(keys);
    final SignerConfigurationBuilder builder =
        new SignerConfigurationBuilder()
            .withKeyStoreDirectory(testDirectory)
            .withMode("eth2")
            .withNetwork(Eth2Network.MINIMAL.configName())
            .withEnclaveSignerAddress(enclave.address().toString())
            .withSigningExtEnabled(true)
            .withCommitBoostParameters(
                Pair.of(
                    commitBoostKeystoresPath,
                    Files.writeString(commitBoostPasswordDir.resolve("password.txt"), "password")));
    setForkEpochsAndStartSigner(builder, SpecMilestone.PHASE0);
  }

  @AfterEach
  void stopEnclave() {
    enclave.close();
  }

  @Test
  void publicKeysOfTheEnclaveAreListed() {
    signer
        .callApiPublicKeys(KeyType.BLS)
        .then()
        .statusCode(200)
        .body(
            "",
            containsInAnyOrder(keys.stream().map(key -> key.getPublicKey().toString()).toArray()));
  }

  @Test
  void signingReturnsTheBlsSignatureOfTheSigningRoot() throws Exception {
    final Eth2SigningRequestBody request = Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK);
    for (final BLSKeyPair key : keys) {
      final Response response = signer.eth2Sign(key.getPublicKey().toString(), request, JSON);
      final Bytes signature = verifyAndGetSignatureResponse(response, JSON);
      assertThat(signature)
          .isEqualTo(BLS.sign(key.getSecretKey(), request.signingRoot()).toBytesCompressed());
    }
  }

  @Test
  void healthcheckReportsTheEnclaveKeys() throws Exception {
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
  void signingExtensionRefusesEnclaveKeys() {
    signer
        .signExtensionPayload(
            keys.get(0).getPublicKey().toString(),
            "{\"type\":\"PROOF_OF_VALIDATION\",\"platform\":\"AT\",\"timestamp\":\"1\"}",
            JSON)
        .then()
        .statusCode(400)
        .body("message", containsString("32-byte signing roots"));
  }

  @Test
  void aStoppedEnclaveMakesSigningFailAsUnavailableAndTheHealthcheckDown() throws Exception {
    enclave.close();

    final Eth2SigningRequestBody request = Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK);
    signer
        .eth2Sign(keys.get(0).getPublicKey().toString(), request, JSON)
        .then()
        .statusCode(500)
        .body("code", equalTo(500))
        .body("message", startsWith("Signer unavailable: "));

    final String publicKey = keys.get(0).getPublicKey().toString();
    signer
        .callCommitBoostRequestForSignature("consensus", publicKey, Bytes32.ZERO)
        .then()
        .statusCode(500)
        .body("message", startsWith("Signer unavailable: "));
    signer
        .callCommitBoostGenerateProxyKey(publicKey, "ECDSA")
        .then()
        .statusCode(500)
        .body("message", startsWith("Signer unavailable: "));

    final String body = signer.healthcheck().body().asString();
    assertThat(HealthCheckResultUtil.getHealthcheckStatusValue(body)).isEqualTo("DOWN");
    assertThat(enclaveCheck(body).get("status").asText()).isEqualTo("DOWN");
  }

  private static JsonNode enclaveCheck(final String healthcheckBody) throws Exception {
    final JsonNode checks = new ObjectMapper().readTree(healthcheckBody).get("checks");
    return StreamSupport.stream(checks.spliterator(), false)
        .filter(check -> ENCLAVE_CHECK.equals(check.get("id").asText()))
        .findFirst()
        .orElseThrow(() -> new AssertionError("No " + ENCLAVE_CHECK + " check in " + checks));
  }
}
