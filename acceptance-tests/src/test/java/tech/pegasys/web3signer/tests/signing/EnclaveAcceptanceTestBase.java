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

import tech.pegasys.teku.bls.BLS;
import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.core.config.HealthCheckNames;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.Eth2SigningRequestBody;

import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.StreamSupport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.restassured.response.Response;
import org.awaitility.Awaitility;

/** Signing and health check assertions for Web3Signer with enclave keys. */
public abstract class EnclaveAcceptanceTestBase extends SigningAcceptanceTestBase {
  protected static final String KEYS_CHECK = HealthCheckNames.KEYS_CHECK_ENCLAVE_BULK_LOADING;
  protected static final String ENCLAVE_CHECK = HealthCheckNames.ENCLAVE_SIGNER;

  protected void assertSignsWith(final BLSKeyPair key, final Eth2SigningRequestBody request)
      throws Exception {
    final Response response = signer.eth2Sign(key.getPublicKey().toString(), request, JSON);
    assertThat(verifyAndGetSignatureResponse(response, JSON))
        .isEqualTo(BLS.sign(key.getSecretKey(), request.signingRoot()).toBytesCompressed());
  }

  /** Web3Signer polls the enclave every 5 s and reloads once its key count holds for two polls. */
  protected void awaitSignsWith(final BLSKeyPair key, final Eth2SigningRequestBody request) {
    Awaitility.await()
        .atMost(30, TimeUnit.SECONDS)
        .ignoreExceptions()
        .untilAsserted(() -> assertSignsWith(key, request));
  }

  protected String[] publicKeys(final List<BLSKeyPair> keyPairs) {
    return keyPairs.stream().map(key -> key.getPublicKey().toString()).toArray(String[]::new);
  }

  protected JsonNode enclaveCheck(final String healthcheckBody) throws Exception {
    final JsonNode checks = new ObjectMapper().readTree(healthcheckBody).get("checks");
    return StreamSupport.stream(checks.spliterator(), false)
        .filter(check -> ENCLAVE_CHECK.equals(check.get("id").asText()))
        .findFirst()
        .orElseThrow(() -> new AssertionError("No " + ENCLAVE_CHECK + " check in " + checks));
  }
}
