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

import static org.assertj.core.api.Assertions.assertThat;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.teku.spec.SpecMilestone;
import tech.pegasys.teku.spec.networks.Eth2Network;
import tech.pegasys.web3signer.BLSTestUtil;
import tech.pegasys.web3signer.KeystoreUtil;
import tech.pegasys.web3signer.core.service.http.ArtifactType;
import tech.pegasys.web3signer.core.service.http.handlers.signing.eth2.Eth2SigningRequestBody;
import tech.pegasys.web3signer.dsl.enclave.EnclaveTool;
import tech.pegasys.web3signer.dsl.signer.SignerConfigurationBuilder;
import tech.pegasys.web3signer.dsl.utils.Eth2RequestUtils;
import tech.pegasys.web3signer.dsl.utils.HealthCheckResultUtil;
import tech.pegasys.web3signer.enclave.signer.InProcessEnclaveSigner;
import tech.pegasys.web3signer.signing.KeyType;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Seals keystores with {@code web3signer enclave seal}, provisions them into the real enclave
 * signer with {@code enclave provision}, and signs with them through Web3Signer.
 */
public class EnclaveProvisioningAcceptanceTest extends EnclaveAcceptanceTestBase {
  private static final Pattern BOOT_ID = Pattern.compile("(?m)^boot id (\\S+)$");
  private static final int NONCE_SIZE = 12;
  // DevKeyReleaseBroker wraps the data key with this as additional data
  private static final byte[] DEV_DEK_AAD =
      "web3signer-enclave-dev-dek".getBytes(StandardCharsets.US_ASCII);

  private final List<BLSKeyPair> keys = randomKeys(0, 3);
  private final SecureRandom random = new SecureRandom();
  private final Eth2SigningRequestBody request =
      Eth2RequestUtils.createCannedRequest(ArtifactType.BLOCK);

  @TempDir private Path workDirectory;

  private EnclaveTool tool;
  private InProcessEnclaveSigner enclave;

  /** A sealed key bundle and the dev master key that opens its data key. */
  private record Bundle(Path file, Path masterKeyFile) {}

  @BeforeEach
  void setup() {
    tool = new EnclaveTool(workDirectory);
    enclave = new InProcessEnclaveSigner();
  }

  @AfterEach
  void stopEnclave() {
    enclave.close();
  }

  @Test
  void sealedKeysProvisionedIntoTheEnclaveAreListedAndSignTheSigningRoot() throws Exception {
    final Bundle bundle = seal("bundle", keys);
    assertProvisioned(bundle, "3 loaded, 0 duplicates, 0 rejected of 3; the enclave holds 3 keys");
    final EnclaveTool.Result status = tool.status("--address", address(), "--min-keys", "3");
    assertThat(status.exitCode()).as(status.stderr()).isZero();
    assertThat(status.stdout().lines()).contains("platform dev", "keys 3");

    startWeb3Signer();

    assertThat(signer.listPublicKeys(KeyType.BLS)).containsExactlyInAnyOrder(publicKeys(keys));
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
    final Bundle bundle = seal("bundle", keys);
    startWeb3Signer();
    final JsonNode notLoaded = enclaveCheck(signer.healthcheck().body().asString());
    assertThat(notLoaded.get("status").asText()).isEqualTo("DOWN");
    assertThat(notLoaded.get("data").get("loaded-signers").asText()).isEqualTo("NOT_LOADED");

    assertProvisioned(bundle, "3 loaded, 0 duplicates, 0 rejected of 3; the enclave holds 3 keys");

    for (final BLSKeyPair key : keys) {
      awaitSignsWith(key, request);
    }
    final String body = signer.healthcheck().body().asString();
    assertThat(HealthCheckResultUtil.getHealthcheckStatusValue(body)).isEqualTo("UP");
    assertThat(HealthCheckResultUtil.getHealtcheckKeysLoaded(body, KEYS_CHECK)).isEqualTo(3);
    // the load before provisioning failed; the reload clears its error
    assertThat(HealthCheckResultUtil.getHealthcheckErrorCount(body, KEYS_CHECK)).isZero();
    assertThat(enclaveCheck(body).get("data").get("loaded-signers").asText()).isEqualTo("CURRENT");
  }

  @Test
  void aSecondBundleIsAddedToTheKeysAlreadyLoaded() throws Exception {
    final List<BLSKeyPair> moreKeys = randomKeys(3, 2);
    final Bundle first = seal("first", keys);
    final Bundle second = seal("second", moreKeys);
    assertProvisioned(first, "3 loaded, 0 duplicates, 0 rejected of 3; the enclave holds 3 keys");
    startWeb3Signer();

    assertProvisioned(second, "2 loaded, 0 duplicates, 0 rejected of 2; the enclave holds 5 keys");

    for (final BLSKeyPair key : moreKeys) {
      awaitSignsWith(key, request);
    }
    final List<BLSKeyPair> allKeys = Stream.concat(keys.stream(), moreKeys.stream()).toList();
    assertThat(signer.listPublicKeys(KeyType.BLS)).containsExactlyInAnyOrder(publicKeys(allKeys));
    for (final BLSKeyPair key : keys) {
      assertSignsWith(key, request);
    }
    final String body = signer.healthcheck().body().asString();
    assertThat(HealthCheckResultUtil.getHealtcheckKeysLoaded(body, KEYS_CHECK)).isEqualTo(5);
    assertThat(enclaveCheck(body).get("data").get("loaded-signers").asText()).isEqualTo("CURRENT");
  }

  @Test
  void provisioningTheSameBundleAgainAddsNoKeys() throws Exception {
    final Bundle bundle = seal("bundle", keys);
    assertProvisioned(bundle, "3 loaded, 0 duplicates, 0 rejected of 3; the enclave holds 3 keys");

    assertProvisioned(bundle, "0 loaded, 3 duplicates, 0 rejected of 3; the enclave holds 3 keys");

    startWeb3Signer();
    assertThat(signer.listPublicKeys(KeyType.BLS)).containsExactlyInAnyOrder(publicKeys(keys));
    assertSignsWith(keys.get(0), request);
  }

  @Test
  void keysTheEnclaveRejectsAreReportedAndNotLoaded() throws Exception {
    final Bundle bundle = seal("bundle", keys);
    final BLSKeyPair intactKey = swapSealedSecretsOfTheFirstTwoKeys(bundle);

    final EnclaveTool.Result result = provision(bundle);

    assertThat(result.exitCode()).as(result.stdout() + result.stderr()).isEqualTo(1);
    assertThat(result.stderr())
        .contains("Provisioning incomplete: 1 loaded, 0 duplicates, 2 rejected of 3");
    startWeb3Signer();
    assertThat(signer.listPublicKeys(KeyType.BLS))
        .containsExactly(intactKey.getPublicKey().toString());
    assertSignsWith(intactKey, request);
  }

  @Test
  void aSecretSealedUnderAnotherPublicKeyIsRejected() throws Exception {
    final Bundle bundle = seal("bundle", keys);
    final BLSKeyPair impersonated = keys.get(0);
    sealSecretUnderPublicKey(bundle, keys.get(1), impersonated);

    final EnclaveTool.Result result = provision(bundle);

    assertThat(result.exitCode()).as(result.stdout() + result.stderr()).isEqualTo(1);
    assertThat(result.stderr())
        .contains("Provisioning incomplete: 2 loaded, 0 duplicates, 1 rejected of 3");
    startWeb3Signer();
    assertThat(signer.listPublicKeys(KeyType.BLS))
        .containsExactlyInAnyOrder(publicKeys(keys.subList(1, 3)));
  }

  @Test
  void aBundleWithTheWrongDataKeyLoadsNothingAndTheRightOneStillProvisions() throws Exception {
    final Path masterKeyFile = newMasterKeyFile("master.key");
    final Bundle other = seal("other", randomKeys(3, 2), masterKeyFile);
    final Bundle bundle = seal("bundle", keys, masterKeyFile);
    final Bundle wrongDataKey = withDataKeyOf(bundle, other);

    final EnclaveTool.Result result = provision(wrongDataKey);

    assertThat(result.exitCode()).as(result.stdout() + result.stderr()).isEqualTo(1);
    assertThat(result.stderr())
        .contains(
            "The enclave loaded no key and rejected 3: the data key most likely does not match");
    assertProvisioned(bundle, "3 loaded, 0 duplicates, 0 rejected of 3; the enclave holds 3 keys");
    startWeb3Signer();
    assertThat(signer.listPublicKeys(KeyType.BLS)).containsExactlyInAnyOrder(publicKeys(keys));
    assertSignsWith(keys.get(0), request);
  }

  private Bundle seal(final String name, final List<BLSKeyPair> keyPairs) throws IOException {
    return seal(name, keyPairs, newMasterKeyFile(name + ".master.key"));
  }

  private Path newMasterKeyFile(final String name) throws IOException {
    final byte[] masterKey = new byte[32];
    random.nextBytes(masterKey);
    return Files.writeString(workDirectory.resolve(name), HexFormat.of().formatHex(masterKey));
  }

  private Bundle seal(final String name, final List<BLSKeyPair> keyPairs, final Path masterKeyFile)
      throws IOException {
    final Path directory = Files.createDirectory(workDirectory.resolve(name));
    final Path keystores = Files.createDirectory(directory.resolve("keystores"));
    final Path passwords = Files.createDirectory(directory.resolve("passwords"));
    keyPairs.forEach(key -> KeystoreUtil.createKeystore(key, keystores, passwords, "password"));
    final Bundle bundle = new Bundle(directory.resolve("bundle.json"), masterKeyFile);

    final EnclaveTool.Result result =
        tool.seal(
            "--platform",
            "dev",
            "--dev-master-key-file",
            bundle.masterKeyFile().toString(),
            "--keystores-path",
            keystores.toString(),
            "--keystores-passwords-path",
            passwords.toString(),
            "--output",
            bundle.file().toString());
    assertThat(result.exitCode()).as(result.stderr()).isZero();
    assertThat(result.stdout()).startsWith("Sealed " + keyPairs.size() + " keys");
    return bundle;
  }

  private EnclaveTool.Result provision(final Bundle bundle) {
    return tool.provision(
        "--address",
        address(),
        "--bundle",
        bundle.file().toString(),
        "--dev-master-key-file",
        bundle.masterKeyFile().toString(),
        // well inside EnclaveTool's timeout, so a signer that never answers fails with its error
        "--wait-seconds",
        "10");
  }

  private void assertProvisioned(final Bundle bundle, final String counts) {
    final EnclaveTool.Result result = provision(bundle);
    assertThat(result.exitCode()).as(result.stderr()).isZero();
    assertThat(result.stdout()).contains(counts);
  }

  /**
   * Swaps the sealed secrets of the bundle's first two entries, so that neither opens to its public
   * key any more.
   *
   * @return the key of the third entry, which is left intact
   */
  private BLSKeyPair swapSealedSecretsOfTheFirstTwoKeys(final Bundle bundle) throws IOException {
    final ObjectMapper mapper = new ObjectMapper();
    final JsonNode tree = mapper.readTree(bundle.file().toFile());
    final ObjectNode first = (ObjectNode) tree.get("keys").get(0);
    final ObjectNode second = (ObjectNode) tree.get("keys").get(1);
    for (final String field : List.of("nonce", "ciphertext")) {
      final JsonNode value = first.get(field);
      first.set(field, second.get(field));
      second.set(field, value);
    }
    mapper.writeValue(bundle.file().toFile(), tree);

    final Bytes intactPublicKey =
        Bytes.fromHexString(tree.get("keys").get(2).get("pubkey").asText());
    return keys.stream()
        .filter(key -> key.getPublicKey().toBytesCompressed().equals(intactPublicKey))
        .findFirst()
        .orElseThrow();
  }

  /**
   * Replaces the sealed secret of {@code publicKey}'s entry with {@code secret}'s, sealed under the
   * bundle's data key, so that it decrypts but the secret does not match the public key.
   */
  private void sealSecretUnderPublicKey(
      final Bundle bundle, final BLSKeyPair secret, final BLSKeyPair publicKey) throws Exception {
    final ObjectMapper mapper = new ObjectMapper();
    final JsonNode tree = mapper.readTree(bundle.file().toFile());
    final Bytes pubKey = publicKey.getPublicKey().toBytesCompressed();
    final ObjectNode entry =
        StreamSupport.stream(tree.get("keys").spliterator(), false)
            .map(ObjectNode.class::cast)
            .filter(key -> Bytes.fromHexString(key.get("pubkey").asText()).equals(pubKey))
            .findFirst()
            .orElseThrow();
    final byte[] nonce = new byte[NONCE_SIZE];
    random.nextBytes(nonce);
    final byte[] ciphertext =
        aesGcm(Cipher.ENCRYPT_MODE, dataKey(bundle, tree), nonce, pubKey.toArray())
            .doFinal(secret.getSecretKey().toBytes().toArrayUnsafe());
    entry.put("nonce", Bytes.wrap(nonce).toHexString());
    entry.put("ciphertext", Bytes.wrap(ciphertext).toHexString());
    mapper.writeValue(bundle.file().toFile(), tree);
  }

  /** Opens the bundle's data key as the dev broker does. */
  private byte[] dataKey(final Bundle bundle, final JsonNode tree) throws Exception {
    final byte[] wrapped = Bytes.fromHexString(tree.get("dek").get("wrapped").asText()).toArray();
    final byte[] masterKey =
        HexFormat.of().parseHex(Files.readString(bundle.masterKeyFile()).trim());
    return aesGcm(Cipher.DECRYPT_MODE, masterKey, Arrays.copyOf(wrapped, NONCE_SIZE), DEV_DEK_AAD)
        .doFinal(wrapped, NONCE_SIZE, wrapped.length - NONCE_SIZE);
  }

  private Cipher aesGcm(final int mode, final byte[] key, final byte[] nonce, final byte[] aad)
      throws Exception {
    final Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
    gcm.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
    gcm.updateAAD(aad);
    return gcm;
  }

  /** A copy of {@code bundle} that carries the data key of {@code other}. */
  private Bundle withDataKeyOf(final Bundle bundle, final Bundle other) throws IOException {
    final ObjectMapper mapper = new ObjectMapper();
    final ObjectNode tree = (ObjectNode) mapper.readTree(bundle.file().toFile());
    tree.set("dek", mapper.readTree(other.file().toFile()).get("dek"));
    final Path file = workDirectory.resolve("wrong-data-key.json");
    mapper.writeValue(file.toFile(), tree);
    return new Bundle(file, bundle.masterKeyFile());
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

  private List<BLSKeyPair> randomKeys(final int firstSeed, final int count) {
    return IntStream.range(firstSeed, firstSeed + count)
        .mapToObj(BLSTestUtil::randomKeyPair)
        .toList();
  }

  private String bootId(final EnclaveTool.Result status) {
    final Matcher matcher = BOOT_ID.matcher(status.stdout());
    assertThat(matcher.find()).as(status.stdout()).isTrue();
    return matcher.group(1);
  }
}
