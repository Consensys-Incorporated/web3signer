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
package tech.pegasys.web3signer.enclave.protocol;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.teku.bls.BLSPublicKey;
import tech.pegasys.teku.ethereum.execution.types.Eth1Address;
import tech.pegasys.teku.infrastructure.bytes.Bytes20;
import tech.pegasys.teku.infrastructure.bytes.Bytes4;
import tech.pegasys.teku.infrastructure.ssz.SszContainer;
import tech.pegasys.teku.infrastructure.ssz.SszData;
import tech.pegasys.teku.infrastructure.ssz.impl.SszContainerImpl;
import tech.pegasys.teku.infrastructure.ssz.primitive.SszByte;
import tech.pegasys.teku.infrastructure.ssz.schema.SszContainerSchema;
import tech.pegasys.teku.infrastructure.ssz.schema.SszListSchema;
import tech.pegasys.teku.infrastructure.ssz.schema.SszPrimitiveSchemas;
import tech.pegasys.teku.infrastructure.ssz.schema.SszSchema;
import tech.pegasys.teku.infrastructure.ssz.schema.collections.SszByteListSchema;
import tech.pegasys.teku.infrastructure.ssz.schema.collections.SszByteVectorSchema;
import tech.pegasys.teku.infrastructure.ssz.sos.SszDeserializeException;
import tech.pegasys.teku.infrastructure.unsigned.UInt64;
import tech.pegasys.teku.spec.Spec;
import tech.pegasys.teku.spec.SpecFactory;
import tech.pegasys.teku.spec.constants.Domain;
import tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader;
import tech.pegasys.teku.spec.datastructures.builder.ValidatorRegistration;
import tech.pegasys.teku.spec.datastructures.builder.ValidatorRegistrationSchema;
import tech.pegasys.teku.spec.datastructures.epbs.versions.gloas.ProposerPreferences;
import tech.pegasys.teku.spec.datastructures.epbs.versions.gloas.ProposerPreferencesSchema;
import tech.pegasys.teku.spec.datastructures.operations.AttestationData;
import tech.pegasys.teku.spec.datastructures.state.Checkpoint;
import tech.pegasys.teku.spec.logic.common.helpers.MiscHelpers;
import tech.pegasys.teku.spec.signatures.SigningRootUtil;
import tech.pegasys.web3signer.enclave.protocol.Messages.Evidence;
import tech.pegasys.web3signer.enclave.protocol.Messages.KeyLoadCounts;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import java.util.Set;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.apache.tuweni.bytes.Bytes48;
import org.junit.jupiter.api.Test;

/**
 * Every message encoded by {@link Messages} and every request body encoded by {@link SignRequests}
 * equals Teku's SSZ encoding of the same container, and decodes back to the same values. Teku's
 * schemas take the README limits as literals, so that a {@link Protocol} constant that drifts from
 * the README fails the samples at and past the limit.
 */
class TekuSszCompatibilityTest {
  private static final int MAX_VERSION_SIZE = 256;
  private static final int MAX_ERROR_MESSAGE_SIZE = 256;
  private static final int MAX_NONCE_SIZE = 64;
  private static final int MAX_RELEASE_KEY_SIZE = 2048;
  private static final int MAX_EVIDENCE_SIZE = 65_536;
  private static final int MAX_BLOB_SIZE = 65_536;
  private static final int MAX_PUBLIC_KEYS_PAGE = 4096;
  private static final int MAX_LOAD_KEYS = 4096;

  private static final SszByteVectorSchema<?> PUBLIC_KEY = SszByteVectorSchema.create(48);
  private static final SszContainerSchema<SszContainer> KEY_SETTINGS =
      container(
          SszByteVectorSchema.create(32),
          SszByteVectorSchema.create(4),
          SszPrimitiveSchemas.UINT8_SCHEMA,
          SszByteVectorSchema.create(20));
  private static final SszContainerSchema<SszContainer> SEALED_KEY =
      container(
          SszByteVectorSchema.create(48),
          SszByteVectorSchema.create(12),
          SszByteVectorSchema.create(48),
          KEY_SETTINGS);

  private final Random random = new Random(42);

  private byte[] randomBytes(final int size) {
    final byte[] bytes = new byte[size];
    random.nextBytes(bytes);
    return bytes;
  }

  private static SszContainerSchema<SszContainer> container(final SszSchema<?>... fields) {
    return SszContainerSchema.create(List.of(fields), SszContainerImpl::new);
  }

  private static SszData uint8(final int value) {
    return SszByte.asUInt8((byte) value);
  }

  // Teku has no uint16 or uint32 schema: a little-endian byte vector encodes the same
  private static final SszByteVectorSchema<?> UINT16 = SszByteVectorSchema.create(2);
  private static final SszByteVectorSchema<?> UINT32 = SszByteVectorSchema.create(4);

  private static SszData uint16(final int value) {
    return vector(
        ByteBuffer.allocate(2).order(ByteOrder.LITTLE_ENDIAN).putShort((short) value).array());
  }

  private static SszData uint32(final long value) {
    return vector(
        ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt((int) value).array());
  }

  private ByteVector randomVector(final int size) {
    return ByteVector.of(randomBytes(size));
  }

  private static SszData vector(final ByteVector value) {
    return vector(value.toArray());
  }

  private static SszData vector(final byte[] value) {
    return SszByteVectorSchema.create(value.length).fromBytes(Bytes.wrap(value));
  }

  private static SszData list(final int max, final byte[] value) {
    return SszByteListSchema.create(max).fromBytes(Bytes.wrap(value));
  }

  /** Asserts that both encodings agree. */
  private static void assertSameEncoding(
      final byte[] ours, final SszContainerSchema<SszContainer> schema, final SszData... fields) {
    final Bytes teku = schema.createFromFieldValues(List.of(fields)).sszSerialize();
    assertThat(HexFormat.of().formatHex(ours)).isEqualTo(teku.toUnprefixedHexString());
  }

  /** Asserts that a whole-body list encodes as Teku's list. */
  @SuppressWarnings({"unchecked", "rawtypes"})
  private static void assertSameListEncoding(
      final byte[] ours, final SszListSchema schema, final List<SszData> elements) {
    final Bytes teku = schema.createFromElements(elements).sszSerialize();
    assertThat(HexFormat.of().formatHex(ours)).isEqualTo(teku.toUnprefixedHexString());
  }

  // ------------------------------------------------------------------ schemas

  private static SszContainerSchema<SszContainer> statusSchema(final int maxVersionSize) {
    return container(
        SszPrimitiveSchemas.UINT8_SCHEMA,
        SszPrimitiveSchemas.UINT8_SCHEMA,
        UINT16,
        UINT32,
        SszByteVectorSchema.create(16),
        SszByteListSchema.create(maxVersionSize));
  }

  private static SszContainerSchema<SszContainer> evidenceSchema(
      final int maxReleaseKeySize, final int maxEvidenceSize) {
    return container(
        SszPrimitiveSchemas.UINT8_SCHEMA,
        SszByteListSchema.create(maxReleaseKeySize),
        SszByteListSchema.create(maxEvidenceSize));
  }

  private static SszContainerSchema<SszContainer> unwrapDekSchema(final int maxBlobSize) {
    return container(SszPrimitiveSchemas.UINT8_SCHEMA, SszByteListSchema.create(maxBlobSize));
  }

  @SuppressWarnings({"unchecked", "rawtypes"})
  private static SszListSchema publicKeysSchema(final int maxCount) {
    return SszListSchema.create(PUBLIC_KEY, maxCount);
  }

  @SuppressWarnings({"unchecked", "rawtypes"})
  private static SszListSchema sealedKeysSchema(final int maxCount) {
    return SszListSchema.create(SEALED_KEY, maxCount);
  }

  // ------------------------------------------------------------------ messages

  @Test
  void status() throws Exception {
    assertStatus("26.11.1");
    assertStatus("");
    assertStatus("v".repeat(MAX_VERSION_SIZE));
  }

  private void assertStatus(final String version) throws Exception {
    final byte[] bootId = randomBytes(16);
    final byte[] ours =
        Messages.encodeStatus(Protocol.PLATFORM_AWS_NITRO, 4, 1000, bootId, version);
    assertSameEncoding(
        ours,
        statusSchema(MAX_VERSION_SIZE),
        uint8(Protocol.VERSION),
        uint8(Protocol.PLATFORM_AWS_NITRO),
        uint16(4),
        uint32(1000),
        vector(bootId),
        list(MAX_VERSION_SIZE, version.getBytes(US_ASCII)));
    assertThat(Messages.decodeStatus(ours))
        .isEqualTo(
            new Messages.Status(
                Protocol.VERSION,
                Protocol.PLATFORM_AWS_NITRO,
                4,
                1000,
                HexFormat.of().formatHex(bootId),
                version));
  }

  @Test
  void pageRequest() throws Exception {
    // above 2^31: the top bit of the uint32 counts
    final long offset = 4_000_000_000L;
    final byte[] ours =
        Messages.encodePublicKeysRequest(
            new Messages.PublicKeysRequest(offset, MAX_PUBLIC_KEYS_PAGE));
    assertSameEncoding(
        ours, container(UINT32, UINT32), uint32(offset), uint32(MAX_PUBLIC_KEYS_PAGE));
    assertThat(Messages.decodePublicKeysRequest(ours))
        .isEqualTo(new Messages.PublicKeysRequest(offset, MAX_PUBLIC_KEYS_PAGE));
  }

  @Test
  void publicKeys() throws Exception {
    assertPublicKeysPage(3);
    assertPublicKeysPage(0);
    assertPublicKeysPage(MAX_PUBLIC_KEYS_PAGE);
  }

  private void assertPublicKeysPage(final int count) throws Exception {
    final List<byte[]> keys = new ArrayList<>();
    final List<SszData> elements = new ArrayList<>();
    for (int i = 0; i < count; i++) {
      final byte[] publicKey = randomBytes(48);
      keys.add(publicKey);
      elements.add(vector(publicKey));
    }
    final byte[] ours = Messages.encodePublicKeys(keys);
    assertSameListEncoding(ours, publicKeysSchema(MAX_PUBLIC_KEYS_PAGE), elements);
    assertThat(Messages.decodePublicKeys(ours)).containsExactlyElementsOf(keys);
  }

  @Test
  void signResponse() throws Exception {
    final byte[] signature = randomBytes(96);
    assertSameEncoding(
        Messages.encodeSignature(signature),
        container(SszByteVectorSchema.create(96)),
        vector(signature));
    assertThat(Messages.decodeSignature(Messages.encodeSignature(signature))).isEqualTo(signature);
  }

  // ------------------------------------------------------------------ typed signing requests

  private static final SszByteVectorSchema<?> VERSION = SszByteVectorSchema.create(4);
  private static final SszByteVectorSchema<?> ROOT = SszByteVectorSchema.create(32);
  // minimal has a non-zero genesis fork version, which a zero default would not reveal
  private static final Spec SPEC = SpecFactory.create("minimal");
  private static final MiscHelpers MISC_HELPERS = SPEC.getGenesisSpec().miscHelpers();

  private static Bytes32 root(final ByteVector value) {
    return Bytes32.wrap(value.toArray());
  }

  /**
   * The body is the key, the fork fields, the Teku container in place and the signing root. The
   * container is preceded by the sign type for {@code SIGN}.
   */
  private void assertSameBody(
      final SignRequests.SignRequest request,
      final List<SszSchema<?>> payloadSchemas,
      final List<SszData> payloadValues)
      throws IOException {
    final List<SszSchema<?>> allSchemas = new ArrayList<>(List.of(PUBLIC_KEY, VERSION, ROOT));
    allSchemas.addAll(payloadSchemas);
    allSchemas.add(ROOT);
    final List<SszData> allValues = new ArrayList<>();
    allValues.add(vector(request.pubKey()));
    allValues.add(vector(request.forkVersion()));
    allValues.add(vector(request.genesisValidatorsRoot()));
    allValues.addAll(payloadValues);
    allValues.add(vector(request.signingRoot()));
    final byte[] ours = SignRequests.encode(request);
    assertSameEncoding(
        ours,
        SszContainerSchema.create(allSchemas, SszContainerImpl::new),
        allValues.toArray(SszData[]::new));
    assertThat(SignRequests.decode(request.opcode(), ours)).isEqualTo(request);
  }

  @Test
  void typedSignRequestBodies() throws Exception {
    final ByteVector pubKey = randomVector(48);
    final ByteVector signingRoot = randomVector(32);
    final ByteVector fork = randomVector(4);
    final ByteVector gvr = randomVector(32);

    final Eth2Containers.BeaconBlockHeader header = randomHeader();
    final var tekuHeader = tekuHeader(header);
    assertSameBody(
        new SignRequests.SignRequest(pubKey, fork, gvr, header, signingRoot),
        List.of(tekuHeader.getSchema()),
        List.of(tekuHeader));

    final Eth2Containers.AttestationData data = randomAttestationData();
    final var tekuData = tekuAttestationData(data);
    assertSameBody(
        new SignRequests.SignRequest(pubKey, fork, gvr, data, signingRoot),
        List.of(tekuData.getSchema()),
        List.of(tekuData));

    final Eth2Containers.ValidatorRegistration registration =
        new Eth2Containers.ValidatorRegistration(
            randomVector(20), random.nextLong(), random.nextLong(), registrationKey());
    final var tekuRegistration = tekuRegistration(registration);
    assertSameBody(
        new SignRequests.SignRequest(pubKey, fork, gvr, registration, signingRoot),
        List.of(tekuRegistration.getSchema()),
        List.of(tekuRegistration));

    final Eth2Containers.ProposerPreferences preferences = randomPreferences();
    final var tekuPreferences = tekuPreferences(preferences);
    assertSameBody(
        new SignRequests.SignRequest(pubKey, fork, gvr, preferences, signingRoot),
        List.of(tekuPreferences.getSchema()),
        List.of(tekuPreferences));

    final ByteVector objectRoot = randomVector(32);
    assertSameBody(
        new SignRequests.SignRequest(
            pubKey,
            fork,
            gvr,
            new SignRequests.ObjectRoot(SignType.RANDAO_REVEAL, objectRoot),
            signingRoot),
        List.of(SszPrimitiveSchemas.UINT8_SCHEMA, ROOT),
        List.of(uint8(SignType.RANDAO_REVEAL.code()), vector(objectRoot)));
  }

  private Eth2Containers.BeaconBlockHeader randomHeader() {
    return new Eth2Containers.BeaconBlockHeader(
        random.nextLong(), random.nextLong(), randomVector(32), randomVector(32), randomVector(32));
  }

  private Eth2Containers.AttestationData randomAttestationData() {
    return new Eth2Containers.AttestationData(
        random.nextLong(),
        random.nextLong(),
        randomVector(32),
        new Eth2Containers.Checkpoint(random.nextLong(), randomVector(32)),
        new Eth2Containers.Checkpoint(random.nextLong(), randomVector(32)));
  }

  private Eth2Containers.ProposerPreferences randomPreferences() {
    return new Eth2Containers.ProposerPreferences(
        randomVector(32),
        random.nextLong(),
        random.nextLong(),
        randomVector(20),
        random.nextLong());
  }

  private static ByteVector registrationKey() {
    return ByteVector.of(
        BLSKeyPair.random(new SecureRandom()).getPublicKey().toSSZBytes().toArrayUnsafe());
  }

  private static BeaconBlockHeader tekuHeader(final Eth2Containers.BeaconBlockHeader header) {
    return new BeaconBlockHeader(
        UInt64.fromLongBits(header.slot()),
        UInt64.fromLongBits(header.proposerIndex()),
        root(header.parentRoot()),
        root(header.stateRoot()),
        root(header.bodyRoot()));
  }

  private static AttestationData tekuAttestationData(final Eth2Containers.AttestationData data) {
    return new AttestationData(
        UInt64.fromLongBits(data.slot()),
        UInt64.fromLongBits(data.index()),
        root(data.beaconBlockRoot()),
        new Checkpoint(UInt64.fromLongBits(data.source().epoch()), root(data.source().root())),
        new Checkpoint(UInt64.fromLongBits(data.target().epoch()), root(data.target().root())));
  }

  private static ValidatorRegistration tekuRegistration(
      final Eth2Containers.ValidatorRegistration registration) {
    return new ValidatorRegistrationSchema()
        .create(
            new Bytes20(Bytes.wrap(registration.feeRecipient().toArray())),
            UInt64.fromLongBits(registration.gasLimit()),
            UInt64.fromLongBits(registration.timestamp()),
            BLSPublicKey.fromBytesCompressed(Bytes48.wrap(registration.pubKey().toArray())));
  }

  private static ProposerPreferences tekuPreferences(
      final Eth2Containers.ProposerPreferences preferences) {
    return new ProposerPreferencesSchema()
        .create(
            root(preferences.dependentRoot()),
            UInt64.fromLongBits(preferences.proposalSlot()),
            UInt64.fromLongBits(preferences.validatorIndex()),
            Eth1Address.fromBytes(Bytes.wrap(preferences.feeRecipient().toArray())),
            UInt64.fromLongBits(preferences.targetGasLimit()));
  }

  private static final Set<SignType> GENESIS_DOMAIN_TYPES =
      EnumSet.of(SignType.DEPOSIT, SignType.BUILDER_REQUEST_AUTH);

  private static Bytes4 bytes4(final ByteVector value) {
    return new Bytes4(Bytes.wrap(value.toArray()));
  }

  private static Bytes4 tekuDomainType(final SignType type) {
    return switch (type) {
      case AGGREGATION_SLOT -> Domain.SELECTION_PROOF;
      case AGGREGATE_AND_PROOF -> Domain.AGGREGATE_AND_PROOF;
      case RANDAO_REVEAL -> Domain.RANDAO;
      case SYNC_COMMITTEE_MESSAGE -> Domain.SYNC_COMMITTEE;
      case SYNC_COMMITTEE_SELECTION_PROOF -> Domain.SYNC_COMMITTEE_SELECTION_PROOF;
      case SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF -> Domain.CONTRIBUTION_AND_PROOF;
      case PAYLOAD_ATTESTATION_MESSAGE -> Domain.PTC_ATTESTER;
      case VOLUNTARY_EXIT -> Domain.VOLUNTARY_EXIT;
      case DEPOSIT -> Domain.DEPOSIT;
      case BUILDER_REQUEST_AUTH -> Domain.BUILDER_REQUEST_AUTH;
    };
  }

  @Test
  void signingRootMatchesTeku() {
    final byte[] genesisForkVersion =
        SPEC.getGenesisSpecConfig().getGenesisForkVersion().getWrappedBytes().toArrayUnsafe();
    assertThat(genesisForkVersion).isNotEqualTo(new byte[4]);
    final KeySettings settings =
        KeySettings.of(randomBytes(32), genesisForkVersion, true, true, null);
    for (int i = 0; i < 5; i++) {
      final ByteVector pubKey = randomVector(48);
      final ByteVector fork = randomVector(4);
      final ByteVector gvr = randomVector(32);
      final ByteVector unchecked = randomVector(32);

      for (final SignType type : SignType.values()) {
        final ByteVector objectRoot = randomVector(32);
        final Bytes32 domain =
            GENESIS_DOMAIN_TYPES.contains(type)
                ? MISC_HELPERS.computeDomain(tekuDomainType(type))
                : MISC_HELPERS.computeDomain(tekuDomainType(type), bytes4(fork), root(gvr));
        assertThat(
                SignRequests.computeSigningRoot(
                        new SignRequests.SignRequest(
                            pubKey,
                            fork,
                            gvr,
                            new SignRequests.ObjectRoot(type, objectRoot),
                            unchecked),
                        settings)
                    .toArray())
            .as(type.name())
            .isEqualTo(MISC_HELPERS.computeSigningRoot(root(objectRoot), domain).toArrayUnsafe());
      }

      final Eth2Containers.BeaconBlockHeader header = randomHeader();
      assertThat(
              SignRequests.computeSigningRoot(
                      new SignRequests.SignRequest(pubKey, fork, gvr, header, unchecked), settings)
                  .toArray())
          .isEqualTo(
              MISC_HELPERS
                  .computeSigningRoot(
                      tekuHeader(header),
                      MISC_HELPERS.computeDomain(Domain.BEACON_PROPOSER, bytes4(fork), root(gvr)))
                  .toArrayUnsafe());

      final Eth2Containers.AttestationData data = randomAttestationData();
      assertThat(
              SignRequests.computeSigningRoot(
                      new SignRequests.SignRequest(pubKey, fork, gvr, data, unchecked), settings)
                  .toArray())
          .isEqualTo(
              MISC_HELPERS
                  .computeSigningRoot(
                      tekuAttestationData(data),
                      MISC_HELPERS.computeDomain(Domain.BEACON_ATTESTER, bytes4(fork), root(gvr)))
                  .toArrayUnsafe());

      final Eth2Containers.ValidatorRegistration registration =
          new Eth2Containers.ValidatorRegistration(
              randomVector(20), random.nextLong(), random.nextLong(), registrationKey());
      assertThat(
              SignRequests.computeSigningRoot(
                      new SignRequests.SignRequest(pubKey, fork, gvr, registration, unchecked),
                      settings)
                  .toArray())
          .isEqualTo(
              new SigningRootUtil(SPEC)
                  .signingRootForValidatorRegistration(tekuRegistration(registration))
                  .toArrayUnsafe());

      final Eth2Containers.ProposerPreferences preferences = randomPreferences();
      assertThat(
              SignRequests.computeSigningRoot(
                      new SignRequests.SignRequest(pubKey, fork, gvr, preferences, unchecked),
                      settings)
                  .toArray())
          .isEqualTo(
              MISC_HELPERS
                  .computeSigningRoot(
                      tekuPreferences(preferences),
                      MISC_HELPERS.computeDomain(
                          Domain.PROPOSER_PREFERENCES, bytes4(fork), root(gvr)))
                  .toArrayUnsafe());
    }
  }

  @Test
  void nonce() throws Exception {
    for (final int size : new int[] {32, 0, MAX_NONCE_SIZE}) {
      final byte[] nonce = randomBytes(size);
      final byte[] request = Messages.encodeNonce(nonce);
      assertThat(request).isEqualTo(list(MAX_NONCE_SIZE, nonce).sszSerialize().toArrayUnsafe());
      assertThat(Messages.decodeNonce(request)).isEqualTo(nonce);
    }
  }

  @Test
  void evidence() throws Exception {
    assertEvidence(294, 4500);
    assertEvidence(0, 0);
    assertEvidence(MAX_RELEASE_KEY_SIZE, MAX_EVIDENCE_SIZE);
  }

  private void assertEvidence(final int releaseKeySize, final int evidenceSize) throws Exception {
    final byte[] releaseKey = randomBytes(releaseKeySize);
    final byte[] evidence = randomBytes(evidenceSize);
    final byte[] ours =
        Messages.encodeEvidence(new Evidence(Protocol.EVIDENCE_AWS_NITRO, releaseKey, evidence));
    assertSameEncoding(
        ours,
        evidenceSchema(MAX_RELEASE_KEY_SIZE, MAX_EVIDENCE_SIZE),
        uint8(Protocol.EVIDENCE_AWS_NITRO),
        list(MAX_RELEASE_KEY_SIZE, releaseKey),
        list(MAX_EVIDENCE_SIZE, evidence));
    final Evidence decoded = Messages.decodeEvidence(ours);
    assertThat(decoded.evidenceType()).isEqualTo(Protocol.EVIDENCE_AWS_NITRO);
    assertThat(decoded.releaseKey()).isEqualTo(releaseKey);
    assertThat(decoded.evidence()).isEqualTo(evidence);
  }

  @Test
  void unwrapDekRequest() throws Exception {
    for (final int size : new int[] {700, 0, MAX_BLOB_SIZE}) {
      final byte[] blob = randomBytes(size);
      final byte[] ours =
          Messages.encodeUnwrapDekRequest(
              new Messages.UnwrapDekRequest(Protocol.BLOB_FORMAT_CMS, blob));
      assertSameEncoding(
          ours,
          unwrapDekSchema(MAX_BLOB_SIZE),
          uint8(Protocol.BLOB_FORMAT_CMS),
          list(MAX_BLOB_SIZE, blob));
      final Messages.UnwrapDekRequest decoded = Messages.decodeUnwrapDekRequest(ours);
      assertThat(decoded.format()).isEqualTo(Protocol.BLOB_FORMAT_CMS);
      assertThat(decoded.blob()).isEqualTo(blob);
    }
  }

  @Test
  void loadKeysRequest() throws Exception {
    assertLoadKeys(3);
    assertLoadKeys(MAX_LOAD_KEYS);
  }

  private void assertLoadKeys(final int count) throws Exception {
    final List<SealedKey> keys = new ArrayList<>();
    final List<SszData> elements = new ArrayList<>();
    for (int i = 0; i < count; i++) {
      final SealedKey key =
          new SealedKey(randomBytes(48), randomBytes(12), randomBytes(48), randomSettings());
      keys.add(key);
      elements.add(sealedKey(key));
    }
    final byte[] ours = Messages.encodeSealedKeys(keys);
    assertSameListEncoding(ours, sealedKeysSchema(MAX_LOAD_KEYS), elements);
    assertThat(Messages.decodeSealedKeys(ours))
        .usingRecursiveFieldByFieldElementComparator()
        .isEqualTo(keys);
  }

  private KeySettings randomSettings() {
    final int flags = random.nextInt(4);
    return new KeySettings(
        randomVector(32),
        randomVector(4),
        flags,
        random.nextBoolean() ? randomVector(20) : ByteVector.zeros(20));
  }

  private static SszData sealedKey(final SealedKey key) {
    final KeySettings settings = key.settings();
    return SEALED_KEY.createFromFieldValues(
        List.of(
            vector(key.pubKey()),
            vector(key.nonce()),
            vector(key.ciphertext()),
            KEY_SETTINGS.createFromFieldValues(
                List.of(
                    vector(settings.genesisValidatorsRoot()),
                    vector(settings.genesisForkVersion()),
                    uint8(settings.flags()),
                    vector(settings.feeRecipient())))));
  }

  @Test
  void loadKeysResponse() throws Exception {
    final KeyLoadCounts result = new KeyLoadCounts(5, 2, 1);
    final byte[] response = Messages.encodeKeyLoadCounts(result);
    assertSameEncoding(
        response, container(UINT32, UINT32, UINT32), uint32(5), uint32(2), uint32(1));
    assertThat(Messages.decodeKeyLoadCounts(response, 8)).isEqualTo(result);
  }

  @Test
  void errorMessage() throws Exception {
    for (final String message :
        new String[] {"release blob did not open", "", "e".repeat(MAX_ERROR_MESSAGE_SIZE)}) {
      final byte[] ours = Messages.encodeErrorMessage(message);
      assertThat(ours)
          .isEqualTo(
              list(MAX_ERROR_MESSAGE_SIZE, message.getBytes(US_ASCII))
                  .sszSerialize()
                  .toArrayUnsafe());
      assertThat(Messages.decodeErrorMessage(ours)).isEqualTo(message);
    }
  }

  // ------------------------------------------------------------------ past the limit

  /** Bytes Teku's schema at the README limit refuses, and so must our decoder. */
  private static void assertBothRefuse(
      final Bytes body, final SszSchema<?> atLimit, final BodyCheck ours) {
    assertThatThrownBy(() -> atLimit.sszDeserialize(body))
        .isInstanceOf(SszDeserializeException.class);
    assertThatThrownBy(() -> ours.decode(body.toArrayUnsafe())).isInstanceOf(IOException.class);
  }

  @FunctionalInterface
  private interface BodyCheck {
    void decode(byte[] body) throws IOException;
  }

  @Test
  @SuppressWarnings("unchecked")
  void onePastTheLimitIsRefusedByBothSides() {
    final byte[] bootId = randomBytes(16);
    assertBothRefuse(
        statusSchema(MAX_VERSION_SIZE + 1)
            .createFromFieldValues(
                List.of(
                    uint8(Protocol.VERSION),
                    uint8(Protocol.PLATFORM_AWS_NITRO),
                    uint16(4),
                    uint32(1000),
                    vector(bootId),
                    list(MAX_VERSION_SIZE + 1, randomBytes(MAX_VERSION_SIZE + 1))))
            .sszSerialize(),
        statusSchema(MAX_VERSION_SIZE),
        Messages::decodeStatus);

    final byte[] nonce = randomBytes(MAX_NONCE_SIZE + 1);
    assertBothRefuse(
        list(MAX_NONCE_SIZE + 1, nonce).sszSerialize(),
        SszByteListSchema.create(MAX_NONCE_SIZE),
        Messages::decodeNonce);
    assertThatThrownBy(() -> Messages.encodeNonce(nonce))
        .isInstanceOf(IllegalArgumentException.class);

    final byte[] longReleaseKey = randomBytes(MAX_RELEASE_KEY_SIZE + 1);
    assertBothRefuse(
        evidenceSchema(MAX_RELEASE_KEY_SIZE + 1, MAX_EVIDENCE_SIZE)
            .createFromFieldValues(
                List.of(
                    uint8(Protocol.EVIDENCE_AWS_NITRO),
                    list(MAX_RELEASE_KEY_SIZE + 1, longReleaseKey),
                    list(MAX_EVIDENCE_SIZE, new byte[0])))
            .sszSerialize(),
        evidenceSchema(MAX_RELEASE_KEY_SIZE, MAX_EVIDENCE_SIZE),
        Messages::decodeEvidence);
    assertThatThrownBy(
            () ->
                Messages.encodeEvidence(
                    new Evidence(Protocol.EVIDENCE_AWS_NITRO, longReleaseKey, new byte[0])))
        .isInstanceOf(IllegalArgumentException.class);

    final byte[] longEvidence = randomBytes(MAX_EVIDENCE_SIZE + 1);
    assertBothRefuse(
        evidenceSchema(MAX_RELEASE_KEY_SIZE, MAX_EVIDENCE_SIZE + 1)
            .createFromFieldValues(
                List.of(
                    uint8(Protocol.EVIDENCE_AWS_NITRO),
                    list(MAX_RELEASE_KEY_SIZE, new byte[0]),
                    list(MAX_EVIDENCE_SIZE + 1, longEvidence)))
            .sszSerialize(),
        evidenceSchema(MAX_RELEASE_KEY_SIZE, MAX_EVIDENCE_SIZE),
        Messages::decodeEvidence);
    assertThatThrownBy(
            () ->
                Messages.encodeEvidence(
                    new Evidence(Protocol.EVIDENCE_AWS_NITRO, new byte[0], longEvidence)))
        .isInstanceOf(IllegalArgumentException.class);

    final byte[] longBlob = randomBytes(MAX_BLOB_SIZE + 1);
    assertBothRefuse(
        unwrapDekSchema(MAX_BLOB_SIZE + 1)
            .createFromFieldValues(
                List.of(uint8(Protocol.BLOB_FORMAT_CMS), list(MAX_BLOB_SIZE + 1, longBlob)))
            .sszSerialize(),
        unwrapDekSchema(MAX_BLOB_SIZE),
        Messages::decodeUnwrapDekRequest);
    assertThatThrownBy(
            () ->
                Messages.encodeUnwrapDekRequest(
                    new Messages.UnwrapDekRequest(Protocol.BLOB_FORMAT_CMS, longBlob)))
        .isInstanceOf(IllegalArgumentException.class);

    assertBothRefuse(
        list(MAX_ERROR_MESSAGE_SIZE + 1, randomBytes(MAX_ERROR_MESSAGE_SIZE + 1)).sszSerialize(),
        SszByteListSchema.create(MAX_ERROR_MESSAGE_SIZE),
        Messages::decodeErrorMessage);

    final List<byte[]> publicKeys = new ArrayList<>();
    final List<SszData> publicKeyElements = new ArrayList<>();
    for (int i = 0; i <= MAX_PUBLIC_KEYS_PAGE; i++) {
      publicKeys.add(randomBytes(48));
      publicKeyElements.add(vector(publicKeys.get(i)));
    }
    assertBothRefuse(
        publicKeysSchema(MAX_PUBLIC_KEYS_PAGE + 1)
            .createFromElements(publicKeyElements)
            .sszSerialize(),
        publicKeysSchema(MAX_PUBLIC_KEYS_PAGE),
        Messages::decodePublicKeys);
    assertThatThrownBy(() -> Messages.encodePublicKeys(publicKeys))
        .isInstanceOf(IllegalArgumentException.class);

    final List<SealedKey> sealedKeys = new ArrayList<>();
    final List<SszData> sealedKeyElements = new ArrayList<>();
    for (int i = 0; i <= MAX_LOAD_KEYS; i++) {
      sealedKeys.add(
          new SealedKey(randomBytes(48), randomBytes(12), randomBytes(48), randomSettings()));
      sealedKeyElements.add(sealedKey(sealedKeys.get(i)));
    }
    assertBothRefuse(
        sealedKeysSchema(MAX_LOAD_KEYS + 1).createFromElements(sealedKeyElements).sszSerialize(),
        sealedKeysSchema(MAX_LOAD_KEYS),
        Messages::decodeSealedKeys);
    assertThatThrownBy(() -> Messages.encodeSealedKeys(sealedKeys))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
