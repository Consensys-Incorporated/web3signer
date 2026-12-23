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
package tech.pegasys.web3signer.enclave.host;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import tech.pegasys.web3signer.enclave.host.KeyReleaseBroker.DataKey;
import tech.pegasys.web3signer.enclave.protocol.Messages.Evidence;
import tech.pegasys.web3signer.enclave.protocol.Protocol;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;

import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.RSAESOAEPparams;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.KeyTransRecipientId;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.jcajce.JceKeyTransEnvelopedRecipient;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class DevKeyReleaseBrokerTest {
  // the dev broker checks no nonce and no TLS key
  private static final byte[] ANY_NONCE = new byte[32];
  private static final byte[] ANY_KEY = new byte[91];
  private static KeyPair releaseKey;

  @TempDir Path dir;

  @BeforeAll
  static void generateReleaseKey() throws Exception {
    final KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    releaseKey = generator.generateKeyPair();
  }

  private static byte[] masterKey(final int fill) {
    final byte[] key = new byte[32];
    Arrays.fill(key, (byte) fill);
    return key;
  }

  private static Evidence devEvidence() {
    final byte[] spki = releaseKey.getPublic().getEncoded();
    return new Evidence(Protocol.EVIDENCE_DEV, spki, spki);
  }

  /** Opens a release envelope the way the enclave does, with the release key's private half. */
  private static byte[] open(final byte[] envelope) throws Exception {
    final RecipientInformation recipient =
        new CMSEnvelopedData(envelope).getRecipientInfos().getRecipients().iterator().next();
    return recipient.getContent(new JceKeyTransEnvelopedRecipient(releaseKey.getPrivate()));
  }

  @ParameterizedTest
  // the dev broker checks no nonce: none, shorter or longer than provision's, and the protocol's
  // largest
  @ValueSource(ints = {0, 16, 32, Protocol.MAX_NONCE_SIZE})
  void releasesTheDataKeyToTheReleaseKeyWhateverTheNonce(final int nonceLength) throws Exception {
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey(1));
        DataKey dataKey = broker.newDataKey()) {
      final byte[] expected = dataKey.plaintext().clone();

      assertThat(expected).hasSize(Protocol.DEK_SIZE);
      assertThat(dataKey.dek().provider()).isEqualTo(KeyBundle.Provider.DEV);
      final byte[] nonce = new byte[nonceLength];
      assertThat(open(broker.release(dataKey.dek(), devEvidence(), nonce, ANY_KEY)))
          .isEqualTo(expected);
    }
  }

  @Test
  void releaseEnvelopeUsesRsaOaepSha256AndAes256Cbc() throws Exception {
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey(1));
        DataKey dataKey = broker.newDataKey()) {
      final CMSEnvelopedData envelope =
          new CMSEnvelopedData(broker.release(dataKey.dek(), devEvidence(), ANY_NONCE, ANY_KEY));
      final RecipientInformation recipient =
          envelope.getRecipientInfos().getRecipients().iterator().next();

      assertThat(envelope.getEncryptionAlgOID()).isEqualTo(CMSAlgorithm.AES256_CBC.getId());
      assertThat(((KeyTransRecipientId) recipient.getRID()).getSubjectKeyIdentifier())
          .isEqualTo(
              MessageDigest.getInstance("SHA-256").digest(releaseKey.getPublic().getEncoded()));
      assertThat(recipient.getKeyEncryptionAlgOID())
          .isEqualTo(PKCSObjectIdentifiers.id_RSAES_OAEP.getId());
      final RSAESOAEPparams oaep =
          RSAESOAEPparams.getInstance(recipient.getKeyEncryptionAlgorithm().getParameters());
      assertThat(oaep.getHashAlgorithm().getAlgorithm()).isEqualTo(NISTObjectIdentifiers.id_sha256);
      assertThat(
              AlgorithmIdentifier.getInstance(oaep.getMaskGenAlgorithm().getParameters())
                  .getAlgorithm())
          .isEqualTo(NISTObjectIdentifiers.id_sha256);
    }
  }

  @Test
  void releasesAWrappedKeyInTheFixedFormat() throws Exception {
    // nonce || AES-256-GCM(master key, "web3signer-enclave-dev-dek", data key), made with the JDK
    final byte[] wrapped =
        HexFormat.of()
            .parseHex(
                "000102030405060708090a0b"
                    + "9b87b70504db205ed643cdef0c44e68c9ef75939c1a4733749f302bb9dba038d"
                    + "332212edc9c59307b90494bbfe986d22");
    final byte[] dataKey = new byte[32];
    for (int i = 0; i < dataKey.length; i++) {
      dataKey[i] = (byte) (0x20 + i);
    }
    final KeyBundle.Dek dek = new KeyBundle.Dek(KeyBundle.Provider.DEV, "dev", Map.of(), wrapped);
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey(1))) {
      assertThat(open(broker.release(dek, devEvidence(), ANY_NONCE, ANY_KEY))).isEqualTo(dataKey);
    }
  }

  @Test
  void refusesAWrappedKeyNoLongerThanItsNonce() {
    final KeyBundle.Dek tooShort =
        new KeyBundle.Dek(KeyBundle.Provider.DEV, "dev", Map.of(), new byte[12]);
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey(1))) {
      assertThatThrownBy(() -> broker.release(tooShort, devEvidence(), ANY_NONCE, ANY_KEY))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage("The wrapped data key is too short");
    }
  }

  @Test
  void anotherMasterKeyCannotReleaseTheDataKey() {
    try (DevKeyReleaseBroker first = new DevKeyReleaseBroker(masterKey(1));
        DevKeyReleaseBroker second = new DevKeyReleaseBroker(masterKey(2));
        DataKey dataKey = first.newDataKey()) {
      assertThatThrownBy(() -> second.release(dataKey.dek(), devEvidence(), ANY_NONCE, ANY_KEY))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage("The dev master key does not open this bundle's data key");
    }
  }

  @Test
  void policyCheckFailsBecauseDevNeedsNoEvidence() {
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey(1));
        DataKey dataKey = broker.newDataKey()) {
      assertThatThrownBy(() -> broker.assertEvidenceRequired(dataKey.dek()))
          .isInstanceOf(IllegalStateException.class)
          .hasMessageContaining("without evidence");
    }
  }

  @Test
  void masterKeyFileIgnoresSurroundingWhitespace() throws Exception {
    final Path file =
        Files.writeString(dir.resolve("master.hex"), "\n  " + "ab".repeat(32) + " \n");
    try (DevKeyReleaseBroker fromFile = DevKeyReleaseBroker.fromFile(file);
        DevKeyReleaseBroker same = new DevKeyReleaseBroker(masterKey(0xab));
        DataKey dataKey = fromFile.newDataKey()) {
      final byte[] expected = dataKey.plaintext().clone();
      assertThat(open(same.release(dataKey.dek(), devEvidence(), ANY_NONCE, ANY_KEY)))
          .isEqualTo(expected);
    }
  }

  @ParameterizedTest
  @ValueSource(
      strings = {"", "abab", "0xabababababababababababababababababababababababababababababababab"})
  void masterKeyFileMustHold64HexCharacters(final String content) throws IOException {
    final Path file = Files.writeString(dir.resolve("master.hex"), content);
    assertThatThrownBy(() -> DevKeyReleaseBroker.fromFile(file))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("The dev master key file must hold 64 hex characters");
  }

  @Test
  void masterKeyFileRefusesCharactersThatAreNotHex() throws IOException {
    final Path file = Files.writeString(dir.resolve("master.hex"), "ab".repeat(31) + "aZ");
    assertThatThrownBy(() -> DevKeyReleaseBroker.fromFile(file))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("The dev master key file must hold 64 hex characters")
        .hasNoCause();
  }

  @Test
  void refusesADataKeyFromAnotherProvider() {
    final KeyBundle.Dek kmsDek =
        new KeyBundle.Dek(
            KeyBundle.Provider.AWS_KMS,
            "arn:aws:kms:us-east-1:111122223333:key/x",
            Map.of(),
            new byte[64]);
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey(1))) {
      assertThatThrownBy(() -> broker.release(kmsDek, devEvidence(), ANY_NONCE, ANY_KEY))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage("The bundle was sealed with provider aws-kms, but the dev broker was given");
      assertThatThrownBy(() -> broker.assertEvidenceRequired(kmsDek))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessageContaining("provider aws-kms");
    }
  }

  @Test
  void refusesEvidenceOfAnotherType() {
    final byte[] spki = releaseKey.getPublic().getEncoded();
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey(1));
        DataKey dataKey = broker.newDataKey()) {
      assertThatThrownBy(
              () ->
                  broker.release(
                      dataKey.dek(),
                      new Evidence(Protocol.EVIDENCE_AWS_NITRO, spki, spki),
                      ANY_NONCE,
                      ANY_KEY))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage("The dev broker accepts evidence type 0, but the enclave produced type 1");
    }
  }

  @Test
  void acceptsOnlyTheDevPlatform() {
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey(1))) {
      broker.checkPlatform(Protocol.PLATFORM_DEV);
      assertThatThrownBy(() -> broker.checkPlatform(Protocol.PLATFORM_AWS_NITRO))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage(
              "The dev broker releases data keys only to an enclave on platform dev, but the"
                  + " enclave runs aws-nitro");
    }
  }

  @Test
  void refusesAReleaseKeyThatIsNotRsa() throws Exception {
    final KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
    ec.initialize(256);
    final byte[] spki = ec.generateKeyPair().getPublic().getEncoded();
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey(1));
        DataKey dataKey = broker.newDataKey()) {
      assertThatThrownBy(
              () ->
                  broker.release(
                      dataKey.dek(),
                      new Evidence(Protocol.EVIDENCE_DEV, spki, spki),
                      ANY_NONCE,
                      ANY_KEY))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage("The release key is not an RSA public key")
          .hasCauseInstanceOf(GeneralSecurityException.class);
    }
  }

  @Test
  void closedBrokerRefusesToCreateADataKey() {
    final DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey(1));
    broker.close();
    assertThatThrownBy(broker::newDataKey)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("The dev key release broker is closed");
  }

  @Test
  void closedBrokerRefusesToRelease() {
    final DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey(1));
    try (DataKey dataKey = broker.newDataKey()) {
      broker.close();
      assertThatThrownBy(() -> broker.release(dataKey.dek(), devEvidence(), ANY_NONCE, ANY_KEY))
          .isInstanceOf(IllegalStateException.class)
          .hasMessage("The dev key release broker is closed");
    }
  }

  @Test
  void closedDataKeyRefusesItsPlaintextButKeepsItsDek() throws Exception {
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey(1))) {
      final DataKey dataKey = broker.newDataKey();
      final byte[] plaintext = dataKey.plaintext();
      final byte[] expected = plaintext.clone();
      dataKey.close();
      dataKey.close();

      assertThat(plaintext).containsOnly(0);
      assertThatThrownBy(dataKey::plaintext)
          .isInstanceOf(IllegalStateException.class)
          .hasMessage("The data key is closed");
      assertThat(open(broker.release(dataKey.dek(), devEvidence(), ANY_NONCE, ANY_KEY)))
          .isEqualTo(expected);
    }
  }

  @Test
  void anAesGcmOverAClosedDataKeyRefusesToSeal() {
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey(1))) {
      final DataKey dataKey = broker.newDataKey();
      try (AesGcm gcm = new AesGcm(dataKey.plaintext())) {
        dataKey.close();
        assertThatThrownBy(() -> gcm.seal(new byte[48], new byte[32]))
            .isInstanceOf(IllegalStateException.class)
            .hasMessage("The AES-GCM key is all zeros; was it closed?");
      }
    }
  }

  @Test
  void refusesAReleaseKeyUnder2048Bits() throws Exception {
    final KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(1024);
    final byte[] spki = generator.generateKeyPair().getPublic().getEncoded();
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey(1));
        DataKey dataKey = broker.newDataKey()) {
      assertThatThrownBy(
              () ->
                  broker.release(
                      dataKey.dek(),
                      new Evidence(Protocol.EVIDENCE_DEV, spki, spki),
                      ANY_NONCE,
                      ANY_KEY))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage("The release key must be RSA with at least 2048 bits");
    }
  }

  @Test
  void refusesAnAllZeroMasterKey() {
    assertThatThrownBy(() -> new DevKeyReleaseBroker(new byte[32]))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("The dev master key is all zeros");
  }

  @Test
  void refusesAWrappedKeyThatIsNot32Bytes() throws Exception {
    final byte[] wrapped;
    try (AesGcm gcm = new AesGcm(masterKey(1))) {
      final AesGcm.Sealed sealed =
          gcm.seal("web3signer-enclave-dev-dek".getBytes(StandardCharsets.US_ASCII), new byte[5]);
      wrapped =
          ByteBuffer.allocate(sealed.nonce().length + sealed.ciphertext().length)
              .put(sealed.nonce())
              .put(sealed.ciphertext())
              .array();
    }
    final KeyBundle.Dek dek = new KeyBundle.Dek(KeyBundle.Provider.DEV, "dev", Map.of(), wrapped);
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey(1))) {
      assertThatThrownBy(() -> broker.release(dek, devEvidence(), ANY_NONCE, ANY_KEY))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage("The wrapped data key holds 5 bytes, not 32");
    }
  }

  @Test
  void masterKeyMustBe32Bytes() {
    assertThatThrownBy(() -> new DevKeyReleaseBroker(new byte[31]))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("The dev master key must be 32 bytes");
  }
}
