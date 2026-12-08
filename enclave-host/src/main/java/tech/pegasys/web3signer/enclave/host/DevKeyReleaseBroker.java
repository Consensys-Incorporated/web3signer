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

import tech.pegasys.web3signer.enclave.protocol.Messages.Evidence;
import tech.pegasys.web3signer.enclave.protocol.Protocol;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

import org.apache.tuweni.bytes.Bytes;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSEnvelopedDataStreamGenerator;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator;
import org.bouncycastle.operator.jcajce.JcaAlgorithmParametersConverter;

/**
 * <b>Insecure, for tests and local runs only.</b> Wraps the data key with a local master key, and
 * releases it to whatever release key the dev enclave presents: dev evidence proves nothing. The
 * release blob has the same CMS form as the one AWS KMS returns, so the enclave runs one code path
 * everywhere.
 */
public final class DevKeyReleaseBroker implements KeyReleaseBroker {
  private static final byte[] WRAP_AAD =
      "web3signer-enclave-dev-dek".getBytes(StandardCharsets.US_ASCII);

  private static final int MIN_RELEASE_KEY_BITS = 2048;

  private final byte[] masterKey;
  private final SecureRandom random = new SecureRandom();
  // guarded by this, so close() can't zero the key while a call is using it
  private boolean closed;

  public DevKeyReleaseBroker(final byte[] masterKey) {
    if (masterKey.length != 32) {
      throw new IllegalArgumentException("The dev master key must be 32 bytes");
    }
    // AesGcm refuses it later anyway, with an error that would point at a closed key
    if (Arrays.equals(masterKey, new byte[32])) {
      throw new IllegalArgumentException("The dev master key is all zeros");
    }
    this.masterKey = masterKey.clone();
  }

  /** Reads a master key file: 64 hex characters, surrounding whitespace ignored. */
  public static DevKeyReleaseBroker fromFile(final Path file) throws IOException {
    final String hex = Files.readString(file).trim();
    // checked here because the parser's error quotes the offending character of the key
    if (hex.length() != 64 || !hex.chars().allMatch(HexFormat::isHexDigit)) {
      throw new IllegalArgumentException("The dev master key file must hold 64 hex characters");
    }
    final byte[] key = HexFormat.of().parseHex(hex);
    try {
      return new DevKeyReleaseBroker(key);
    } finally {
      Arrays.fill(key, (byte) 0);
    }
  }

  @Override
  public KeyBundle.Provider provider() {
    return KeyBundle.Provider.DEV;
  }

  @Override
  public int expectedPlatform() {
    return Protocol.PLATFORM_DEV;
  }

  @Override
  public int expectedEvidenceType() {
    return Protocol.EVIDENCE_DEV;
  }

  @Override
  public synchronized DataKey newDataKey() {
    checkOpen();
    final byte[] dek = new byte[Protocol.DEK_SIZE];
    random.nextBytes(dek);
    final AesGcm.Sealed sealed;
    try (AesGcm gcm = new AesGcm(masterKey)) {
      sealed = gcm.seal(WRAP_AAD, dek);
    }
    final byte[] wrapped =
        Bytes.concatenate(Bytes.wrap(sealed.nonce()), Bytes.wrap(sealed.ciphertext())).toArray();
    return new DataKey(
        dek,
        new KeyBundle.Dek(KeyBundle.Provider.DEV, KeyBundle.Dek.DEV_KEY_ID, Map.of(), wrapped));
  }

  private byte[] unwrap(final KeyBundle.Dek dek) {
    checkOpen();
    final byte[] wrapped = dek.wrapped();
    if (wrapped.length <= AesGcm.NONCE_SIZE) {
      throw new IllegalArgumentException("The wrapped data key is too short");
    }
    final AesGcm.Sealed sealed =
        new AesGcm.Sealed(
            Arrays.copyOfRange(wrapped, 0, AesGcm.NONCE_SIZE),
            Arrays.copyOfRange(wrapped, AesGcm.NONCE_SIZE, wrapped.length));
    final byte[] dataKey;
    try (AesGcm gcm = new AesGcm(masterKey)) {
      dataKey = gcm.open(WRAP_AAD, sealed);
    } catch (final GeneralSecurityException e) {
      throw new IllegalArgumentException("The dev master key does not open this bundle's data key");
    }
    if (dataKey.length != Protocol.DEK_SIZE) {
      Arrays.fill(dataKey, (byte) 0);
      throw new IllegalArgumentException(
          "The wrapped data key holds " + dataKey.length + " bytes, not " + Protocol.DEK_SIZE);
    }
    return dataKey;
  }

  /**
   * Accepts any nonce and any TLS key: dev evidence is the release key alone, and proves nothing.
   */
  @Override
  public synchronized byte[] release(
      final KeyBundle.Dek dek,
      final Evidence evidence,
      final byte[] nonce,
      final byte[] enclavePublicKey) {
    checkProvider(dek);
    checkEvidenceType(evidence);
    final byte[] releaseKey = evidence.releaseKey();
    final PublicKey recipient = rsaPublicKey(releaseKey);
    final byte[] plaintext = unwrap(dek);
    try {
      final byte[] subjectKeyId = MessageDigest.getInstance("SHA-256").digest(releaseKey);
      final JceKeyTransRecipientInfoGenerator recipientInfo =
          new JceKeyTransRecipientInfoGenerator(
              subjectKeyId,
              new JcaAlgorithmParametersConverter()
                  .getAlgorithmIdentifier(
                      PKCSObjectIdentifiers.id_RSAES_OAEP,
                      new OAEPParameterSpec(
                          "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)),
              recipient);
      final CMSEnvelopedDataStreamGenerator generator = new CMSEnvelopedDataStreamGenerator();
      generator.addRecipientInfoGenerator(recipientInfo);
      final ByteArrayOutputStream out = new ByteArrayOutputStream();
      try (OutputStream content =
          generator.open(out, new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_CBC).build())) {
        content.write(plaintext);
      }
      return out.toByteArray();
    } catch (final GeneralSecurityException | CMSException | IOException e) {
      throw new IllegalStateException("Cannot build the release envelope", e);
    } finally {
      Arrays.fill(plaintext, (byte) 0);
    }
  }

  private PublicKey rsaPublicKey(final byte[] releaseKey) {
    try {
      final PublicKey key =
          KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(releaseKey));
      // as KMS, which takes RSA_2048 and up
      if (((RSAPublicKey) key).getModulus().bitLength() < MIN_RELEASE_KEY_BITS) {
        throw new IllegalArgumentException(
            "The release key must be RSA with at least " + MIN_RELEASE_KEY_BITS + " bits");
      }
      return key;
    } catch (final InvalidKeySpecException e) {
      throw new IllegalArgumentException("The release key is not an RSA public key", e);
    } catch (final NoSuchAlgorithmException e) {
      throw new IllegalStateException("RSA is not available", e);
    }
  }

  /** Always fails: anyone with the master key can open the data key, with no evidence. */
  @Override
  public void assertEvidenceRequired(final KeyBundle.Dek dek) {
    checkProvider(dek);
    throw new IllegalStateException(
        "The dev provider releases the data key without evidence; it has no key policy to check");
  }

  /** The master key is zeroed on close; using it after that would wrap under an all-zero key. */
  private void checkOpen() {
    if (closed) {
      throw new IllegalStateException("The dev key release broker is closed");
    }
  }

  @Override
  public synchronized void close() {
    closed = true;
    Arrays.fill(masterKey, (byte) 0);
  }
}
