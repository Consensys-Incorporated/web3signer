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
package tech.pegasys.web3signer.enclave.signer.aws;

import tech.pegasys.web3signer.enclave.protocol.BorrowedAesKey;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.signer.DekUnwrapper;
import tech.pegasys.web3signer.enclave.signer.Log;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

/**
 * Opens the KMS {@code CiphertextForRecipient} (blob format 1) with the enclave's one-time RSA key.
 *
 * <p>The content is AES-256-CBC, the only cipher KMS uses, so the RSA-wrapped content key must be
 * 32 bytes. The content is 48 bytes: the 32-byte data key and a block of PKCS#7 padding. Only the
 * first two blocks are decrypted, with {@code AES/CBC/NoPadding}, so the padding is never checked
 * and cannot act as an oracle. Every failure that depends on the blob is the same {@link
 * UnwrapException} without detail. A cipher that the runtime lacks is a fault of the signer, not of
 * the blob, and ends the request as an internal error.
 */
public final class KmsDekUnwrapper implements DekUnwrapper {
  private static final int CONTENT_SIZE = 48;
  private static final int CONTENT_KEY_SIZE = 32;
  private static final int AES_BLOCK_SIZE = 16;
  private static final OAEPParameterSpec OAEP =
      new OAEPParameterSpec(
          "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

  /**
   * Returns the 32-byte data key.
   *
   * <p>Defence in depth: the content key is zeroed and not copied into a {@code SecretKeySpec}, and
   * the AES cipher is re-initialised with a zero key and made to decrypt one block of zeros, which
   * makes the JDK overwrite its copy of the content key, the key schedule and the block that CBC
   * keeps. The RSA release key cannot be zeroed (its {@code BigInteger}s are immutable) and the
   * host keeps the blob, so this narrows, not closes, what leftover memory could reveal.
   */
  @Override
  public byte[] unwrap(final PrivateKey rsaKey, final byte[] blob) throws UnwrapException {
    final CmsEnvelopedData envelope = parse(blob);
    if (envelope.encryptedContent().length != CONTENT_SIZE) {
      throw new UnwrapException();
    }
    final byte[] contentKey = decryptContentKey(rsaKey, envelope.encryptedKey());
    try {
      return decryptDataKey(contentKey, envelope);
    } finally {
      Arrays.fill(contentKey, (byte) 0);
    }
  }

  private static CmsEnvelopedData parse(final byte[] blob) throws UnwrapException {
    try {
      return CmsEnvelopedData.parse(blob);
    } catch (final CmsEnvelopedData.FormatException | RuntimeException e) {
      throw new UnwrapException();
    }
  }

  /** The AES key of the content, which the RSA key opens. */
  private static byte[] decryptContentKey(final PrivateKey rsaKey, final byte[] encryptedKey)
      throws UnwrapException {
    final Cipher oaep = oaepCipher();
    try {
      oaep.init(Cipher.DECRYPT_MODE, rsaKey, OAEP);
      final byte[] contentKey = oaep.doFinal(encryptedKey);
      if (contentKey.length != CONTENT_KEY_SIZE) {
        Arrays.fill(contentKey, (byte) 0);
        throw new UnwrapException();
      }
      return contentKey;
    } catch (final GeneralSecurityException | RuntimeException e) {
      throw new UnwrapException();
    }
  }

  /** The first two blocks of the content: the data key. */
  private static byte[] decryptDataKey(final byte[] contentKey, final CmsEnvelopedData envelope)
      throws UnwrapException {
    final Cipher aes = aesCbcCipher();
    try {
      aes.init(
          Cipher.DECRYPT_MODE, new BorrowedAesKey(contentKey), new IvParameterSpec(envelope.iv()));
      return aes.doFinal(envelope.encryptedContent(), 0, Protocol.DEK_SIZE);
    } catch (final GeneralSecurityException | RuntimeException e) {
      throw new UnwrapException();
    } finally {
      clear(aes, envelope.iv());
    }
  }

  /** A cipher that the runtime lacks is a fault of the signer, not of the blob. */
  private static Cipher oaepCipher() {
    try {
      return Cipher.getInstance("RSA/ECB/OAEPPadding");
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException("RSA/ECB/OAEPPadding is not available", e);
    }
  }

  private static Cipher aesCbcCipher() {
    try {
      return Cipher.getInstance("AES/CBC/NoPadding");
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException("AES/CBC/NoPadding is not available", e);
    }
  }

  /**
   * The re-init with a zero key overwrites the key and its schedule, but not the block that CBC
   * decryption keeps: after the last block it holds the data key xor the ciphertext block before
   * it, and the host has the ciphertext. Decrypting one block of zeros overwrites it. The cipher
   * gets the IV it had: it decrypts only and is not used again.
   */
  private static void clear(final Cipher aes, final byte[] iv) {
    try {
      aes.init(
          Cipher.DECRYPT_MODE,
          new SecretKeySpec(new byte[CONTENT_KEY_SIZE], "AES"),
          new IvParameterSpec(iv));
      aes.doFinal(new byte[AES_BLOCK_SIZE]);
    } catch (final GeneralSecurityException | RuntimeException e) {
      Log.warn("could not clear the cipher state");
    }
  }
}
