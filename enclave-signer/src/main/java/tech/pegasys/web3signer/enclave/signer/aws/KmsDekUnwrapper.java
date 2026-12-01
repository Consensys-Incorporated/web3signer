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

import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.signer.BorrowedAesKey;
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
 * and cannot act as an oracle. Every failure is the same {@link UnwrapException} without detail.
 */
public final class KmsDekUnwrapper implements DekUnwrapper {
  private static final int CONTENT_SIZE = 48;
  private static final int CONTENT_KEY_SIZE = 32;
  private static final OAEPParameterSpec OAEP =
      new OAEPParameterSpec(
          "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

  /**
   * Returns the 32-byte data key.
   *
   * <p>Defence in depth: the content key is zeroed and not copied into a {@code SecretKeySpec}, and
   * the AES cipher is re-initialised with a zero key, which makes the JDK overwrite its copy of the
   * content key and the key schedule. The RSA release key cannot be zeroed (its {@code BigInteger}s
   * are immutable) and the host keeps the blob, so this narrows, not closes, what leftover memory
   * could reveal.
   */
  @Override
  public byte[] unwrap(final PrivateKey rsaKey, final byte[] blob) throws UnwrapException {
    byte[] contentKey = null;
    byte[] iv = null;
    Cipher aes = null;
    try {
      final CmsEnvelopedData envelope = CmsEnvelopedData.parse(blob);
      if (envelope.encryptedContent().length != CONTENT_SIZE) {
        throw new UnwrapException();
      }
      final Cipher oaep = Cipher.getInstance("RSA/ECB/OAEPPadding");
      oaep.init(Cipher.DECRYPT_MODE, rsaKey, OAEP);
      contentKey = oaep.doFinal(envelope.encryptedKey());
      if (contentKey.length != CONTENT_KEY_SIZE) {
        throw new UnwrapException();
      }
      aes = Cipher.getInstance("AES/CBC/NoPadding");
      iv = envelope.iv();
      aes.init(Cipher.DECRYPT_MODE, new BorrowedAesKey(contentKey), new IvParameterSpec(iv));
      return aes.doFinal(envelope.encryptedContent(), 0, Protocol.DEK_SIZE);
    } catch (final Exception e) {
      throw new UnwrapException();
    } finally {
      if (contentKey != null) {
        Arrays.fill(contentKey, (byte) 0);
      }
      if (aes != null) {
        clear(aes, iv);
      }
    }
  }

  /** The cipher gets the IV it had: it decrypts only and is not used again. */
  private static void clear(final Cipher aes, final byte[] iv) {
    try {
      aes.init(
          Cipher.DECRYPT_MODE,
          new SecretKeySpec(new byte[CONTENT_KEY_SIZE], "AES"),
          new IvParameterSpec(iv));
    } catch (final GeneralSecurityException | RuntimeException e) {
      Log.warn("could not clear the cipher state");
    }
  }
}
