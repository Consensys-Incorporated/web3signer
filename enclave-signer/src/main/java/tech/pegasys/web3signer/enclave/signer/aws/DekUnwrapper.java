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
 * Opens the release blob (format 1) with the enclave's one-time RSA key.
 *
 * <p>The content is decrypted with {@code AES/CBC/NoPadding} and must be exactly 48 bytes; the data
 * key is the first 32. The padding block is never inspected, and every failure surfaces as the same
 * {@link UnwrapException} without detail: the parent carries the blob and could otherwise use the
 * enclave as a padding oracle.
 */
public final class DekUnwrapper {
  private static final int CONTENT_SIZE = 48;

  private DekUnwrapper() {}

  /** Any failure while unwrapping. Deliberately carries no detail and no cause. */
  public static final class UnwrapException extends Exception {
    private static final long serialVersionUID = 1L;

    UnwrapException() {
      super("unwrap failed");
    }
  }

  /**
   * Returns the 32-byte data key.
   *
   * <p>The content key and the plaintext are zeroed, the content key is not copied into a {@code
   * SecretKeySpec}, and the AES cipher is re-initialised with a zero key, which makes the JDK
   * overwrite the copy of the content key and the key schedule it keeps. The RSA private-key
   * operation works on {@code BigInteger}s that cannot be zeroed.
   */
  public static byte[] unwrap(final PrivateKey rsaKey, final byte[] blob) throws UnwrapException {
    byte[] contentKey = null;
    byte[] content = null;
    Cipher aes = null;
    try {
      final CmsEnvelopedData envelope = CmsEnvelopedData.parse(blob);
      if (envelope.encryptedContent().length != CONTENT_SIZE) {
        throw new UnwrapException();
      }
      final Cipher oaep = Cipher.getInstance("RSA/ECB/OAEPPadding");
      oaep.init(
          Cipher.DECRYPT_MODE,
          rsaKey,
          new OAEPParameterSpec(
              "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
      contentKey = oaep.doFinal(envelope.encryptedKey());
      if (contentKey.length != 32) {
        throw new UnwrapException();
      }
      aes = Cipher.getInstance("AES/CBC/NoPadding");
      aes.init(
          Cipher.DECRYPT_MODE, new BorrowedAesKey(contentKey), new IvParameterSpec(envelope.iv()));
      content = aes.doFinal(envelope.encryptedContent());
      return Arrays.copyOf(content, Protocol.DEK_SIZE);
    } catch (final Exception e) {
      throw new UnwrapException();
    } finally {
      if (contentKey != null) {
        Arrays.fill(contentKey, (byte) 0);
      }
      if (content != null) {
        Arrays.fill(content, (byte) 0);
      }
      if (aes != null) {
        clear(aes);
      }
    }
  }

  private static void clear(final Cipher aes) {
    try {
      aes.init(
          Cipher.DECRYPT_MODE,
          new SecretKeySpec(new byte[32], "AES"),
          new IvParameterSpec(new byte[16]));
    } catch (final GeneralSecurityException | RuntimeException e) {
      Log.warn("could not clear the cipher state");
    }
  }
}
