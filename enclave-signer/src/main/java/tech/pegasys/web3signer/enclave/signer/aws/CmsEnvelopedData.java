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

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * What the enclave needs from a CMS EnvelopedData (RFC 5652) as AWS KMS returns it for a recipient:
 * the RSA-wrapped content key, the IV and the encrypted content. A JDK-only BER reader.
 *
 * <p>The structure it follows, as KMS sends it:
 *
 * <pre>
 * ContentInfo ::= SEQUENCE {
 *   contentType  OBJECT IDENTIFIER (id-envelopedData),
 *   content      [0] EXPLICIT EnvelopedData }
 * EnvelopedData ::= SEQUENCE {
 *   version              INTEGER,
 *   originatorInfo       [0] IMPLICIT OriginatorInfo OPTIONAL,    -- skipped
 *   recipientInfos       SET OF RecipientInfo,                    -- the first one is used
 *   encryptedContentInfo EncryptedContentInfo }
 * KeyTransRecipientInfo ::= SEQUENCE {
 *   version                INTEGER,
 *   rid                    ANY,
 *   keyEncryptionAlgorithm SEQUENCE { algorithm OBJECT IDENTIFIER (rsaesOaep), parameters ANY },
 *   encryptedKey           OCTET STRING }
 * EncryptedContentInfo ::= SEQUENCE {
 *   contentType                OBJECT IDENTIFIER,
 *   contentEncryptionAlgorithm SEQUENCE { algorithm OBJECT IDENTIFIER (aes-128, -192 or -256-cbc),
 *                                         iv OCTET STRING (SIZE (16)) },
 *   encryptedContent           [0] IMPLICIT OCTET STRING }        -- or, in BER, OCTET STRING chunks
 * </pre>
 *
 * <p>Nothing here authenticates the message: anyone with the public half of the release key can
 * build one, and one that does not decrypt under the private half is refused anyway. So the reader
 * refuses what it cannot read safely or cannot decrypt, and looks at nothing else: not the
 * versions, the {@code rid}, the RSA-OAEP parameters (the unwrapper decrypts with SHA-256, which is
 * the only algorithm KMS offers), the inner content type, more recipients, or anything after the
 * fields it reads, including bytes after the ContentInfo.
 *
 * <p>Reader rules, for safety on input from the host: definite and indefinite lengths at every
 * level, indefinite only on constructed tags; no tag number above 30, no length-of-length above 4,
 * no element running past its parent. Only skipping an element of indefinite length recurses, and
 * it stops at a nesting of {@value #MAX_DEPTH} (the RSA-OAEP parameters reach 10 when every element
 * has an indefinite length).
 */
final class CmsEnvelopedData {
  private static final int MAX_DEPTH = 12;
  private static final int SEQUENCE = 0x30;
  private static final int SET = 0x31;
  private static final int INTEGER = 0x02;
  private static final int OCTET_STRING = 0x04;
  private static final int OID = 0x06;
  private static final int CONTEXT_0_CONSTRUCTED = 0xa0;
  private static final int CONTEXT_0_PRIMITIVE = 0x80;
  private static final int AES_IV_SIZE = 16;

  private static final byte[] OID_ENVELOPED_DATA = hex("2a864886f70d010703");
  private static final byte[] OID_RSAES_OAEP = hex("2a864886f70d010107");
  private static final byte[] OID_AES128_CBC = hex("608648016503040102");
  private static final byte[] OID_AES192_CBC = hex("608648016503040116");
  private static final byte[] OID_AES256_CBC = hex("60864801650304012a");

  private final byte[] encryptedKey;
  private final int contentKeySize;
  private final byte[] iv;
  private final byte[] encryptedContent;

  private CmsEnvelopedData(
      final byte[] encryptedKey,
      final int contentKeySize,
      final byte[] iv,
      final byte[] encryptedContent) {
    this.encryptedKey = encryptedKey;
    this.contentKeySize = contentKeySize;
    this.iv = iv;
    this.encryptedContent = encryptedContent;
  }

  /** The content key, encrypted with the recipient's RSA key. */
  byte[] encryptedKey() {
    return encryptedKey;
  }

  /** The size in bytes of the AES key that the message says it was encrypted with. */
  int contentKeySize() {
    return contentKeySize;
  }

  byte[] iv() {
    return iv;
  }

  byte[] encryptedContent() {
    return encryptedContent;
  }

  /** The envelope cannot be read, or is not one that the enclave can decrypt. */
  static final class FormatException extends Exception {
    private static final long serialVersionUID = 1L;

    FormatException(final String message) {
      super(message);
    }
  }

  /** One BER element: its tag, its content {@code [start, end)} and the offset after it. */
  @SuppressWarnings("ArrayRecordComponent")
  private record Element(byte[] bytes, int tag, int start, int end, int after) {
    /** A cursor over the elements inside this one, which must be constructed. */
    Cursor children() {
      return new Cursor(bytes, start, end);
    }

    int length() {
      return end - start;
    }

    boolean contentEquals(final byte[] expected) {
      return Arrays.equals(bytes, start, end, expected, 0, expected.length);
    }
  }

  /** Reads the elements in {@code bytes[start, limit)} one after the other. */
  private static final class Cursor {
    private final byte[] bytes;
    private final int limit;
    private int position;

    Cursor(final byte[] bytes, final int start, final int limit) {
      this.bytes = bytes;
      this.position = start;
      this.limit = limit;
    }

    boolean atEnd() {
      return position == limit;
    }

    /** The next element, whatever its tag. */
    Element next() throws FormatException {
      final Element element = elementAt(bytes, position, limit, 0);
      position = element.after();
      return element;
    }

    /** The next element, which must have {@code tag}. */
    Element next(final int tag) throws FormatException {
      final Element element = next();
      require(element.tag() == tag, "unexpected tag");
      return element;
    }
  }

  static CmsEnvelopedData parse(final byte[] bytes) throws FormatException {
    final Cursor contentInfo = new Cursor(bytes, 0, bytes.length).next(SEQUENCE).children();
    require(contentInfo.next(OID).contentEquals(OID_ENVELOPED_DATA), "not an EnvelopedData");
    final Cursor envelopedData =
        contentInfo.next(CONTEXT_0_CONSTRUCTED).children().next(SEQUENCE).children();
    envelopedData.next(INTEGER); // version
    Element recipientInfos = envelopedData.next();
    if (recipientInfos.tag() == CONTEXT_0_CONSTRUCTED) { // originatorInfo
      recipientInfos = envelopedData.next();
    }
    require(recipientInfos.tag() == SET, "unexpected tag");

    final Cursor recipient = recipientInfos.children().next(SEQUENCE).children();
    recipient.next(INTEGER); // version
    recipient.next(); // rid
    final Cursor keyAlgorithm = recipient.next(SEQUENCE).children();
    require(keyAlgorithm.next(OID).contentEquals(OID_RSAES_OAEP), "key encryption is not RSA-OAEP");
    final Element encryptedKey = recipient.next(OCTET_STRING);

    final Cursor encryptedContentInfo = envelopedData.next(SEQUENCE).children();
    encryptedContentInfo.next(OID); // contentType
    final Cursor contentAlgorithm = encryptedContentInfo.next(SEQUENCE).children();
    final int contentKeySize = contentKeySize(contentAlgorithm.next(OID));
    final Element iv = contentAlgorithm.next(OCTET_STRING);
    require(iv.length() == AES_IV_SIZE, "iv must be 16 bytes");

    final Element content = encryptedContentInfo.next();
    final ByteArrayOutputStream ciphertext = new ByteArrayOutputStream();
    if (content.tag() == CONTEXT_0_PRIMITIVE) {
      ciphertext.write(bytes, content.start(), content.length());
    } else if (content.tag() == CONTEXT_0_CONSTRUCTED) {
      final Cursor chunks = content.children();
      while (!chunks.atEnd()) {
        final Element chunk = chunks.next(OCTET_STRING);
        ciphertext.write(bytes, chunk.start(), chunk.length());
      }
    } else {
      throw new FormatException("unexpected tag");
    }
    return new CmsEnvelopedData(
        Arrays.copyOfRange(bytes, encryptedKey.start(), encryptedKey.end()),
        contentKeySize,
        Arrays.copyOfRange(bytes, iv.start(), iv.end()),
        ciphertext.toByteArray());
  }

  private static int contentKeySize(final Element algorithm) throws FormatException {
    if (algorithm.contentEquals(OID_AES128_CBC)) {
      return 16;
    }
    if (algorithm.contentEquals(OID_AES192_CBC)) {
      return 24;
    }
    if (algorithm.contentEquals(OID_AES256_CBC)) {
      return 32;
    }
    throw new FormatException("content cipher is not AES-CBC");
  }

  /** The element at {@code at}, whose bytes must lie inside {@code bytes[at, limit)}. */
  private static Element elementAt(
      final byte[] bytes, final int at, final int limit, final int depth) throws FormatException {
    require(at >= 0 && limit <= bytes.length && at + 2 <= limit, "truncated");
    final int tag = bytes[at] & 0xff;
    require((tag & 0x1f) != 0x1f, "tag number above 30");
    final int first = bytes[at + 1] & 0xff;
    int start = at + 2;
    if (first == 0x80) {
      require((tag & 0x20) != 0, "indefinite length on a primitive");
      final int end = endOfContents(bytes, start, limit, depth + 1);
      return new Element(bytes, tag, start, end, end + 2);
    }
    int length = first;
    if (first > 0x80) {
      final int count = first & 0x7f;
      require(count <= 4 && start + count <= limit, "length");
      long value = 0;
      for (int i = 0; i < count; i++) {
        value = (value << 8) | (bytes[start++] & 0xff);
      }
      require(value <= Integer.MAX_VALUE, "length");
      length = (int) value;
    }
    require(length <= limit - start, "element runs past its parent");
    return new Element(bytes, tag, start, start + length, start + length);
  }

  /**
   * The offset of the end-of-contents marker that closes the elements starting at {@code start}.
   */
  private static int endOfContents(
      final byte[] bytes, final int start, final int limit, final int depth)
      throws FormatException {
    require(depth <= MAX_DEPTH, "nesting too deep");
    int at = start;
    while (true) {
      require(at + 2 <= limit, "missing end-of-contents");
      if (bytes[at] == 0 && bytes[at + 1] == 0) {
        return at;
      }
      at = elementAt(bytes, at, limit, depth).after();
    }
  }

  private static void require(final boolean condition, final String message)
      throws FormatException {
    if (!condition) {
      throw new FormatException(message);
    }
  }

  private static byte[] hex(final String value) {
    return HexFormat.of().parseHex(value);
  }
}
